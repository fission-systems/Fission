//! Partition: the region tree of a function (ADR 0038, stage 2).
//!
//! A region is planned by itself and is one node of the region around it. Here
//! the regions are the loops: a loop and what belongs to it only becomes a
//! region, its back edges its next round. What is left of any region has no
//! cycle, which is what the planner asks for.
//!
//! Everything here is read off the graph: strongly connected components, the
//! blocks they are entered at, and what is reached only through them.
//!
//! A component entered at several blocks is no loop: `while` has one top. One
//! of its entries is chosen and the edges back to it are *cut*: they stay
//! edges, but may only be jumped along. That is repeated on what is left, so a
//! proper loop inside still becomes one. No block is copied.

use std::collections::BTreeSet;

use super::cfg::{Cfg, Decline, Sink, Term, bits};

/// A region, ready to plan. Node 0 is its entry.
#[derive(Clone, Debug)]
pub struct Part {
    pub nodes: Vec<Node>,
    /// The graph over `nodes`; its targets from `nodes.len()` on are `sinks`.
    pub cfg: Cfg,
    /// The block of the function that each sink stands for.
    pub sinks: Vec<usize>,
}

#[derive(Clone, Debug)]
pub enum Node {
    Block(usize),
    Loop {
        body: Part,
        /// The block that `break` leads to.
        follow: Option<usize>,
    },
}

impl Node {
    /// The block it is entered at.
    pub fn entry(&self) -> usize {
        match self {
            Node::Block(b) => *b,
            Node::Loop { body, .. } => body.nodes[0].entry(),
        }
    }
}

impl Part {
    /// The number of nodes of its largest region.
    pub fn largest(&self) -> usize {
        let inner = self.nodes.iter().filter_map(|node| match node {
            Node::Block(_) => None,
            Node::Loop { body, .. } => Some(body.largest()),
        });
        inner.fold(self.nodes.len(), usize::max)
    }

    /// The block of the function that a target of `cfg` stands for.
    pub fn block_at(&self, target: usize) -> usize {
        match target.checked_sub(self.nodes.len()) {
            Some(sink) => self.sinks[sink],
            None => self.nodes[target].entry(),
        }
    }
}

/// Blocks that will be one node.
#[derive(Clone, Copy, Debug)]
struct Piece {
    blocks: u64,
    entry: usize,
    repeats: bool,
    follow: Option<usize>,
}

/// The region being divided.
#[derive(Clone, Copy)]
struct Frame {
    members: u64,
    entry: usize,
    /// The region is the body of a loop with this follow.
    of_loop: Option<Option<usize>>,
}

impl Frame {
    /// The block whose entry is the next round.
    fn round(&self) -> Option<usize> {
        self.of_loop.map(|_| self.entry)
    }
}

struct Partitioner<'a> {
    cfg: &'a Cfg,
    /// The position of each block in reverse postorder.
    rank: Vec<usize>,
    cut: BTreeSet<(usize, usize)>,
    room: usize,
}

/// The region tree of `cfg`. `room` is how many nodes a region can have to be
/// planned; it only tells between forms that are all right.
pub fn partition(cfg: &Cfg, room: usize) -> Result<Part, Decline> {
    let mut rank = vec![0; cfg.n()];
    for (at, b) in cfg.rpo().into_iter().enumerate() {
        rank[b] = at;
    }
    let mut partitioner = Partitioner {
        cfg,
        rank,
        cut: BTreeSet::new(),
        room,
    };
    partitioner.divide(Frame {
        members: cfg.all(),
        entry: 0,
        of_loop: None,
    })
}

impl Partitioner<'_> {
    /// Where control goes on from `b` within `members`, not counting cut edges
    /// and the next round.
    fn goes_on(&self, b: usize, members: u64, round: Option<usize>) -> u64 {
        let within = self.cfg.succ(b) & members & !round.map_or(0, |h| 1 << h);
        let uncut = bits(within).filter(|&x| !self.cut.contains(&(b, x)));
        uncut.fold(0, |set, x| set | 1 << x)
    }

    /// The sets of blocks of `members` that reach each other, one after the
    /// other by their first block.
    fn circles(&self, members: u64, round: Option<usize>) -> Vec<u64> {
        let mut reach = vec![0u64; self.cfg.n()];
        for b in bits(members) {
            reach[b] = self.reached(b, members, round);
        }
        let mut found = Vec::new();
        let mut rest = members;
        while rest != 0 {
            let b = rest.trailing_zeros() as usize;
            let back = bits(reach[b]).filter(|&x| reach[x] & (1 << b) != 0);
            let circle = back.fold(0, |set, x| set | 1 << x);
            found.extend((circle != 0).then_some(circle));
            rest &= !(circle | 1 << b);
        }
        found
    }

    /// The blocks a path from `b` of one edge or more leads to.
    fn reached(&self, b: usize, members: u64, round: Option<usize>) -> u64 {
        let mut all = 0;
        let mut fresh = self.goes_on(b, members, round);
        while fresh != 0 {
            all |= fresh;
            let next = bits(fresh).fold(0, |set, x| set | self.goes_on(x, members, round));
            fresh = next & !all;
        }
        all
    }

    /// The loops of a region, outermost only, with every other cycle cut.
    fn loops(&mut self, frame: Frame) -> Vec<Piece> {
        let mut found = Vec::new();
        let mut pending = vec![frame.members];
        while let Some(members) = pending.pop() {
            for blocks in self.circles(members, frame.round()) {
                let is_entered = |&b: &usize| b == 0 || self.cfg.pred(b) & !blocks != 0;
                let entries: Vec<usize> = bits(blocks).filter(is_entered).collect();
                match entries.as_slice() {
                    &[entry] => found.push(Piece {
                        blocks,
                        entry,
                        repeats: true,
                        follow: None,
                    }),
                    _ => {
                        self.cut_into(blocks, &entries);
                        pending.push(blocks);
                    }
                }
            }
        }
        found
    }

    /// Cut the edges within `blocks` to the one of `entries` that takes the
    /// fewest, the first of them in reverse postorder.
    fn cut_into(&mut self, blocks: u64, entries: &[usize]) {
        let from_within = |b: usize| self.cfg.pred(b) & blocks;
        let price = |&&b: &&usize| (from_within(b).count_ones(), self.rank[b]);
        let head = entries.iter().min_by_key(price).copied();
        let head = head.expect("a component is entered somewhere");
        let back: Vec<_> = bits(from_within(head)).map(|b| (b, head)).collect();
        self.cut.extend(back);
    }

    /// The nodes of a region in an order in which control goes on.
    fn pieces(&mut self, frame: Frame) -> Vec<Piece> {
        let mut pieces = self.loops(frame);
        let in_loops = pieces.iter().fold(0, |set, piece| set | piece.blocks);
        pieces.extend(bits(frame.members & !in_loops).map(|b| Piece {
            blocks: 1 << b,
            entry: b,
            repeats: false,
            follow: None,
        }));
        pieces.sort_by_key(|piece| piece.entry);
        let mut ordered: Vec<Piece> = Vec::with_capacity(pieces.len());
        let mut waiting = frame.members;
        while !pieces.is_empty() {
            let next = pieces.iter().position(|piece| {
                let comes_first = |b: usize| {
                    let on = self.goes_on(b, frame.members, frame.round());
                    on & piece.blocks != 0
                };
                !bits(waiting & !piece.blocks).any(comes_first)
            });
            let piece = pieces.remove(next.expect("no cycle is left"));
            waiting &= !piece.blocks;
            ordered.push(piece);
        }
        ordered
    }

    /// The edges out of a set of blocks.
    fn leaving(&self, blocks: u64) -> impl Iterator<Item = (usize, usize)> + '_ {
        let out = move |b: usize| bits(self.cfg.succ(b) & !blocks).map(move |x| (b, x));
        bits(blocks).flat_map(out)
    }

    /// `blocks` and every piece reached only from there and not through
    /// `follow`. The pieces come in the order in which control goes on.
    fn with_tails(&self, pieces: &[Piece], blocks: u64, follow: Option<usize>) -> u64 {
        pieces.iter().fold(blocks, |held, piece| {
            let into = self.cfg.pred(piece.entry) & !piece.blocks;
            let is_ours = piece.entry != 0 && into & !held == 0 && Some(piece.entry) != follow;
            match is_ours {
                true => held | piece.blocks,
                false => held,
            }
        })
    }

    /// What `break` leads to and what the loop then holds.
    ///
    /// What is reached only from the loop and does not come back to `follow`
    /// belongs into the loop: `if (bad) return -1;` stands where it happens.
    /// Every edge out that does not lead to `follow` is a `goto`. So: as few of
    /// those as possible, then as little as possible in the loop.
    fn extent(&self, pieces: &[Piece], of: Piece) -> Piece {
        let all = self.with_tails(pieces, of.blocks, None);
        let entered: Vec<usize> = pieces
            .iter()
            .filter(|piece| piece.blocks & all & !of.blocks != 0)
            .map(|piece| piece.entry)
            .chain(self.leaving(all).map(|(_, to)| to))
            .collect();
        let candidates: BTreeSet<Option<usize>> =
            entered.into_iter().map(Some).chain([None]).collect();
        let held = candidates.into_iter().filter_map(|follow| {
            let blocks = self.with_tails(pieces, of.blocks, follow);
            let to_follow = |&(_, to): &(usize, usize)| Some(to) == follow;
            let is_led_to = follow.is_none() || self.leaving(blocks).any(|e| to_follow(&e));
            let jumps = self.leaving(blocks).filter(|e| !to_follow(e)).count();
            let size = blocks.count_ones() as usize;
            let is_too_large = blocks != of.blocks && size > self.room;
            let order = follow.map(|b| self.rank[b]);
            is_led_to.then_some(((is_too_large, jumps, size, order), follow, blocks))
        });
        let (_, follow, blocks) = (held.min_by_key(|(price, ..)| *price))
            .expect("a loop can always be left by jumping only");
        Piece {
            blocks,
            follow,
            ..of
        }
    }

    /// The region tree of `frame`.
    fn divide(&mut self, frame: Frame) -> Result<Part, Decline> {
        let ordered = self.pieces(frame);
        let mut taken = 0u64;
        let mut pieces: Vec<Piece> = Vec::with_capacity(ordered.len());
        for (at, &piece) in ordered.iter().enumerate() {
            if taken & piece.blocks != 0 {
                continue;
            }
            let piece = match piece.repeats {
                true => self.extent(&ordered[at + 1..], piece),
                false => piece,
            };
            taken |= piece.blocks;
            pieces.push(piece);
        }
        pieces.sort_by_key(|piece| (piece.entry != frame.entry, piece.entry));
        let region = Region {
            of: self,
            frame,
            pieces: &pieces,
            sinks: Vec::new(),
        };
        let (cfg, sinks) = region.graph()?;
        let nodes = pieces.iter().map(|piece| match piece.repeats {
            false => Ok(Node::Block(piece.entry)),
            true => Ok(Node::Loop {
                follow: piece.follow,
                body: self.divide(Frame {
                    members: piece.blocks,
                    entry: piece.entry,
                    of_loop: Some(piece.follow),
                })?,
            }),
        });
        Ok(Part {
            nodes: nodes.collect::<Result<_, _>>()?,
            cfg,
            sinks,
        })
    }
}

/// The graph of a region while its sinks are numbered.
struct Region<'a, 'b> {
    of: &'a Partitioner<'b>,
    frame: Frame,
    pieces: &'a [Piece],
    sinks: Vec<(Sink, usize)>,
}

impl Region<'_, '_> {
    /// The node entered at block `to`, unless that is the next round.
    fn node_at(&self, to: usize) -> Option<usize> {
        let found = self.pieces.iter().position(|piece| piece.entry == to);
        found.filter(|_| self.frame.round() != Some(to))
    }

    /// The node or sink that an edge to block `to` leads to.
    fn target(&mut self, to: usize) -> usize {
        if let Some(node) = self.node_at(to) {
            return node;
        }
        let kind = match self.frame.of_loop {
            Some(_) if to == self.frame.entry => Sink::Continue,
            Some(Some(follow)) if to == follow => Sink::Break,
            _ => Sink::Outside,
        };
        let known = self.sinks.iter().position(|&(_, block)| block == to);
        let at = known.unwrap_or_else(|| {
            self.sinks.push((kind, to));
            self.sinks.len() - 1
        });
        self.pieces.len() + at
    }

    fn term(&mut self, piece: &Piece) -> Term {
        if piece.repeats {
            let follow = piece.follow.map(|to| self.target(to));
            let elsewhere = (self.of.leaving(piece.blocks)).filter(|&(_, to)| {
                // One that leaves this region too is a jump there.
                Some(to) != piece.follow
            });
            let nodes = elsewhere.filter_map(|(_, to)| self.node_at(to));
            let jumps = nodes.fold(0, |set, node| set | 1 << node);
            return Term::Loop { follow, jumps };
        }
        match self.of.cfg.term(piece.entry) {
            Term::Br(to) => Term::Br(self.target(to)),
            Term::Cond(t, f) => Term::Cond(self.target(t), self.target(f)),
            Term::Switch(targets) => {
                Term::Switch(bits(targets).fold(0, |set, to| set | 1 << self.target(to)))
            }
            term @ (Term::Ret | Term::Loop { .. }) => term,
        }
    }

    /// The edges between nodes that only cut edges make.
    fn cut(&self) -> Vec<(usize, usize)> {
        let uncut = |b: usize, to: usize| {
            self.of.cfg.succ(b) & (1 << to) != 0 && !self.of.cut.contains(&(b, to))
        };
        let between = |&(b, to): &(usize, usize)| {
            let from = self.pieces.iter().position(|p| p.blocks & (1 << b) != 0)?;
            let node = self.node_at(to)?;
            let piece = &self.pieces[from];
            let is_inside = piece.repeats && node == from;
            let is_cut = !is_inside && !bits(piece.blocks).any(|b| uncut(b, to));
            is_cut.then_some((from, node))
        };
        self.of.cut.iter().filter_map(between).collect()
    }

    fn graph(mut self) -> Result<(Cfg, Vec<usize>), Decline> {
        // A set of targets has 64 places.
        let mut outside = 0u64;
        for piece in self.pieces {
            outside |= (self.of.leaving(piece.blocks)).fold(0, |set, (_, to)| set | 1 << to);
        }
        let ways_out = (outside & !self.frame.members).count_ones() as usize + 1;
        if self.pieces.len() + ways_out > super::cfg::MAX_BLOCKS {
            return Err(Decline::TooManyBlocks);
        }
        let pieces = self.pieces;
        let terms = pieces.iter().map(|piece| self.term(piece)).collect();
        let cut = self.cut();
        let (kinds, blocks) = self.sinks.into_iter().unzip();
        Ok((Cfg::region(terms, kinds, &cut)?, blocks))
    }
}
