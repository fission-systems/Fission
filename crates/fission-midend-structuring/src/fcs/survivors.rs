//! S1 and S2 (RFC §5.4) while the candidates of one owned set are formed.
//!
//! Keeping every candidate until the last one is formed, to sort them all by
//! certificate, was most of what planning cost. Which candidates survive does
//! not depend on the order they come in: dominance is a preorder, so they are
//! its least elements, and of those equal under it the first by [`rank`]. Only
//! two that are equal under it, and the survivors of equal cost at the end,
//! need their certificates compared.

use std::cmp::Ordering;
use std::rc::Rc;

use rustc_hash::FxHashMap;

use super::cert::Region;
use super::rules::{Cand, Shape};

/// Total order `(G, D, A, h, certificate)`; the last part makes it
/// deterministic.
pub(super) fn rank(x: &Cand, y: &Cand) -> Ordering {
    let cost = |c: &Cand| (c.cost.g, c.cost.d, c.cost.a, c.cost.h);
    (cost(x).cmp(&cost(y))).then_with(|| x.expr.cmp_canon(&y.expr))
}

/// Only candidates that agree on `(entry, cont, ext)` can dominate each other.
type Group = (usize, Option<usize>, u128);

/// For two of one group: `x` offers at least `y`'s labels and costs no more.
fn weakly_dominates(x: &Shape, y: &Shape) -> bool {
    x.top & y.top == y.top && x.cost.le(&y.cost)
}

/// One place in a group's list. It is empty once its candidate is dominated.
struct Place {
    cand: Option<Cand>,
    next: Option<usize>,
}

/// The candidates of one owned set that nothing offered so far dominates.
#[derive(Default)]
pub(super) struct Survivors {
    /// S3: what costs lexicographically more than this is not kept.
    limit: Option<(u32, u32, u32)>,
    places: Vec<Place>,
    /// The first place of each group.
    groups: FxHashMap<Group, usize>,
}

impl Survivors {
    pub(super) fn within(limit: Option<(u32, u32, u32)>) -> Survivors {
        Survivors {
            limit,
            ..Survivors::default()
        }
    }

    /// Consider a candidate; `expr` is its certificate, asked for only when it
    /// is kept or ties with one that is.
    pub(super) fn offer(&mut self, shape: Shape, expr: impl FnOnce() -> Region) {
        if self.limit.is_some_and(|limit| shape.cost.lex() > limit) {
            return;
        }
        let group = (shape.entry, shape.cont, shape.ext);
        let mut next = self.groups.get(&group).copied();
        let (mut last, mut free) = (None, None);
        while let Some(at) = next {
            let place = &mut self.places[at];
            if let Some(kept) = &mut place.cand {
                let theirs = kept.shape();
                let no_better = weakly_dominates(&shape, &theirs);
                if weakly_dominates(&theirs, &shape) {
                    if no_better {
                        keep_first(kept, expr());
                    }
                    return;
                }
                if no_better {
                    place.cand = None;
                }
            }
            if place.cand.is_none() {
                free = free.or(Some(at));
            }
            last = Some(at);
            next = place.next;
        }
        let cand = Some(shape.with(Rc::new(expr())));
        if let Some(free) = free {
            self.places[free].cand = cand;
            return;
        }
        let new = self.places.len();
        self.places.push(Place { cand, next: None });
        match last {
            Some(last) => self.places[last].next = Some(new),
            None => drop(self.groups.insert(group, new)),
        }
    }

    /// The survivors in the order of [`rank`], leaving none behind.
    pub(super) fn take_sorted(&mut self) -> Vec<Cand> {
        self.groups.clear();
        let mut all: Vec<Cand> = self.places.drain(..).filter_map(|p| p.cand).collect();
        all.sort_unstable_by(|x, y| rank(x, y).then_with(|| x.key().cmp(&y.key())));
        all
    }
}

/// Of two candidates alike but for the certificate, the first one stays.
fn keep_first(kept: &mut Cand, expr: Region) {
    if expr.cmp_canon(&kept.expr).is_lt() {
        kept.expr = Rc::new(expr);
    }
}
