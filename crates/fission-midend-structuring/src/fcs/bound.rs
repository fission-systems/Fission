//! What a full chart must spend, known from the graph alone.
//!
//! The chart counts one rule application for every pair of a candidate of `r1`
//! and one of `r2`, for every two disjoint owned sets. Each owned set `r` keeps
//! at least these, whatever else it keeps:
//!
//! - for each block `e` of `r`: enter at `e`, leave every edge out of `r` as a
//!   pending `goto`, and let nothing follow. Any order of `r`'s blocks, each
//!   with a `goto` on every edge, starting with `e`, is such a candidate;
//! - for each edge `b -> v` out of `r`, and each block `e` of `r` that can come
//!   first when `b` comes last: the same, but `b` falls through to `v`.
//!
//! No two of these agree on `(entry, cont, ext)`, so none dominates another.
//! What dominates one of them agrees with it there and can stand in for it in
//! every larger set (Lemma M), so pruning leaves one of each. S3 drops none:
//! block by block, none costs more than the all-goto seed, which is the
//! incumbent.

use super::bitset::{BitCfg, bits, proper_submasks};

/// The fewest candidates a full chart can keep for the owned set `r`.
pub(super) fn fewest_candidates(cfg: &BitCfg, r: u64) -> u64 {
    let blocks = u64::from(r.count_ones());
    let leaving = |b| u64::from((cfg.succ(b) & !r).count_ones());
    let edges_out: u64 = bits(r).map(leaving).sum();
    blocks + edges_out * (blocks - 1).max(1)
}

/// Whether an Exact chart of `cfg` is certain to spend more than `budget`.
///
/// `false` says nothing. Every pair of owned sets looked at here costs the chart
/// at least one rule application, so this never takes more than `budget` steps,
/// and it ends as soon as the answer is known.
pub(super) fn exceeds(cfg: &BitCfg, budget: u64) -> bool {
    let mut fewest = vec![0u64];
    let mut spent = 0u64;
    for r in 1..=cfg.all() {
        fewest.push(fewest_candidates(cfg, r));
        for r1 in proper_submasks(r) {
            spent += fewest[r1 as usize] * fewest[(r ^ r1) as usize];
            if spent > budget {
                return true;
            }
        }
    }
    false
}
