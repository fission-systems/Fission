//! Bounded Pareto frontiers over structuring candidates (research prototype,
//! #1250).
//!
//! # What this is
//!
//! The structuring funnel in `fission-pcode` is offered a handful of
//! whole-function candidates, one per driver, and folds them in a fixed
//! order: a candidate replaces the current best when
//! [`StructuringQuality::improves_on_axis`] says so and it has no more jumps.
//! This module looks at two consequences of that shape.
//!
//! * The fold keeps the first of two candidates when neither improves on the
//!   other, so among mutually non-improving candidates the winner is decided
//!   by driver order rather than by the objective. (The relation itself is
//!   transitive wherever the tests looked, with one exception: on the jump
//!   axis the guard-size budget multiplies by the jumps removed, so above its
//!   fixed envelope `a` can beat `b` and `b` beat `c` without `a` beating
//!   `c`.)
//! * A candidate is one driver applied to the whole function. A function
//!   made of several regions has many more structurings than that -- one
//!   choice per region -- and the fold never sees the mixed ones.
//!
//! [`select_by_frontier`] searches that product. It walks the regions in
//! order, drops the partial combinations that cannot be admitted any more or
//! that another one dominates, optionally caps what is left, and at the end
//! takes the best combination [`admits`] lets through against the
//! whole-function baseline. It is **opt-in and unused**: no driver calls it
//! and the funnel is unchanged.
//!
//! # Why the pruning is safe
//!
//! Dropping a partial combination is only sound if it could not have finished
//! ahead. Local dominance is not assumed to compose; it follows from three
//! facts, each of which the tests check:
//!
//! 1. Every axis combines monotonically across a sequence of regions: sums
//!    for counts, maxima for depth and the largest guard
//!    ([`combine_sequential`] is checked against `measure` on concatenated
//!    bodies). So if prefix `a` is no worse than `b` on every axis, `a` plus
//!    any completion is no worse than `b` plus the same completion.
//! 2. Admission is monotone in [`dominates`]: every budget grows with the
//!    number of jumps removed and constrains an axis `dominates` compares, so
//!    whatever a dominated combination is admitted against, the dominating
//!    one is too. This needs the jump count and every budgeted axis in the
//!    order, not just the objective. The node estimate *rewards* jumps (its
//!    fitted coefficient for them is negative), so pruning on the objective
//!    alone keeps exactly the jump-heavy prefixes the jump gate will refuse;
//!    the tests show that shortcut ending with nothing admitted.
//! 3. The objective is one of the dominance axes, so the best admitted
//!    combination is never dominated by a worse one.
//!
//! The infeasibility test (`cannot_be_admitted`) is a bound of the same kind:
//! a partial combination is dropped when even the axis-wise best case of
//! everything still to come would not be admitted.
//!
//! With no cap the result therefore equals exhaustive search, with or without
//! the infeasibility test. With a cap it may not; the tests report by how
//! much, and that the infeasibility test is what keeps a small cap useful.
//!
//! # Hard gates
//!
//! Nothing here weakens a gate. Switch count, empty `if` shells, the jump
//! gate and every budget are decided by [`admits`] on the final combination;
//! this module only decides which combinations get that far.
//!
//! # What the evaluation says, and what it does not
//!
//! On generated functions of one to four acyclic regions, with six
//! alternatives per region whose executions are checked against the graph:
//!
//! * Starting from unstructured regions on the jump axis, with short blocks:
//!   the search finds nothing the existing fold over one-driver-everywhere
//!   candidates does not, and nothing a region choosing for itself does not.
//! * The same with an occasional long block, so that copying is not free:
//!   the best combination is a mix no single driver produces in about one
//!   function in a hundred, and a region choosing alone misses it more often
//!   than that, because what one region may spend another region earns.
//! * Starting from jump-free regions on the node estimate, few functions
//!   have anything to gain at all; where one does, a driver applied
//!   everywhere usually loses in another region what it gains in the first,
//!   so the fold keeps the baseline and a per-region choice does not.
//! * The uncapped frontier grows quickly with the number of regions; the
//!   default cap of sixteen gave the same result on everything it could be
//!   compared on, provided infeasible combinations are dropped first.
//!
//! This is a search procedure evaluated on synthetic regions. It carries **no
//! decompiler-quality claim**: nothing was measured on a corpus row, and
//! several things a production use would need are not established here --
//! whether real functions split into regions that can be structured
//! independently, what producing several alternatives per region costs, and
//! how regions nested inside one another combine (only sequences are
//! modelled). A candidate also has one measurement here where the funnel
//! takes two, before and after cleanup.

use crate::structuring_quality::{SelectionAxis, StructuringQuality};

#[cfg(test)]
mod tests;

/// The quantity the layer minimises under `axis`.
pub fn objective(quality: &StructuringQuality, axis: SelectionAxis) -> i64 {
    match axis {
        SelectionAxis::NodeEstimate => quality.estimated_cfg_nodes_x100(),
        SelectionAxis::Jumps => quality.gotos as i64,
    }
}

/// What a body measures as when `second` follows `first` at the same nesting
/// level: counts add, depth and the largest single guard take the maximum.
pub fn combine_sequential(
    first: &StructuringQuality,
    second: &StructuringQuality,
) -> StructuringQuality {
    StructuringQuality {
        gotos: first.gotos + second.gotos,
        switches: first.switches + second.switches,
        empty_if_shells: first.empty_if_shells + second.empty_if_shells,
        nesting_depth: first.nesting_depth.max(second.nesting_depth),
        guard_formula_size: first.guard_formula_size + second.guard_formula_size,
        max_guard_formula_size: first
            .max_guard_formula_size
            .max(second.max_guard_formula_size),
        guard_branch_terms: first.guard_branch_terms + second.guard_branch_terms,
        conditionals: first.conditionals + second.conditionals,
        loops: first.loops + second.loops,
        select_terms: first.select_terms + second.select_terms,
        statements: first.statements + second.statements,
    }
}

/// Is `a` at least as good as `b` on every axis and better on one?
///
/// The axes are everything admission or either objective reads: jumps, the
/// node estimate, switches (more is better), empty shells, depth, both guard
/// sizes, short-circuit terms and statements. Jumps are an axis in their own
/// right, not just through the node estimate; see the module docs.
pub fn dominates(a: &StructuringQuality, b: &StructuringQuality) -> bool {
    let lower = [
        (a.gotos as i64, b.gotos as i64),
        (a.estimated_cfg_nodes_x100(), b.estimated_cfg_nodes_x100()),
        (a.empty_if_shells as i64, b.empty_if_shells as i64),
        (a.nesting_depth as i64, b.nesting_depth as i64),
        (a.guard_formula_size as i64, b.guard_formula_size as i64),
        (
            a.max_guard_formula_size as i64,
            b.max_guard_formula_size as i64,
        ),
        (a.guard_branch_terms as i64, b.guard_branch_terms as i64),
        (a.statements as i64, b.statements as i64),
        // More switches is better.
        (b.switches as i64, a.switches as i64),
    ];
    lower.iter().all(|(x, y)| x <= y) && lower.iter().any(|(x, y)| x < y)
}

/// Would the funnel let `candidate` replace `baseline`?
///
/// This is the part of the funnel's test that is a function of the two
/// measurements: `improves_on_axis`, and no more jumps than the incumbent. The
/// funnel applies the second to the bodies after cleanup; here a candidate
/// has one measurement, which stands for both. Its two remaining gates (the
/// post-layout jump count and, for hierarchical candidates, proportional
/// growth of the largest guard) are not modelled.
pub fn admits(
    candidate: &StructuringQuality,
    baseline: &StructuringQuality,
    axis: SelectionAxis,
) -> bool {
    candidate.improves_on_axis(baseline, axis) && candidate.gotos <= baseline.gotos
}

/// The existing funnel, reduced to its quality relation: fold the candidates
/// in the order given, replacing the current best whenever [`admits`] lets
/// the next one. Returns the index of the winner, or `None` when the baseline
/// stands.
pub fn select_greedy(
    baseline: &StructuringQuality,
    candidates: &[StructuringQuality],
    axis: SelectionAxis,
) -> Option<usize> {
    let mut best = *baseline;
    let mut winner = None;
    for (index, candidate) in candidates.iter().enumerate() {
        if admits(candidate, &best, axis) {
            best = *candidate;
            winner = Some(index);
        }
    }
    winner
}

/// Knobs for [`select_by_frontier`].
#[derive(Debug, Clone, Copy)]
pub struct FrontierConfig {
    /// Most partial combinations kept after each region; `usize::MAX` for no
    /// cap, which makes the search exact.
    pub cap: usize,
    /// Drop a partial combination as soon as no completion of it can be
    /// admitted. Never changes the result of an uncapped search; under a cap
    /// it keeps the slots for combinations that can still win.
    pub prune_infeasible: bool,
}

impl Default for FrontierConfig {
    fn default() -> Self {
        Self {
            cap: 16,
            prune_infeasible: true,
        }
    }
}

/// Work accounting for one search.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FrontierStats {
    /// Partial combinations formed (frontier size times region candidates,
    /// summed over regions).
    pub combinations_formed: usize,
    /// Combinations dropped because another dominated them.
    pub dominated: usize,
    /// Combinations dropped because no completion could be admitted.
    pub infeasible: usize,
    /// Combinations dropped by the cap.
    pub capped: usize,
    /// Largest frontier kept after any region.
    pub largest_frontier: usize,
    /// Complete combinations that [`admits`] let through.
    pub admitted: usize,
}

/// The outcome of a frontier search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontierSelection {
    /// Chosen candidate index per region; `None` when no combination is
    /// admitted and the baseline stands.
    pub choice: Option<Vec<usize>>,
    /// What the chosen combination measures as (the baseline when none).
    pub quality: StructuringQuality,
    pub stats: FrontierStats,
}

/// A deterministic total order for trimming and for the final pick: the
/// objective first, then every other axis [`dominates`] compares, then the
/// choice itself, so equal qualities are told apart the same way every time.
///
/// Because the key is made only of axes on which a dominating quality is no
/// worse, a quality always ranks before anything it dominates; the frontier
/// sweep below relies on that.
fn rank(
    quality: &StructuringQuality,
    choice: &[usize],
    axis: SelectionAxis,
) -> (i64, [i64; 9], Vec<usize>) {
    (
        objective(quality, axis),
        [
            quality.gotos as i64,
            quality.guard_branch_terms as i64,
            quality.statements as i64,
            quality.nesting_depth as i64,
            quality.guard_formula_size as i64,
            quality.max_guard_formula_size as i64,
            quality.empty_if_shells as i64,
            quality.estimated_cfg_nodes_x100(),
            // More switches is better.
            -(quality.switches as i64),
        ],
        choice.to_vec(),
    )
}

/// The best the regions from some point on can still contribute, taken axis
/// by axis. No single completion need achieve all of it at once, so it is a
/// bound, not a candidate.
#[derive(Clone, Copy)]
struct Remaining {
    /// Every lower-is-better axis at the least any completion adds, switches
    /// at the most.
    quality: StructuringQuality,
    /// The least the objective can still grow by.
    objective: i64,
}

/// `remaining[i]` bounds what regions `i..` can add; the last entry is the
/// empty completion.
fn remaining_bounds(regions: &[Vec<StructuringQuality>], axis: SelectionAxis) -> Vec<Remaining> {
    // The objective of a sequence is the sum of its parts' objectives less
    // this constant once per join: both objectives are affine in the counts.
    let zero = objective(&StructuringQuality::default(), axis);
    let mut bounds = vec![Remaining {
        quality: StructuringQuality::default(),
        objective: 0,
    }];
    for candidates in regions.iter().rev() {
        let least = |axis_of: fn(&StructuringQuality) -> usize| {
            candidates.iter().map(axis_of).min().unwrap_or(0)
        };
        let best_here = StructuringQuality {
            gotos: least(|q| q.gotos),
            switches: candidates.iter().map(|q| q.switches).max().unwrap_or(0),
            empty_if_shells: least(|q| q.empty_if_shells),
            nesting_depth: least(|q| q.nesting_depth),
            guard_formula_size: least(|q| q.guard_formula_size),
            max_guard_formula_size: least(|q| q.max_guard_formula_size),
            guard_branch_terms: least(|q| q.guard_branch_terms),
            conditionals: least(|q| q.conditionals),
            loops: least(|q| q.loops),
            select_terms: least(|q| q.select_terms),
            statements: least(|q| q.statements),
        };
        let least_objective = candidates
            .iter()
            .map(|q| objective(q, axis) - zero)
            .min()
            .unwrap_or(0);
        let after = bounds.last().expect("seeded with the empty completion");
        bounds.push(Remaining {
            quality: combine_sequential(&best_here, &after.quality),
            objective: least_objective + after.objective,
        });
    }
    bounds.reverse();
    bounds
}

/// Can no completion of `partial` be admitted against `baseline`?
///
/// Sound, not complete: it answers `true` only when a bound rules every
/// completion out. The jump axis is tested with [`admits`] itself on the
/// axis-wise best case, which is right because that relation only tightens as
/// any axis it reads gets worse. The node estimate is not monotone in the
/// jump count, so that axis is tested on its own bound and the gates that do
/// not involve it; its short-circuit budget is left to the final check.
fn cannot_be_admitted(
    partial: &StructuringQuality,
    remaining: &Remaining,
    baseline: &StructuringQuality,
    axis: SelectionAxis,
) -> bool {
    let best_case = combine_sequential(partial, &remaining.quality);
    if objective(partial, axis) + remaining.objective >= objective(baseline, axis) {
        return true;
    }
    match axis {
        SelectionAxis::Jumps => !admits(&best_case, baseline, axis),
        SelectionAxis::NodeEstimate => {
            best_case.gotos > baseline.gotos
                || best_case.switches < baseline.switches
                || best_case.empty_if_shells > baseline.empty_if_shells
        }
    }
}

/// Choose one candidate per region so that the whole function is best under
/// `axis` among the combinations [`admits`] lets through against the
/// combination of `baselines`.
///
/// `regions[i]` are the alternatives for region `i`; `baselines[i]` is what
/// region `i` measures as today. The regions are taken to follow one another
/// at one nesting level ([`combine_sequential`]).
pub fn select_by_frontier(
    baselines: &[StructuringQuality],
    regions: &[Vec<StructuringQuality>],
    axis: SelectionAxis,
    config: FrontierConfig,
) -> FrontierSelection {
    let baseline = baselines
        .iter()
        .fold(StructuringQuality::default(), |acc, region| {
            combine_sequential(&acc, region)
        });
    let mut stats = FrontierStats::default();
    if baselines.len() != regions.len() {
        return FrontierSelection {
            choice: None,
            quality: baseline,
            stats,
        };
    }
    let remaining = remaining_bounds(regions, axis);

    // Partial combinations: what the regions so far measure as, and how.
    let mut frontier: Vec<(StructuringQuality, Vec<usize>)> =
        vec![(StructuringQuality::default(), Vec::new())];
    for (position, candidates) in regions.iter().enumerate() {
        let mut next: Vec<(StructuringQuality, Vec<usize>)> =
            Vec::with_capacity(frontier.len() * candidates.len());
        for (partial, choice) in &frontier {
            for (index, candidate) in candidates.iter().enumerate() {
                let quality = combine_sequential(partial, candidate);
                stats.combinations_formed += 1;
                if config.prune_infeasible
                    && cannot_be_admitted(&quality, &remaining[position + 1], &baseline, axis)
                {
                    stats.infeasible += 1;
                    continue;
                }
                let mut extended = choice.clone();
                extended.push(index);
                next.push((quality, extended));
            }
        }

        // Keep what nothing dominates. In rank order a quality comes before
        // everything it dominates, so one pass is enough; equal qualities are
        // kept once, the one that ranks first, so duplicates cannot fill the
        // cap.
        next.sort_by_cached_key(|(quality, choice)| rank(quality, choice, axis));
        let mut kept: Vec<(StructuringQuality, Vec<usize>)> = Vec::new();
        for (quality, choice) in next {
            let redundant = kept
                .iter()
                .any(|(other, _)| *other == quality || dominates(other, &quality));
            if redundant {
                stats.dominated += 1;
            } else {
                kept.push((quality, choice));
            }
        }
        if kept.len() > config.cap.max(1) {
            stats.capped += kept.len() - config.cap.max(1);
            kept.truncate(config.cap.max(1));
        }
        stats.largest_frontier = stats.largest_frontier.max(kept.len());
        frontier = kept;
    }

    let mut best: Option<(StructuringQuality, Vec<usize>)> = None;
    for (quality, choice) in frontier {
        if !admits(&quality, &baseline, axis) {
            continue;
        }
        stats.admitted += 1;
        let better = best.as_ref().is_none_or(|(best_quality, best_choice)| {
            rank(&quality, &choice, axis) < rank(best_quality, best_choice, axis)
        });
        if better {
            best = Some((quality, choice));
        }
    }
    match best {
        Some((quality, choice)) => FrontierSelection {
            choice: Some(choice),
            quality,
            stats,
        },
        None => FrontierSelection {
            choice: None,
            quality: baseline,
            stats,
        },
    }
}
