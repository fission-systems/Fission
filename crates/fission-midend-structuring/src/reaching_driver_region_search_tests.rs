//! The bounded acyclic-region search: what it selects, held to the exhaustive
//! search, and how far it walks, counted in nodes reached.

use super::{
    AcyclicRegion, AcyclicRegionFrontier, find_acyclic_region_exhaustive, search_acyclic_region,
};
use crate::collapse_graph::CollapseGraph;

/// Deterministic xorshift, so a failing graph is reproducible from its case.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// An acyclic CFG of `blocks` blocks: every edge leads to a later block, one
/// time in `far_one_in` to any of them and otherwise to one of the next three.
/// Near edges make small regions; far ones enter them from the side and
/// leave only larger regions to select.
fn generated_dag(rng: &mut Rng, blocks: usize, far_one_in: usize) -> Vec<Vec<usize>> {
    (0..blocks)
        .map(|from| {
            let later = blocks - from - 1;
            let mut successors = Vec::new();
            if later == 0 {
                return successors;
            }
            let edges = match rng.below(8) {
                0 => 0,
                1..=3 => 1,
                4..=6 => 2,
                _ => 3,
            };
            for _ in 0..edges {
                let span = if rng.below(far_one_in) == 0 {
                    later
                } else {
                    later.min(3)
                };
                let to = from + 1 + rng.below(span);
                if !successors.contains(&to) {
                    successors.push(to);
                }
            }
            successors
        })
        .collect()
}

/// An acyclic CFG in layers of one to three blocks: every block leads to one
/// or two blocks of the next layer, and every block of a layer is led to.
/// A layer of one block closes the region its predecessor layers opened, so
/// the regions here span several blocks and sit inside one another.
fn layered_dag(rng: &mut Rng, layers: usize) -> Vec<Vec<usize>> {
    let widths: Vec<usize> = (0..layers).map(|_| 1 + rng.below(3)).collect();
    let mut first = Vec::with_capacity(layers);
    let mut blocks = 0;
    for width in &widths {
        first.push(blocks);
        blocks += width;
    }
    let mut cfg = vec![Vec::new(); blocks];
    for layer in 0..layers - 1 {
        let (from, to) = (first[layer], first[layer + 1]);
        for block in from..from + widths[layer] {
            for _ in 0..1 + rng.below(2) {
                let target = to + rng.below(widths[layer + 1]);
                if !cfg[block].contains(&target) {
                    cfg[block].push(target);
                }
            }
        }
        for target in to..to + widths[layer + 1] {
            if !cfg[from..from + widths[layer]]
                .iter()
                .any(|successors| successors.contains(&target))
            {
                cfg[from + rng.below(widths[layer])].push(target);
            }
        }
    }
    cfg
}

#[test]
fn the_bounded_search_selects_the_exhaustive_region_through_every_fold() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut block_frontiers = 0usize;
    let mut virtual_exits = 0usize;
    let mut larger_than_a_diamond = 0usize;
    let mut declined = 0usize;
    for case in 0..1200 {
        let cfg = if case % 4 == 3 {
            let layers = 2 + rng.below(14);
            layered_dag(&mut rng, layers)
        } else {
            let blocks = 2 + rng.below(38);
            generated_dag(&mut rng, blocks, [8, 3, 1][case % 4])
        };
        for block_frontier_only in [false, true] {
            // Fold what is found, as the driver does: later searches then
            // run over retired slots and folded nodes.
            let mut graph = CollapseGraph::from_cfg(&cfg);
            loop {
                let (region, _) = search_acyclic_region(&graph, block_frontier_only);
                assert_eq!(
                    region,
                    find_acyclic_region_exhaustive(&graph, block_frontier_only),
                    "case {case}, block_frontier_only {block_frontier_only}, cfg {cfg:?}"
                );
                let Some(region) = region else {
                    declined += 1;
                    break;
                };
                match region.frontier {
                    AcyclicRegionFrontier::Block(_) => block_frontiers += 1,
                    AcyclicRegionFrontier::VirtualExit => virtual_exits += 1,
                }
                if region.members.len() > 3 {
                    larger_than_a_diamond += 1;
                }
                graph
                    .collapse(&region.members, region.head, Vec::new())
                    .expect("a selected region has a single entry");
            }
        }
    }
    // The comparison says nothing unless the generator reaches each outcome.
    assert_eq!(declined, 2400);
    assert!(block_frontiers > 2000, "block frontiers: {block_frontiers}");
    assert!(virtual_exits > 200, "virtual exits: {virtual_exits}");
    assert!(
        larger_than_a_diamond > 300,
        "regions of more than three members: {larger_than_a_diamond}"
    );
}

#[test]
fn a_cyclic_graph_is_declined_without_a_walk() {
    let graph = CollapseGraph::from_cfg(&[vec![1], vec![2], vec![1, 3], vec![]]);
    assert_eq!(search_acyclic_region(&graph, false), (None, 0));
    assert_eq!(find_acyclic_region_exhaustive(&graph, false), None);
}

/// `depth` conditionals, each holding the next in one arm:
/// `head -> {inner head, arm}`, `arm -> join`, `inner join -> join`.
/// The innermost is a diamond and the outermost join is the exit.
fn nested_conditionals(depth: usize) -> Vec<Vec<usize>> {
    let head = |level: usize| 3 * level;
    let arm = |level: usize| 3 * level + 1;
    let join = |level: usize| 3 * level + 2;
    let mut cfg = vec![Vec::new(); 3 * depth + 2];
    for level in 0..depth {
        cfg[head(level)] = vec![head(level + 1), arm(level)];
        cfg[arm(level)] = vec![join(level)];
        if level > 0 {
            cfg[join(level)] = vec![join(level - 1)];
        }
    }
    // The innermost conditional: two plain arms.
    let (left, right) = (3 * depth, 3 * depth + 1);
    cfg[head(depth - 1)] = vec![left, right];
    cfg[left] = vec![join(depth - 1)];
    cfg[right] = vec![join(depth - 1)];
    cfg
}

#[test]
fn an_enclosing_region_is_left_once_it_outgrows_the_best() {
    // Every head is a valid region here, each holding all the inner ones, so
    // walking them out in full reaches a number of nodes quadratic in the
    // depth: 3 + 6 + ... + 3 * depth.
    let depth = 200;
    let cfg = nested_conditionals(depth);
    let graph = CollapseGraph::from_cfg(&cfg);
    let (region, steps) = search_acyclic_region(&graph, true);
    assert!(
        steps <= 4 * cfg.len(),
        "{steps} nodes reached over {} blocks",
        cfg.len()
    );
    assert_eq!(
        region,
        Some(AcyclicRegion {
            head: 3 * (depth - 1),
            frontier: AcyclicRegionFrontier::Block(3 * (depth - 1) + 2),
            members: vec![3 * (depth - 1), 3 * depth + 1, 3 * depth],
        })
    );
}

/// `stages` diamonds in a row, each with one arm entered from a block outside
/// the row: `0 -> {first head, 1}`, `1 -> every left arm`.
fn side_entered_diamonds(stages: usize) -> Vec<Vec<usize>> {
    let head = |stage: usize| 2 + 4 * stage;
    let exit = head(stages);
    let mut cfg = vec![Vec::new(); exit + 1];
    cfg[0] = vec![head(0), 1];
    cfg[1] = (0..stages).map(|stage| head(stage) + 1).collect();
    for stage in 0..stages {
        let (left, right, join) = (head(stage) + 1, head(stage) + 2, head(stage) + 3);
        cfg[head(stage)] = vec![left, right];
        cfg[left] = vec![join];
        cfg[right] = vec![join];
        cfg[join] = vec![join + 1];
    }
    cfg
}

#[test]
fn a_side_entered_region_ends_the_search_from_its_head() {
    // No diamond is a region, and neither is anything a diamond's blocks
    // reach further down the row: the side entry stays inside. Trying every
    // frontier anyway reaches a number of nodes cubic in the row's length.
    let stages = 100;
    let cfg = side_entered_diamonds(stages);
    let graph = CollapseGraph::from_cfg(&cfg);
    let (region, steps) = search_acyclic_region(&graph, true);
    assert!(
        steps <= 8 * cfg.len(),
        "{steps} nodes reached over {} blocks",
        cfg.len()
    );
    let region = region.expect("the whole row is a region");
    assert_eq!(
        (region.head, region.frontier, region.members.len()),
        (
            0,
            AcyclicRegionFrontier::Block(4 * stages + 1),
            4 * stages + 1
        )
    );
}
