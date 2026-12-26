use super::*;

fn build_predecessor_index_map(successors: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let mut predecessors = vec![Vec::new(); successors.len()];
    for (from, targets) in successors.iter().enumerate() {
        for &to in targets {
            predecessors[to].push(from);
        }
    }
    predecessors
}

/// Textbook dominator-set dataflow (`Dom(entry) = {entry}`,
/// `Dom(n) = {n} ∪ ⋂ Dom(p)` over predecessors `p`), iterated to a fixed
/// point from the all-nodes set. The immediate dominator of `n` is the strict
/// dominator with the largest dominator set. It shares no code with Cooper's
/// algorithm in `ImmDomTree`, so it serves as an independent reference.
fn reference_immediate_dominators(successors: &[Vec<usize>], entry: usize) -> Vec<Option<usize>> {
    let node_count = successors.len();
    let predecessors = build_predecessor_index_map(successors);
    let all: Vec<bool> = vec![true; node_count];
    let mut dom: Vec<Vec<bool>> = vec![all; node_count];
    dom[entry] = (0..node_count).map(|i| i == entry).collect();

    let mut changed = true;
    while changed {
        changed = false;
        for n in (0..node_count).filter(|&n| n != entry) {
            let mut next = vec![true; node_count];
            for &p in &predecessors[n] {
                for (slot, &bit) in next.iter_mut().zip(&dom[p]) {
                    *slot &= bit;
                }
            }
            next[n] = true;
            if next != dom[n] {
                dom[n] = next;
                changed = true;
            }
        }
    }

    let set_size = |n: usize| dom[n].iter().filter(|&&bit| bit).count();
    (0..node_count)
        .map(|n| {
            (0..node_count)
                .filter(|&d| d != n && dom[n][d])
                .max_by_key(|&d| set_size(d))
        })
        .collect()
}

#[test]
fn cfg_analysis_classifies_diamond_edges() {
    let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
    let predecessors = build_predecessor_index_map(&successors);

    let analysis = CfgAnalysis::analyze(&successors, &predecessors);

    assert_eq!(analysis.class_of(0, 1), Some(EdgeClass::Tree));
    assert_eq!(analysis.class_of(0, 2), Some(EdgeClass::Tree));
    assert_eq!(analysis.class_of(1, 3), Some(EdgeClass::Tree));
    assert_eq!(analysis.class_of(2, 3), Some(EdgeClass::Cross));
    assert_eq!(analysis.count_class(EdgeClass::Back), 0);

    let tree = ImmPostDomTree::compute(&successors, &predecessors);
    assert_eq!(tree.merge_point_for_two_arms(1, 2), Some(3));
}

#[test]
fn cfg_analysis_classifies_single_loop_back_edge() {
    let successors = vec![vec![1], vec![2], vec![1, 3], vec![]];
    let predecessors = build_predecessor_index_map(&successors);

    let analysis = CfgAnalysis::analyze(&successors, &predecessors);

    assert_eq!(analysis.class_of(2, 1), Some(EdgeClass::Back));
    assert_eq!(analysis.count_class(EdgeClass::Back), 1);
}

#[test]
fn cfg_analysis_classifies_multi_header_scc_with_back_and_cross_edges() {
    let successors = vec![vec![1, 2], vec![2], vec![1, 3], vec![]];
    let predecessors = build_predecessor_index_map(&successors);

    let analysis = CfgAnalysis::analyze(&successors, &predecessors);

    assert_eq!(analysis.class_of(2, 1), Some(EdgeClass::Back));
    assert_eq!(analysis.class_of(1, 2), Some(EdgeClass::Tree));
    assert!(analysis.count_class(EdgeClass::Back) >= 1);
}

#[test]
fn dom_tree_finds_nearest_common_dominator_for_diamond() {
    let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
    let predecessors = build_predecessor_index_map(&successors);
    let dom = DomTree::analyze(&successors, &predecessors);

    assert!(dom.dominates(0, 1));
    assert!(dom.dominates(0, 2));
    assert_eq!(dom.nearest_common_dominator(&[1, 2]), Some(0));
    assert_eq!(dom.nearest_common_dominator(&[3, 2]), Some(0));
}

#[test]
fn postdom_tree_finds_common_postdominator_for_diamond() {
    let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
    let predecessors = build_predecessor_index_map(&successors);
    let postdom = PostDomTree::analyze(&successors, &predecessors);

    assert_eq!(postdom.nearest_common_postdominator(&[1, 2]), Some(3));
    assert_eq!(postdom.nearest_common_postdominator(&[0, 1]), Some(3));
}

#[test]
fn imm_dom_tree_and_dominance_frontier_match_diamond_shape() {
    // 0 -> {1,2}; 1 -> 3; 2 -> 3; 3 -> []
    let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
    let predecessors = build_predecessor_index_map(&successors);
    let imm_dom = ImmDomTree::compute(&successors, &predecessors);
    let df = DominanceFrontier::compute(&predecessors, &imm_dom);

    assert_eq!(imm_dom.immediate_dominator(1), Some(0));
    assert_eq!(imm_dom.immediate_dominator(2), Some(0));
    assert_eq!(imm_dom.immediate_dominator(3), Some(0));
    assert!(df.contains(1, 3));
    assert!(df.contains(2, 3));
    assert!(!df.contains(0, 3));
}

/// Cross-check immediate dominators against an independent reference
/// (dominator-set dataflow). This test used `petgraph` until the extraction
/// into this crate disabled it; the dev-dependency was then dropped as unused.
#[test]
fn imm_dom_matches_reference_dataflow_diamond() {
    let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
    let predecessors = build_predecessor_index_map(&successors);
    let imm_dom = ImmDomTree::compute(&successors, &predecessors);

    let reference = reference_immediate_dominators(&successors, 0);
    assert_eq!(reference, vec![None, Some(0), Some(0), Some(0)]);
    for (i, expected) in reference.into_iter().enumerate() {
        assert_eq!(
            imm_dom.immediate_dominator(i),
            expected,
            "immediate dominator mismatch at node {i}"
        );
    }
}

#[test]
fn dominance_frontier_empty_for_linear_chain() {
    // 0 -> 1 -> 2 -> 3 -> []
    let successors = vec![vec![1], vec![2], vec![3], vec![]];
    let predecessors = build_predecessor_index_map(&successors);
    let imm_dom = ImmDomTree::compute(&successors, &predecessors);
    let df = DominanceFrontier::compute(&predecessors, &imm_dom);

    for idx in 0..successors.len() {
        let frontier = df.of(idx).expect("frontier entry must exist");
        assert!(frontier.is_empty());
    }
}

#[test]
fn scc_analysis_identifies_irreducible_multi_header_component() {
    let successors = vec![vec![1, 2], vec![3], vec![3], vec![1, 2], vec![]];
    let predecessors = build_predecessor_index_map(&successors);
    let scc = SccAnalysis::analyze(&successors, &predecessors);

    assert!(scc.component_count() >= 2);
    assert_eq!(scc.irreducible_count(), 1);
    assert_eq!(scc.irreducible_header_total_count(), 2);
    let irr = &scc.irreducible_components()[0];
    assert_eq!(irr.headers, vec![1, 2]);
}

#[test]
fn scc_analysis_does_not_mark_single_header_loop_irreducible() {
    let successors = vec![vec![1], vec![2], vec![1, 3], vec![]];
    let predecessors = build_predecessor_index_map(&successors);
    let scc = SccAnalysis::analyze(&successors, &predecessors);

    assert_eq!(scc.irreducible_count(), 0);
}

// ── ImmPostDomTree (Cooper algorithm) tests ────────────────────────────────

#[test]
fn imm_postdom_diamond_follow_is_join() {
    // 0 → {1, 2}; 1 → 3; 2 → 3; 3 → []
    let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
    let predecessors = build_predecessor_index_map(&successors);
    let ipd = ImmPostDomTree::compute(&successors, &predecessors);

    // Follow block of the branch at 0 should be 3 (join point).
    assert_eq!(ipd.nearest_common_postdominator(&[1, 2]), Some(3));
    // idom of 1 and 2 is 3.
    assert_eq!(ipd.immediate_postdominator(1), Some(3));
    assert_eq!(ipd.immediate_postdominator(2), Some(3));
    // idom of 3 is itself (exit node has no strict postdominator).
    assert_eq!(ipd.immediate_postdominator(3), None);
}

#[test]
fn imm_postdom_linear_chain() {
    // 0 → 1 → 2 → 3 → []
    let successors = vec![vec![1], vec![2], vec![3], vec![]];
    let predecessors = build_predecessor_index_map(&successors);
    let ipd = ImmPostDomTree::compute(&successors, &predecessors);

    assert_eq!(ipd.immediate_postdominator(0), Some(1));
    assert_eq!(ipd.immediate_postdominator(2), Some(3));
    assert_eq!(ipd.immediate_postdominator(3), None);
}

#[test]
fn imm_postdom_nested_diamond() {
    // 0 → {1, 2}; 1 → {3, 4}; 3 → 5; 4 → 5; 2 → 5; 5 → []
    let successors = vec![
        vec![1, 2], // 0
        vec![3, 4], // 1
        vec![5],    // 2
        vec![5],    // 3
        vec![5],    // 4
        vec![],     // 5
    ];
    let predecessors = build_predecessor_index_map(&successors);
    let ipd = ImmPostDomTree::compute(&successors, &predecessors);

    // Follow for outer branch (0): common postdom of {1,2} = 5.
    assert_eq!(ipd.nearest_common_postdominator(&[1, 2]), Some(5));
    // Follow for inner branch (1): common postdom of {3,4} = 5.
    assert_eq!(ipd.nearest_common_postdominator(&[3, 4]), Some(5));
}

#[test]
fn imm_postdom_single_node_is_none() {
    let successors: Vec<Vec<usize>> = vec![vec![]];
    let predecessors = build_predecessor_index_map(&successors);
    let ipd = ImmPostDomTree::compute(&successors, &predecessors);
    assert_eq!(ipd.immediate_postdominator(0), None);
}

#[test]
fn scc_analysis_reports_irreducible_membership_by_node() {
    let successors = vec![vec![1, 2], vec![3], vec![3], vec![1, 2], vec![]];
    let predecessors = build_predecessor_index_map(&successors);
    let scc = SccAnalysis::analyze(&successors, &predecessors);

    assert!(scc.is_irreducible_node(1));
    assert!(scc.is_irreducible_node(2));
    assert!(scc.is_irreducible_node(3));
    assert!(!scc.is_irreducible_node(0));
    assert!(!scc.is_irreducible_node(4));
}

/// The follow blocks the facts hand out are the ones `compute_follow_blocks`
/// computes, for a diamond, a nested diamond, a loop with an exit and a
/// two-level branch whose arms return.
#[test]
fn memoized_follow_blocks_are_the_computed_ones() {
    let cfgs: [Vec<Vec<usize>>; 4] = [
        vec![vec![1, 2], vec![3], vec![3], vec![]],
        vec![
            vec![1, 5],
            vec![2, 3],
            vec![4],
            vec![4],
            vec![6],
            vec![6],
            vec![],
        ],
        vec![vec![1], vec![2, 4], vec![3], vec![1], vec![]],
        vec![vec![1, 2], vec![3, 4], vec![5], vec![], vec![], vec![]],
    ];
    let mut with_follow = 0;
    for successors in cfgs {
        let predecessors = build_predecessor_index_map(&successors);
        let facts = CfgFactCache::analyze(&successors, &predecessors);
        let expected = compute_follow_blocks(&successors, &predecessors, &facts, successors.len());
        let follow = facts.follow_blocks(&successors, &predecessors, successors.len());
        assert_eq!(&follow[..], &expected[..], "{successors:?}");
        with_follow += expected.iter().flatten().count();
    }
    assert!(
        with_follow >= 3,
        "the CFGs have follow blocks: {with_follow}"
    );
}

/// One computation serves every copy of the facts, including a copy made
/// before the first question, as a builder fork is.
#[test]
fn follow_blocks_are_computed_once_for_all_copies_of_the_facts() {
    let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
    let predecessors = build_predecessor_index_map(&successors);
    let facts = CfgFactCache::analyze(&successors, &predecessors);
    let copy = facts.clone();

    let first = facts.follow_blocks(&successors, &predecessors, successors.len());
    let again = facts.follow_blocks(&successors, &predecessors, successors.len());
    let from_copy = copy.follow_blocks(&successors, &predecessors, successors.len());

    assert!(std::sync::Arc::ptr_eq(&first, &again));
    assert!(std::sync::Arc::ptr_eq(&first, &from_copy));
    assert_eq!(facts, copy);
}

/// Facts asked about a CFG other than the one they answered first compute
/// the answer for that CFG: the kept one is not handed out for it.
#[test]
fn follow_blocks_of_another_cfg_are_not_the_kept_ones() {
    let successors = vec![vec![1, 2], vec![3], vec![3], vec![4], vec![]];
    let predecessors = build_predecessor_index_map(&successors);
    let facts = CfgFactCache::analyze(&successors, &predecessors);
    let kept = facts.follow_blocks(&successors, &predecessors, successors.len());
    assert_eq!(kept[0], Some(3));

    // The same blocks with the branch moved one block down, asked of the
    // same (now stale) facts, as a host that edits edges in place would.
    let moved = vec![vec![1], vec![2, 3], vec![4], vec![4], vec![]];
    let moved_predecessors = build_predecessor_index_map(&moved);
    let expected = compute_follow_blocks(&moved, &moved_predecessors, &facts, moved.len());
    let follow = facts.follow_blocks(&moved, &moved_predecessors, moved.len());
    assert_eq!(&follow[..], &expected[..]);
    assert_ne!(&follow[..], &kept[..]);

    // A different block count alone is a different question too.
    let expected = compute_follow_blocks(&successors, &predecessors, &facts, 1);
    let follow = facts.follow_blocks(&successors, &predecessors, 1);
    assert_eq!(&follow[..], &expected[..]);
    assert_ne!(follow.len(), kept.len());
}

/// `0 -> 1 -> 0`, and an unreachable `2 -> 1`. Block 0 has a predecessor, so
/// `compute` takes block 2 for the only root.
#[test]
fn from_entry_ignores_other_roots() {
    let successors = vec![vec![1], vec![0], vec![1]];
    let predecessors = build_predecessor_index_map(&successors);
    let tree = ImmDomTree::from_entry(0, &successors, &predecessors);
    let idoms = [0, 1, 2].map(|b| tree.immediate_dominator(b));
    assert_eq!(idoms, [None, Some(0), None]);

    let all_roots = ImmDomTree::compute(&successors, &predecessors);
    assert_eq!(all_roots.immediate_dominator(1), Some(2));
}

/// `from_entry` takes at most four steps up the tree for each block of
/// `successors`, and gives what `compute` gives.
fn assert_climbs_little(shape: &str, successors: &[Vec<usize>]) {
    let predecessors = build_predecessor_index_map(successors);
    let before = dom::CLIMBED.get();
    let tree = ImmDomTree::from_entry(0, successors, &predecessors);
    let steps = dom::CLIMBED.get() - before;
    let blocks = successors.len();
    assert!(
        steps <= 4 * blocks,
        "{shape}: {steps} steps, {blocks} blocks"
    );
    assert_eq!(tree, ImmDomTree::compute(successors, &predecessors));
}

/// Shapes on which climbing the tree once per edge, as `compute` does, takes a
/// number of steps that is quadratic in the blocks.
#[test]
fn from_entry_takes_few_steps_up_the_tree() {
    for n in [512, 1_024, 2_048] {
        // `if (bad) goto cleanup;` in a row.
        let row = (0..n).map(|b| vec![b + 1, n + 1]);
        assert_climbs_little(
            "tests",
            &row.chain([vec![n + 1], vec![]]).collect::<Vec<_>>(),
        );

        // The same, but a last `switch` leads to all those exits as well.
        let row = (0..n).map(|b| vec![b + 1, n + 1 + b]);
        let last = (0..n).map(|b| n + 1 + b).collect();
        let exits = vec![vec![]; n];
        let shallow_and_deep: Vec<Vec<usize>> = row.chain([last]).chain(exits).collect();
        assert_climbs_little("shallow and deep", &shallow_and_deep);

        // `while (c) { if (bad) goto cleanup; .. }` in a row.
        let one = |i: usize| {
            [
                vec![3 * i + 1, 3 * i + 3],
                vec![3 * i + 2, 3 * n + 1],
                vec![3 * i],
            ]
        };
        let loops: Vec<Vec<usize>> = (0..n).flat_map(one).chain([vec![], vec![]]).collect();
        assert_climbs_little("loops", &loops);

        // Loops in one another: the heads, then the blocks that repeat them.
        let heads = (0..n).map(|b| vec![b + 1]);
        let repeats = (0..n).map(|i| vec![n - 1 - i, n + i + 1]);
        let nest: Vec<Vec<usize>> = heads.chain(repeats).chain([vec![]]).collect();
        assert_climbs_little("nested loops", &nest);
    }
}

#[test]
fn from_entry_gives_the_reference_tree() {
    let mut state = 0xB7E1_5162_8AED_2A6Bu64;
    let mut below = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    for round in 0..400 {
        let n = 2 + round % 30;
        // Every block is entered from one before it; the other edges go anywhere.
        let mut successors = vec![Vec::new(); n];
        for b in 1..n {
            successors[below(b)].push(b);
        }
        for _ in 0..below(2 * n) {
            let (from, to) = (below(n), below(n));
            if !successors[from].contains(&to) {
                successors[from].push(to);
            }
        }
        let predecessors = build_predecessor_index_map(&successors);
        let tree = ImmDomTree::from_entry(0, &successors, &predecessors);
        let idoms: Vec<Option<usize>> = (0..n).map(|b| tree.immediate_dominator(b)).collect();
        let want = reference_immediate_dominators(&successors, 0);
        assert_eq!(idoms, want, "{successors:?}");
    }
}
