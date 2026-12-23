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
