//! SESE region discovery and hierarchical structuring (ADR 0012 free owner).

use crate::HashMap;
use crate::HashSet;
use crate::cfg_analysis::util::compute_rpo;
use crate::cfg_analysis::{DomTree, PostDomTree};
use crate::host::StructuringHost;
use crate::linear_recovery::build_linear_sese_child_fallback;
use crate::regions::{RegionKind, RegionProof};
use crate::sese_driver::build_sese_region_body;
use fission_midend_core::ir::MlilPreviewError;
use fission_midend_prehir::PreHirStmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeseRegion {
    pub entry: usize,
    pub exit: usize,
    pub members: HashSet<usize>,
    pub children: Vec<SeseRegion>,
}

pub struct SeseRegionTree {
    pub root: SeseRegion,
}

/// Computes RPO (Reverse Post-Order) mapping for node indexing order checking.
pub fn compute_rpo_map(successors: &[Vec<usize>]) -> Vec<usize> {
    let mut rpo_map = vec![usize::MAX; successors.len()];
    if successors.is_empty() {
        return rpo_map;
    }
    let post_order = compute_rpo(0, successors, successors.len());
    for (pos, &n) in post_order.iter().enumerate() {
        if n < rpo_map.len() {
            rpo_map[n] = pos;
        }
    }
    rpo_map
}

/// Identifies all valid SESE regions in the CFG.
pub fn find_sese_regions(
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    dom: &DomTree,
    postdom: &PostDomTree,
) -> Vec<SeseRegion> {
    let n = successors.len();
    let rpo_map = compute_rpo_map(successors);
    let mut regions = Vec::new();

    for u in 0..n {
        let Some(pdom_set) = postdom.postdominators().get(&u) else {
            continue;
        };
        for &v in pdom_set.iter() {
            if u == v {
                continue;
            }
            if !dom.dominates(u, v) {
                continue;
            }
            if rpo_map[u] >= rpo_map[v] {
                continue;
            }

            let mut members = HashSet::default();
            let mut queue = vec![u];
            let mut visited = HashSet::default();
            visited.insert(u);
            let mut reaches_exit = false;

            while let Some(curr) = queue.pop() {
                if curr == v {
                    reaches_exit = true;
                    continue;
                }
                members.insert(curr);
                if let Some(succs) = successors.get(curr) {
                    for &succ in succs {
                        if visited.insert(succ) {
                            queue.push(succ);
                        }
                    }
                }
            }

            if !reaches_exit || members.is_empty() {
                continue;
            }

            let mut side_entry = false;
            for &w in &members {
                if w == u {
                    continue;
                }
                if let Some(preds) = predecessors.get(w) {
                    for &p in preds {
                        if !members.contains(&p) {
                            side_entry = true;
                            break;
                        }
                    }
                }
                if side_entry {
                    break;
                }
            }
            if side_entry {
                continue;
            }

            let mut side_exit = false;
            for &w in &members {
                if let Some(succs) = successors.get(w) {
                    for &s in succs {
                        if s != v && !members.contains(&s) {
                            side_exit = true;
                            break;
                        }
                    }
                }
                if side_exit {
                    break;
                }
            }
            if side_exit {
                continue;
            }

            regions.push(SeseRegion {
                entry: u,
                exit: v,
                members,
                children: Vec::new(),
            });
        }
    }
    regions
}

/// Partitions `candidates` into (accepted, rejected) against `bound_members`,
/// where `accepted` is a pairwise-*disjoint* subset of the candidates that
/// are themselves proper subsets of `bound_members`.
///
/// A valid SESE region *family* is laminar: any two regions are either
/// disjoint or one nests inside the other -- never a partial overlap
/// ("crossing"). `find_sese_regions` doesn't guarantee this for
/// irreducible/convergent CFGs (e.g. several switch-case blocks that all
/// funnel into the same postdominator can produce two SESE-valid (u, v)
/// pairs that share members without either containing the other). Admitting
/// both as siblings would structure the shared blocks twice, once under each
/// subtree, and then stitch the two conflicting results back together as if
/// they were sequential -- silently corrupting the output (observed on a
/// real sample-set binary: a do-while loop's real successor, a switch
/// dispatcher, got replaced by an unrelated block from the crossing region,
/// and the dispatcher itself vanished from the output entirely). A rejected
/// candidate falls back to its parent's own linear structuring instead of a
/// nested if/while shape -- a cosmetic loss (more gotos), not a correctness
/// one.
fn select_disjoint_subset(
    candidates: Vec<SeseRegion>,
    bound_members: &HashSet<usize>,
) -> (Vec<SeseRegion>, Vec<SeseRegion>) {
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    let mut claimed: HashSet<usize> = HashSet::default();

    for r in candidates {
        if r.members.is_subset(bound_members)
            && r.members.len() < bound_members.len()
            && r.members.is_disjoint(&claimed)
        {
            claimed.extend(r.members.iter().copied());
            accepted.push(r);
        } else {
            rejected.push(r);
        }
    }

    (accepted, rejected)
}

/// Builds the hierarchical SESE region tree from a flat list of SESE regions.
pub fn build_sese_tree(mut regions: Vec<SeseRegion>, total_nodes: usize) -> SeseRegionTree {
    regions.sort_by_key(|r| r.members.len());

    let mut nested_regions: Vec<SeseRegion> = Vec::new();

    for region in regions {
        let mut new_region = region;
        let (children, remaining) = select_disjoint_subset(nested_regions, &new_region.members);
        new_region.children = children;
        nested_regions = remaining;
        nested_regions.push(new_region);
    }

    let global_members: HashSet<usize> = (0..total_nodes).collect();
    // The synthetic global root isn't itself a `regions` entry, so its
    // children never went through the loop above -- apply the same
    // crossing-rejection here, or a pair of top-level leftover regions that
    // cross each other (and never happened to both fit under some other
    // enclosing candidate) would slip through unfiltered.
    let (root_children, _unclaimed) = select_disjoint_subset(nested_regions, &global_members);
    let root_children = splice_lexically_inverted_regions(root_children);
    let global_root = SeseRegion {
        entry: 0,
        exit: total_nodes,
        members: global_members,
        children: root_children,
    };

    SeseRegionTree { root: global_root }
}

/// Replaces every region whose exit block is laid out at or before its entry
/// block with that region's own children, recursively.
///
/// The region body builder scans the lexical block range `[entry, exit)`, so a
/// region such as a rotated loop's header-to-latch span (entry 4, exit 3) is an
/// empty range to it: it builds an empty body, yet reports the achieved exit of
/// a child that already structured past it. The parent then composes that
/// empty body as the owner of the blocks, and every statement the child had
/// recovered is lost. Such a region is still a valid single-entry/single-exit
/// subgraph, just not one this builder can express, so its children are handed
/// to its parent, which builds them in a lexical range that does contain them.
fn splice_lexically_inverted_regions(children: Vec<SeseRegion>) -> Vec<SeseRegion> {
    let mut spliced = Vec::with_capacity(children.len());
    for mut child in children {
        let grandchildren = std::mem::take(&mut child.children);
        let grandchildren = splice_lexically_inverted_regions(grandchildren);
        if child.exit <= child.entry {
            spliced.extend(grandchildren);
        } else {
            child.children = grandchildren;
            spliced.push(child);
        }
    }
    spliced
}

/// Recursively structures the SESE tree bottom-up.
///
/// `results` values carry, alongside the region's body, the *achieved* exit
/// (see `build_sese_region_body`'s doc comment: a collapse rule can consume
/// blocks past the region's a-priori tree boundary) and any block indices
/// absorbed even beyond that -- both must survive composition into the
/// parent's `child_map` instead of being silently reset to the tree's bare
/// `child.exit` range, or blocks the child already consumed get rescanned
/// as if untouched once this region is no longer the top-level call.
pub fn sese_structure_region(
    host: &mut impl StructuringHost,
    region: &SeseRegion,
    results: &mut HashMap<(usize, usize), (Vec<PreHirStmt>, usize, Vec<usize>)>,
    total_nodes: usize,
) -> Result<(), MlilPreviewError> {
    let is_root = region.entry == 0 && region.exit == total_nodes;

    for child in &region.children {
        if let Err(err) = sese_structure_region(host, child, results, total_nodes) {
            match build_linear_sese_child_fallback(host, child.entry, child.exit) {
                Ok(body) => {
                    host.bump_sese_child_localized_linear();
                    results.insert((child.entry, child.exit), (body, child.exit, Vec::new()));
                }
                Err(_) => return Err(err),
            }
        }
    }

    let mut child_map = HashMap::default();
    for child in &region.children {
        // `results` entries are write-once-read-once: this loop, in the
        // child's immediate (and only) parent, is the sole consumer --
        // `structure_cfg_via_sese`'s own top-level read only ever takes the
        // root entry. `remove` takes ownership instead of cloning the whole
        // recursively-nested PreHirStmt body, which profiling showed was a
        // second (smaller) instance of the same clone-heavy pattern already
        // fixed in `lower_linear_body_cached`.
        if let Some((body, achieved_exit, extra_members)) =
            results.remove(&(child.entry, child.exit))
        {
            let effective_exit = achieved_exit.max(child.exit);
            let mut proof =
                RegionProof::structured(RegionKind::Sequence, child.entry, effective_exit, None);
            if !extra_members.is_empty() {
                proof.members.extend(extra_members);
                proof.members.sort_unstable();
                proof.members.dedup();
            }
            child_map.insert(child.entry, (body, effective_exit, proof));
        }
    }
    // Drop any children whose owned member sets overlap each other: when an
    // earlier child's collapse spills over its tree boundary into a sibling,
    // the prebuilt sibling answers no longer compose, so let this region
    // restructure the overlapped blocks itself.
    let starts: Vec<usize> = child_map.keys().copied().collect();
    let mut overlap_remove = HashSet::default();
    for i in 0..starts.len() {
        for j in (i + 1)..starts.len() {
            let a = &child_map[&starts[i]].2;
            let b = &child_map[&starts[j]].2;
            if a.members.iter().any(|m| b.members.contains(m)) {
                overlap_remove.insert(starts[i]);
                overlap_remove.insert(starts[j]);
            }
        }
    }
    for start in overlap_remove {
        child_map.remove(&start);
    }
    prune_children_overlapping_non_contiguous_owner(&mut child_map);

    match build_sese_region_body(host, region.entry, region.exit, child_map) {
        Ok((body, achieved_exit, extra_members)) => {
            results.insert(
                (region.entry, region.exit),
                (body, achieved_exit, extra_members),
            );
            Ok(())
        }
        Err(err) if is_root => Err(err),
        Err(err) => match build_linear_sese_child_fallback(host, region.entry, region.exit) {
            Ok(body) => {
                host.bump_sese_child_localized_linear();
                results.insert((region.entry, region.exit), (body, region.exit, Vec::new()));
                Ok(())
            }
            Err(_) => Err(err),
        },
    }
}

/// A recursively structured non-contiguous child can absorb part or all of a
/// sibling region beyond its lexical `child_exit`. A prebuilt sibling body is
/// indivisible, so the two cannot both stay: discard the sibling. Blocks the
/// owner does not hold remain in the parent CFG and are reconstructed from
/// their raw nodes; owned blocks are already present in the owner's body.
///
/// The sibling is discarded whichever side of the owner it starts on. A loop
/// laid out rotated owns body blocks *above* its head (the block that reloads
/// loop-carried values and jumps back), and the SESE tree can hand those to an
/// earlier, contiguous sibling; keeping that sibling gave the block two owners
/// and failed the whole parent region at final reconstruction. Between two
/// non-contiguous owners the earlier one is kept, as before.
fn prune_children_overlapping_non_contiguous_owner(
    child_map: &mut HashMap<usize, (Vec<PreHirStmt>, usize, RegionProof)>,
) {
    let is_non_contiguous = |start: usize, child_exit: usize, proof: &RegionProof| {
        proof
            .members
            .iter()
            .any(|member| *member < start || *member >= child_exit)
    };
    if !child_map
        .iter()
        .any(|(&start, (_, child_exit, proof))| is_non_contiguous(start, *child_exit, proof))
    {
        return;
    }
    let mut starts: Vec<_> = child_map.keys().copied().collect();
    starts.sort_unstable();
    let mut non_contiguous_owners: Vec<HashSet<usize>> = Vec::new();
    let mut remove: HashSet<usize> = HashSet::default();

    for &start in &starts {
        let Some((_, child_exit, proof)) = child_map.get(&start) else {
            continue;
        };
        if non_contiguous_owners
            .iter()
            .any(|owner| proof.members.iter().any(|member| owner.contains(member)))
        {
            remove.insert(start);
            continue;
        }
        if !is_non_contiguous(start, *child_exit, proof) {
            continue;
        }
        let owner: HashSet<usize> = proof.members.iter().copied().collect();
        for &earlier in starts.iter().take_while(|earlier| **earlier < start) {
            if remove.contains(&earlier) {
                continue;
            }
            let Some((_, earlier_exit, earlier_proof)) = child_map.get(&earlier) else {
                continue;
            };
            if !is_non_contiguous(earlier, *earlier_exit, earlier_proof)
                && earlier_proof
                    .members
                    .iter()
                    .any(|member| owner.contains(member))
            {
                remove.insert(earlier);
            }
        }
        non_contiguous_owners.push(owner);
    }
    for start in remove {
        child_map.remove(&start);
    }
}

/// Main entrypoint for SESE region-based structuring.
pub fn structure_cfg_via_sese(
    host: &mut impl StructuringHost,
    total_nodes: usize,
) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
    let dom = host.cfg_facts().dominators().clone();
    let postdom = host.cfg_facts().postdominators().clone();

    let regions = find_sese_regions(host.successors(), host.predecessors(), &dom, &postdom);
    let tree = build_sese_tree(regions, total_nodes);

    let mut results = HashMap::default();
    sese_structure_region(host, &tree.root, &mut results, total_nodes)?;

    Ok(results
        .remove(&(0, total_nodes))
        .map(|(body, _, _)| body)
        .unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(entry: usize, exit: usize, members: &[usize]) -> SeseRegion {
        SeseRegion {
            entry,
            exit,
            members: members.iter().copied().collect(),
            children: Vec::new(),
        }
    }

    fn assert_no_crossing_siblings(children: &[SeseRegion]) {
        for i in 0..children.len() {
            for j in (i + 1)..children.len() {
                assert!(
                    children[i].members.is_disjoint(&children[j].members),
                    "sibling regions ({}, {}) and ({}, {}) overlap without nesting: {:?} vs {:?}",
                    children[i].entry,
                    children[i].exit,
                    children[j].entry,
                    children[j].exit,
                    children[i].members,
                    children[j].members,
                );
            }
        }
        for child in children {
            assert_no_crossing_siblings(&child.children);
        }
    }

    /// Regression test for the bin_000.elf finding: two SESE-valid regions
    /// that partially overlap without either containing the other must
    /// never both become children of the same parent -- doing so causes
    /// their shared blocks to be structured twice under two different
    /// subtrees, and the caller stitches the (conflicting) results back
    /// together as if they were sequential, silently dropping or
    /// misattaching real control flow.
    #[test]
    fn build_sese_tree_rejects_crossing_sibling_regions() {
        let crossing_a = region(1, 39, &[1, 2, 3, 4, 5]);
        let crossing_b = region(0, 3, &[0, 1, 2, 5]);
        let enclosing = region(0, 39, &[0, 1, 2, 3, 4, 5]);
        let tree = build_sese_tree(vec![crossing_a, crossing_b, enclosing], 40);
        assert_no_crossing_siblings(std::slice::from_ref(&tree.root));
    }

    /// Same invariant, but for a crossing pair that never fits under any
    /// other candidate region and so falls all the way through to the
    /// synthetic global root -- that assembly step must apply the same
    /// rejection, not just the per-region loop above.
    #[test]
    fn build_sese_tree_rejects_crossing_regions_at_the_root() {
        let crossing_a = region(1, 5, &[1, 2, 3]);
        let crossing_b = region(0, 3, &[0, 1, 2]);
        let tree = build_sese_tree(vec![crossing_a, crossing_b], 6);
        assert_no_crossing_siblings(std::slice::from_ref(&tree.root));
    }

    #[test]
    fn build_sese_tree_splices_out_lexically_inverted_regions() {
        // A rotated loop: preheader 2 jumps to header 4, latch 3 sits above
        // the header and exits to 8. The header-to-latch span (4, 3) and the
        // inner span (6, 3) are SESE but their exits precede their entries.
        let inner_inverted = region(6, 3, &[6, 7]);
        let header_if = region(4, 6, &[4, 5]);
        let inverted = region(4, 3, &[4, 5, 6, 7]);
        let loop_region = region(4, 8, &[3, 4, 5, 6, 7]);
        let tree = build_sese_tree(vec![inner_inverted, header_if, inverted, loop_region], 9);

        fn collect(region: &SeseRegion, out: &mut Vec<(usize, usize)>) {
            out.push((region.entry, region.exit));
            for child in &region.children {
                collect(child, out);
            }
        }
        let mut spans = Vec::new();
        collect(&tree.root, &mut spans);
        assert!(
            spans.iter().all(|&(entry, exit)| entry < exit),
            "inverted spans survived: {spans:?}"
        );
        let loop_node = tree
            .root
            .children
            .iter()
            .find(|child| (child.entry, child.exit) == (4, 8))
            .expect("loop region kept");
        assert_eq!(
            loop_node
                .children
                .iter()
                .map(|child| (child.entry, child.exit))
                .collect::<Vec<_>>(),
            vec![(4, 6)],
            "the inverted span's own child moves up to the loop region"
        );
    }

    #[test]
    fn prunes_children_overlapping_non_contiguous_predecessor() {
        let mut child_map = HashMap::default();
        let mut owner = RegionProof::structured(RegionKind::Sequence, 0, 3, None);
        owner.members.extend([4, 5]);
        owner.members.sort_unstable();
        child_map.insert(0, (Vec::new(), 3, owner));
        child_map.insert(
            2,
            (
                Vec::new(),
                5,
                RegionProof::structured(RegionKind::Sequence, 2, 5, None),
            ),
        );
        child_map.insert(
            4,
            (
                Vec::new(),
                6,
                RegionProof::structured(RegionKind::Sequence, 4, 6, None),
            ),
        );

        prune_children_overlapping_non_contiguous_owner(&mut child_map);

        assert!(child_map.contains_key(&0));
        assert!(!child_map.contains_key(&2));
        assert!(!child_map.contains_key(&4));
    }

    #[test]
    fn prunes_earlier_contiguous_child_overlapping_rotated_owner() {
        // A rotated loop starting at 3 owns body block 2, laid out above its
        // head; the earlier contiguous sibling [1, 3) covers that block too.
        let mut child_map = HashMap::default();
        child_map.insert(
            1,
            (
                Vec::new(),
                3,
                RegionProof::structured(RegionKind::Sequence, 1, 3, None),
            ),
        );
        let mut rotated_loop = RegionProof::structured(RegionKind::Loop, 3, 8, None);
        rotated_loop.members.push(2);
        rotated_loop.members.sort_unstable();
        child_map.insert(3, (Vec::new(), 8, rotated_loop));
        // Positive control: a contiguous sibling that shares no block stays.
        child_map.insert(
            8,
            (
                Vec::new(),
                10,
                RegionProof::structured(RegionKind::Sequence, 8, 10, None),
            ),
        );

        prune_children_overlapping_non_contiguous_owner(&mut child_map);

        assert!(
            !child_map.contains_key(&1),
            "earlier sibling shares block 2"
        );
        assert!(child_map.contains_key(&3), "the loop keeps its body");
        assert!(
            child_map.contains_key(&8),
            "a disjoint sibling is untouched"
        );
    }

    #[test]
    fn keeps_earlier_non_contiguous_owner_over_later_one() {
        let mut first = RegionProof::structured(RegionKind::Sequence, 0, 3, None);
        first.members.push(6);
        let mut second = RegionProof::structured(RegionKind::Loop, 5, 8, None);
        second.members.push(4);
        second.members.sort_unstable();
        let mut child_map = HashMap::default();
        child_map.insert(0, (Vec::new(), 3, first));
        child_map.insert(5, (Vec::new(), 8, second));

        prune_children_overlapping_non_contiguous_owner(&mut child_map);

        assert!(child_map.contains_key(&0));
        assert!(!child_map.contains_key(&5));
    }
}
