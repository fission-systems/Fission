//! Dominator trees and dominance frontiers.

use super::util::{
    compute_dominator_sets, compute_rpo, cooper_intersect, nearest_common_from_sets, reachable_from,
};
use crate::HashSet;
use fission_midend_core::fast_hash::FastMap as HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomTree {
    roots: Vec<usize>,
    dominators: HashMap<usize, HashSet<usize>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImmDomTree {
    idom: Vec<usize>,
}

impl ImmDomTree {
    pub fn compute(successors: &[Vec<usize>], predecessors: &[Vec<usize>]) -> Self {
        let node_count = successors.len();
        if node_count == 0 {
            return Self { idom: Vec::new() };
        }

        let mut roots: Vec<usize> = predecessors
            .iter()
            .enumerate()
            .filter_map(|(i, preds)| preds.is_empty().then_some(i))
            .collect();
        if roots.is_empty() {
            roots.push(0);
        }

        let total_nodes = node_count + if roots.len() > 1 { 1 } else { 0 };
        let super_root = if roots.len() > 1 {
            Some(node_count)
        } else {
            None
        };

        let mut fwd_succs: Vec<Vec<usize>> = successors.to_vec();
        fwd_succs.resize(total_nodes, Vec::new());
        let mut fwd_preds: Vec<Vec<usize>> = predecessors.to_vec();
        fwd_preds.resize(total_nodes, Vec::new());
        if let Some(sr) = super_root {
            for &root in &roots {
                fwd_succs[sr].push(root);
                fwd_preds[root].push(sr);
            }
        }

        let start = super_root.unwrap_or(roots[0]);
        let rpo_order = compute_rpo(start, &fwd_succs, total_nodes);
        let mut rpo_number = vec![usize::MAX; total_nodes];
        for (pos, &n) in rpo_order.iter().enumerate() {
            rpo_number[n] = pos;
        }

        let mut idom = immediate_dominators(start, &rpo_order, &rpo_number, &fwd_preds);
        idom.truncate(node_count);
        rpo_number.truncate(node_count);
        for i in 0..node_count {
            if idom[i] >= node_count {
                idom[i] = i;
            }
        }

        Self { idom }
    }

    /// The tree of what `entry` reaches, whatever else leads into it. `entry`
    /// may have predecessors. A block it does not reach has no dominator here,
    /// and its edges are ignored.
    ///
    /// The cost is near-linear for any graph, which [`ImmDomTree::compute`]'s is
    /// not: where many blocks at every depth of the tree lead to one, or loops
    /// nest deeply, its climbs make it quadratic.
    pub fn from_entry(
        entry: usize,
        successors: &[Vec<usize>],
        predecessors: &[Vec<usize>],
    ) -> Self {
        Self {
            idom: lengauer_tarjan(entry, successors, predecessors),
        }
    }

    pub fn immediate_dominator(&self, n: usize) -> Option<usize> {
        let idom = self.idom.get(n).copied()?;
        if idom == n { None } else { Some(idom) }
    }
}

/// Cooper et al.'s iteration over `rpo_order`, which begins with `start`. A
/// block without a dominator is its own.
fn immediate_dominators(
    start: usize,
    rpo_order: &[usize],
    rpo_number: &[usize],
    predecessors: &[Vec<usize>],
) -> Vec<usize> {
    const UNDEF: usize = usize::MAX;
    let mut idom = vec![UNDEF; predecessors.len()];
    idom[start] = start;

    let mut changed = true;
    while changed {
        changed = false;
        for &n in rpo_order {
            if n == start {
                continue;
            }
            let mut new_idom = UNDEF;
            for &p in &predecessors[n] {
                if idom[p] == UNDEF {
                    continue;
                }
                if new_idom == UNDEF {
                    new_idom = p;
                } else {
                    new_idom = cooper_intersect(new_idom, p, &idom, rpo_number);
                }
            }
            if new_idom == UNDEF {
                new_idom = n;
            }
            if idom[n] != new_idom {
                idom[n] = new_idom;
                changed = true;
            }
        }
    }

    for (n, dom) in idom.iter_mut().enumerate() {
        if *dom == UNDEF {
            *dom = n;
        }
    }
    idom
}

#[cfg(test)]
thread_local! {
    /// The steps [`Ancestors::compress`] has gone up on this thread.
    pub static CLIMBED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The blocks by their preorder numbers in a depth-first walk, as far as they
/// are linked to their parents in it (Lengauer and Tarjan, 1979).
struct Ancestors {
    /// The link upwards. Compression replaces it by one that skips more.
    up: Vec<Option<usize>>,
    /// Of the blocks skipped by the link and the block itself, the one with the
    /// least semidominator.
    best: Vec<usize>,
    semi: Vec<usize>,
}

impl Ancestors {
    /// The block with the least semidominator from `v` up to, but without, the
    /// root over it.
    fn best_over(&mut self, v: usize) -> usize {
        self.compress(v);
        self.best[v]
    }

    fn compress(&mut self, v: usize) {
        let mut path = Vec::new();
        let mut x = v;
        while let Some(over) = self.up[x].filter(|&over| self.up[over].is_some()) {
            path.push(x);
            x = over;
        }
        #[cfg(test)]
        CLIMBED.with(|steps| steps.set(steps.get() + path.len()));
        // From the top, so that the link above has been compressed already.
        for x in path.into_iter().rev() {
            let Some(over) = self.up[x] else { continue };
            if self.semi[self.best[over]] < self.semi[self.best[x]] {
                self.best[x] = self.best[over];
            }
            self.up[x] = self.up[over];
        }
    }
}

/// The immediate dominators of what `start` reaches. A block without one is its
/// own.
fn lengauer_tarjan(
    start: usize,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
) -> Vec<usize> {
    let mut number: Vec<Option<usize>> = vec![None; successors.len()];
    let mut blocks = vec![start];
    let mut parent = vec![0];
    number[start] = Some(0);
    // The way down: each block's number with the next successor to follow.
    let mut path = vec![(0, 0)];
    while let Some((from, slot)) = path.last_mut() {
        let from = *from;
        let next = successors[blocks[from]].get(*slot);
        *slot += 1;
        match next {
            Some(&to) if number[to].is_none() => {
                number[to] = Some(blocks.len());
                path.push((blocks.len(), 0));
                blocks.push(to);
                parent.push(from);
            }
            Some(_) => {}
            None => {
                path.pop();
            }
        }
    }

    let count = blocks.len();
    let mut above = Ancestors {
        up: vec![None; count],
        best: (0..count).collect(),
        semi: (0..count).collect(),
    };
    let mut idom = vec![0; count];
    // By semidominator: the blocks whose dominator is not looked up yet.
    let mut waiting: Vec<Vec<usize>> = vec![Vec::new(); count];
    for v in (1..count).rev() {
        for from in predecessors[blocks[v]].iter().filter_map(|&p| number[p]) {
            let best = above.best_over(from);
            above.semi[v] = above.semi[v].min(above.semi[best]);
        }
        waiting[above.semi[v]].push(v);
        above.up[v] = Some(parent[v]);
        for x in std::mem::take(&mut waiting[parent[v]]) {
            let best = above.best_over(x);
            idom[x] = match above.semi[best] < above.semi[x] {
                true => best,
                false => parent[v],
            };
        }
    }
    for v in 1..count {
        if idom[v] != above.semi[v] {
            idom[v] = idom[idom[v]];
        }
    }

    let mut by_block: Vec<usize> = (0..successors.len()).collect();
    for v in 1..count {
        by_block[blocks[v]] = blocks[idom[v]];
    }
    by_block
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DominanceFrontier {
    frontiers: Vec<HashSet<usize>>,
}

impl DominanceFrontier {
    pub fn compute(predecessors: &[Vec<usize>], imm_dom: &ImmDomTree) -> Self {
        let node_count = predecessors.len();
        let mut frontiers = vec![HashSet::default(); node_count];
        for block in 0..node_count {
            if predecessors[block].len() < 2 {
                continue;
            }
            let Some(idom_block) = imm_dom.immediate_dominator(block) else {
                continue;
            };
            for mut runner in predecessors[block].iter().copied() {
                if runner >= node_count {
                    continue;
                }
                let mut hops = 0usize;
                while runner != idom_block {
                    frontiers[runner].insert(block);
                    let Some(parent) = imm_dom.immediate_dominator(runner) else {
                        break;
                    };
                    if parent == runner {
                        break;
                    }
                    runner = parent;
                    hops += 1;
                    if hops > node_count + 1 {
                        break;
                    }
                }
            }
        }
        Self { frontiers }
    }

    pub fn contains(&self, from: usize, to: usize) -> bool {
        self.frontiers
            .get(from)
            .is_some_and(|nodes| nodes.contains(&to))
    }

    #[cfg(test)]
    pub fn of(&self, node: usize) -> Option<&HashSet<usize>> {
        self.frontiers.get(node)
    }
}

impl DomTree {
    pub fn analyze(successors: &[Vec<usize>], predecessors: &[Vec<usize>]) -> Self {
        let node_count = successors.len();
        if node_count == 0 {
            return Self {
                roots: Vec::new(),
                dominators: HashMap::default(),
            };
        }

        let mut roots = predecessors
            .iter()
            .enumerate()
            .filter_map(|(idx, preds)| preds.is_empty().then_some(idx))
            .collect::<Vec<_>>();
        if roots.is_empty() {
            roots.push(0);
        }

        let mut dominators = HashMap::default();
        for root in roots.iter().copied() {
            let component = reachable_from(root, successors);
            if component.is_empty() {
                continue;
            }
            let local = compute_dominator_sets(&component, predecessors, root);
            Self::merge_root_dominators(&mut dominators, local);
        }

        for idx in 0..node_count {
            if dominators.contains_key(&idx) {
                continue;
            }
            roots.push(idx);
            let component = reachable_from(idx, successors);
            if component.is_empty() {
                dominators.insert(idx, [idx].into_iter().collect::<HashSet<_>>());
                continue;
            }
            let local = compute_dominator_sets(&component, predecessors, idx);
            Self::merge_root_dominators(&mut dominators, local);
        }

        Self { roots, dominators }
    }

    /// A shared descendant must be dominated along every entry path. Keeping
    /// only the last root's set admits definitions from paths that need not
    /// execute. Intersecting the root-local sets is equivalent to connecting
    /// all discovered entries to a virtual root, then removing that root.
    fn merge_root_dominators(
        dominators: &mut HashMap<usize, HashSet<usize>>,
        local: HashMap<usize, HashSet<usize>>,
    ) {
        for (node, incoming) in local {
            dominators
                .entry(node)
                .and_modify(|current| current.retain(|dom| incoming.contains(dom)))
                .or_insert(incoming);
        }
    }

    pub fn roots(&self) -> &[usize] {
        &self.roots
    }

    pub fn dominates(&self, dom: usize, node: usize) -> bool {
        self.dominators
            .get(&node)
            .is_some_and(|set| set.contains(&dom))
    }

    pub fn dominance_depth(&self, node: usize) -> usize {
        self.dominators.get(&node).map_or(0, HashSet::len)
    }

    pub fn nearest_common_dominator(&self, nodes: &[usize]) -> Option<usize> {
        nearest_common_from_sets(&self.dominators, nodes)
    }
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn dom_tree_shared_tail_intersects_all_entry_paths() {
        let successors = vec![vec![1], vec![3], vec![3], vec![4], vec![]];
        let predecessors = build_predecessor_index_map(&successors);
        let dom = DomTree::analyze(&successors, &predecessors);

        assert_eq!(dom.roots(), &[0, 2]);
        assert!(dom.dominates(0, 1));
        for entry_path_node in [0, 1, 2] {
            assert!(!dom.dominates(entry_path_node, 3));
            assert!(!dom.dominates(entry_path_node, 4));
        }
        assert!(dom.dominates(3, 4));
        assert_eq!(dom.nearest_common_dominator(&[1, 2]), None);
        assert_eq!(dom.nearest_common_dominator(&[3, 4]), Some(3));
    }

    #[test]
    fn dom_tree_secondary_entry_into_loop_does_not_claim_primary_path() {
        let successors = vec![vec![1], vec![2, 3], vec![1], vec![], vec![2]];
        let predecessors = build_predecessor_index_map(&successors);
        let dom = DomTree::analyze(&successors, &predecessors);

        assert!(!dom.dominates(0, 1));
        assert!(!dom.dominates(4, 1));
        assert!(!dom.dominates(1, 2));
        assert!(!dom.dominates(2, 1));
        assert!(dom.dominates(1, 3));
    }

    #[test]
    fn dom_tree_keeps_disconnected_closed_component_root() {
        let successors = vec![vec![1], vec![], vec![3], vec![2]];
        let predecessors = build_predecessor_index_map(&successors);
        let dom = DomTree::analyze(&successors, &predecessors);

        assert_eq!(dom.roots(), &[0, 2]);
        assert!(dom.dominates(0, 1));
        assert!(dom.dominates(2, 3));
        assert!(!dom.dominates(3, 2));
        assert!(!dom.dominates(0, 3));
    }

    #[test]
    fn dom_tree_matches_path_exclusion_on_all_four_node_graphs() {
        const NODES: usize = 4;
        let edges: Vec<_> = (0..NODES)
            .flat_map(|from| {
                (0..NODES)
                    .filter(move |to| *to != from)
                    .map(move |to| (from, to))
            })
            .collect();
        for edge_mask in 0usize..(1 << edges.len()) {
            let mut successors = vec![Vec::new(); NODES];
            for (bit, &(from, to)) in edges.iter().enumerate() {
                if edge_mask & (1 << bit) != 0 {
                    successors[from].push(to);
                }
            }
            let predecessors = build_predecessor_index_map(&successors);
            let dom = DomTree::analyze(&successors, &predecessors);
            for excluded in 0..NODES {
                let mut reachable = [false; NODES];
                let mut pending = dom.roots().to_vec();
                while let Some(node) = pending.pop() {
                    if node == excluded || std::mem::replace(&mut reachable[node], true) {
                        continue;
                    }
                    pending.extend(successors[node].iter().copied());
                }
                for (node, &can_bypass) in reachable.iter().enumerate() {
                    assert_eq!(
                        dom.dominates(excluded, node),
                        node == excluded || !can_bypass,
                        "graph={successors:?} roots={:?} dominator={excluded} node={node}",
                        dom.roots(),
                    );
                }
            }
        }
    }
}
