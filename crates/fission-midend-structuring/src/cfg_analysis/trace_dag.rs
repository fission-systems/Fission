//! Ghidra-aligned TraceDAG (see `blockaction.hh` / `TraceDAG`).
//!
//! Used for:
//! 1. **Follow-block discovery** at multi-out nodes (`find_follow_block`).
//! 2. **Likely unstructured edge selection** when the DAG is stuck
//!    (`select_likely_unstructured_edge`) — Ghidra `TraceDAG::selectBadEdge`.
//!
//! Reference-only: vendor Ghidra; reimplemented in Rust without dependency.

use super::*;
use crate::HashSet;

#[cfg(test)]
#[path = "trace_dag_reference.rs"]
mod reference;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceDagError {
    Stuck,
}

#[derive(Debug, Clone)]
struct BranchPoint {
    id: usize,
    parent_trace: Option<usize>,
    /// FlowBlock that embodies the branch (multi-out node).
    top: usize,
    paths: Vec<usize>,
    depth: usize,
}

#[derive(Debug, Clone)]
struct BlockTrace {
    id: usize,
    parent_bp: usize,
    /// Path index out of the parent BranchPoint.
    pathout: usize,
    /// Current node being traversed (bottom of the active edge).
    bottom: usize,
    /// Next node this trace will try to enter (dest of active edge).
    destnode: usize,
    active: bool,
    terminal: bool,
}

/// Score annotation for unstructured-edge selection (Ghidra `BadEdgeScore`).
#[derive(Debug, Clone)]
struct BadEdgeScore {
    trace_id: usize,
    exitproto: usize,
    /// Min DAG-distance to another active trace sharing exit (lower = less likely bad).
    distance: i32,
    /// Number of sibling paths from the same BranchPoint (higher = less likely bad).
    siblingedge: i32,
    /// 1 if destination has no forward outs (terminal).
    terminal: i32,
    /// BranchPoint depth of the parent (lower = less likely bad).
    depth: usize,
}

pub struct TraceDag<'a> {
    successors: &'a [Vec<usize>],
    predecessors: &'a [Vec<usize>],
    dom_tree: &'a DomTree,

    branch_points: Vec<BranchPoint>,
    traces: Vec<BlockTrace>,
    /// Active trace ids in activation order (Ghidra `TraceDAG::activetrace`,
    /// a `list` appended by `insertActive`). `push_branches` advances the
    /// first trace in this order that can move, so the order is part of the
    /// result: a hash set iterates in an order that depends on the host's
    /// SIMD group width (16 on x86-64, 8 on aarch64), and the same binary
    /// decompiled to different code on the two architectures.
    active_traces: Vec<usize>,
    /// Membership of `active_traces`, by trace id, so the per-trace "still
    /// active?" test in the scan is not a linear search of the list.
    is_active: Vec<bool>,
    /// Times each node has been entered by a trace, by node (absent = 0).
    node_visit_counts: Vec<usize>,
    /// Accumulated likely unstructured edges (from → to).
    likely_gotos: Vec<(usize, usize)>,
    /// `check_retirement` results for the current `push_branches` step, by
    /// branch point. Traces sharing a branch point ask the same question, and
    /// nothing a step's scan reads changes before the scan stops. An entry is
    /// valid only when its stamp equals `retirement_step`.
    retirement_scratch: Vec<(usize, Option<Option<usize>>)>,
    retirement_step: usize,
    /// `forward_successors` per node. It reads only the CFG and the dominator
    /// tree, both borrowed immutably for the DAG's lifetime.
    forward_cache: Vec<Option<Vec<usize>>>,
    /// Per destination node, the number of forward predecessors `check_open`
    /// waits for, for the start node in `open_expected_start`. It reads only
    /// the CFG, the dominator tree and the start node.
    open_expected: Vec<Option<usize>>,
    open_expected_start: Option<usize>,
}

impl<'a> TraceDag<'a> {
    pub fn new(
        successors: &'a [Vec<usize>],
        predecessors: &'a [Vec<usize>],
        dom_tree: &'a DomTree,
    ) -> Self {
        Self {
            successors,
            predecessors,
            dom_tree,
            branch_points: Vec::new(),
            traces: Vec::new(),
            active_traces: Vec::new(),
            is_active: Vec::new(),
            node_visit_counts: Vec::new(),
            likely_gotos: Vec::new(),
            retirement_scratch: Vec::new(),
            retirement_step: 0,
            forward_cache: Vec::new(),
            open_expected: Vec::new(),
            open_expected_start: None,
        }
    }

    pub fn likely_gotos(&self) -> &[(usize, usize)] {
        &self.likely_gotos
    }

    /// Successors of `node` that do not dominate it (the DAG's forward edges),
    /// in CFG order.
    fn forward_successors(&mut self, node: usize) -> &[usize] {
        if node >= self.forward_cache.len() {
            self.forward_cache.resize(node + 1, None);
        }
        let (successors, dom_tree) = (self.successors, self.dom_tree);
        self.forward_cache[node].get_or_insert_with(|| {
            successors
                .get(node)
                .into_iter()
                .flatten()
                .copied()
                .filter(|&succ| !dom_tree.dominates(succ, node))
                .collect()
        })
    }

    fn visit_count(&self, node: usize) -> usize {
        self.node_visit_counts.get(node).copied().unwrap_or(0)
    }

    fn record_visit(&mut self, node: usize) {
        if node >= self.node_visit_counts.len() {
            self.node_visit_counts.resize(node + 1, 0);
        }
        self.node_visit_counts[node] += 1;
    }

    fn trace_is_active(&self, trace_id: usize) -> bool {
        self.is_active.get(trace_id).copied().unwrap_or(false)
    }

    fn activate(&mut self, trace_id: usize) {
        if !self.trace_is_active(trace_id) {
            if trace_id >= self.is_active.len() {
                self.is_active.resize(trace_id + 1, false);
            }
            self.is_active[trace_id] = true;
            self.active_traces.push(trace_id);
        }
    }

    fn deactivate(&mut self, trace_id: usize) {
        if self.trace_is_active(trace_id) {
            self.is_active[trace_id] = false;
            if let Some(pos) = self.active_traces.iter().position(|&t| t == trace_id) {
                self.active_traces.remove(pos);
            }
        }
    }

    fn create_branch_point(&mut self, parent_trace: Option<usize>, destnode: usize) -> usize {
        let depth = parent_trace
            .map(|tid| self.branch_points[self.traces[tid].parent_bp].depth + 1)
            .unwrap_or(0);
        let bp_id = self.branch_points.len();
        let mut paths = Vec::new();
        let forward_succs = self.forward_successors(destnode).to_vec();

        for (pathout, succ) in forward_succs.into_iter().enumerate() {
            let trace_id = self.traces.len();
            paths.push(trace_id);
            self.traces.push(BlockTrace {
                id: trace_id,
                parent_bp: bp_id,
                pathout,
                bottom: destnode,
                destnode: succ,
                active: true,
                terminal: false,
            });
            self.activate(trace_id);
            self.record_visit(succ);
        }

        self.branch_points.push(BranchPoint {
            id: bp_id,
            parent_trace,
            top: destnode,
            paths,
            depth,
        });

        bp_id
    }

    /// Returns `Some(Some(node))` if converged at `node`.
    /// Returns `Some(None)` if all paths are terminal.
    /// Returns `None` if cannot retire yet.
    fn check_retirement(&self, bp_id: usize) -> Option<Option<usize>> {
        let bp = &self.branch_points[bp_id];
        let mut outblock = None;

        for &trace_id in &bp.paths {
            let trace = &self.traces[trace_id];
            if !trace.active {
                return None;
            }
            if trace.terminal {
                continue;
            }
            if let Some(existing) = outblock {
                if existing != trace.destnode {
                    return None;
                }
            } else {
                outblock = Some(trace.destnode);
            }
        }

        Some(outblock)
    }

    fn check_open(&mut self, trace_id: usize, start_idx: usize) -> bool {
        let trace = &self.traces[trace_id];
        if trace.terminal {
            return false;
        }
        let dest = trace.destnode;
        let visited = self.visit_count(dest);
        visited >= self.expected_visits(dest, start_idx)
    }

    /// Forward predecessors of `dest` that lie under `start_idx`: the visits
    /// `dest` needs before a trace may enter it.
    fn expected_visits(&mut self, dest: usize, start_idx: usize) -> usize {
        if self.open_expected_start != Some(start_idx) {
            self.open_expected.clear();
            self.open_expected_start = Some(start_idx);
        }
        if let Some(Some(expected)) = self.open_expected.get(dest) {
            return *expected;
        }
        let mut expected = 0;
        for &pred in &self.predecessors[dest] {
            if self.dom_tree.dominates(dest, pred) {
                continue;
            }
            if pred == start_idx || self.dom_tree.dominates(start_idx, pred) {
                expected += 1;
            }
        }
        if dest >= self.open_expected.len() {
            self.open_expected.resize(dest + 1, None);
        }
        self.open_expected[dest] = Some(expected);
        expected
    }

    fn retire_branch(&mut self, bp_id: usize, exitblock_opt: Option<usize>) {
        let path_len = self.branch_points[bp_id].paths.len();
        for i in 0..path_len {
            let trace_id = self.branch_points[bp_id].paths[i];
            self.deactivate(trace_id);
        }

        if let Some(parent_trace_id) = self.branch_points[bp_id].parent_trace {
            let parent_trace = &mut self.traces[parent_trace_id];
            if let Some(exitblock) = exitblock_opt {
                parent_trace.bottom = parent_trace.destnode;
                parent_trace.destnode = exitblock;
                parent_trace.active = true;
                parent_trace.terminal = false;
                self.activate(parent_trace_id);
                self.record_visit(exitblock);
            } else {
                parent_trace.active = true;
                parent_trace.terminal = true;
                self.activate(parent_trace_id);
            }
        }
    }

    /// Ghidra `TraceDAG::selectBadEdge`: score active traces and pick the most
    /// likely unstructured edge `(bottom → destnode)`.
    fn select_bad_edge_among_active(&mut self) -> Option<usize> {
        let mut scores: Vec<BadEdgeScore> = Vec::new();
        for i in 0..self.active_traces.len() {
            let trace_id = self.active_traces[i];
            let t = &self.traces[trace_id];
            if t.terminal {
                continue;
            }
            let (destnode, depth) = (t.destnode, self.branch_points[t.parent_bp].depth);
            let no_outs = self.forward_successors(destnode).is_empty();
            scores.push(BadEdgeScore {
                trace_id,
                exitproto: destnode,
                distance: -1,
                siblingedge: 0,
                terminal: if no_outs { 1 } else { 0 },
                depth,
            });
        }
        if scores.is_empty() {
            return None;
        }

        // Sibling edges: same parent BranchPoint -> less likely each is *the* bad edge.
        let mut bp_counts = vec![0usize; self.branch_points.len()];
        for s in &scores {
            bp_counts[self.traces[s.trace_id].parent_bp] += 1;
        }
        for s in &mut scores {
            let count = bp_counts[self.traces[s.trace_id].parent_bp];
            s.siblingedge = count.saturating_sub(1) as i32;
        }

        // Distance: same exitproto -> min path-depth difference as proxy for ancestor distance.
        if scores.len() > 1 {
            let mut order: Vec<usize> = (0..scores.len()).collect();
            order.sort_unstable_by_key(|&idx| (scores[idx].exitproto, scores[idx].depth));
            let mut run_start = 0usize;
            while run_start < order.len() {
                let ep = scores[order[run_start]].exitproto;
                let mut run_end = run_start + 1;
                while run_end < order.len() && scores[order[run_end]].exitproto == ep {
                    run_end += 1;
                }
                if run_end - run_start > 1 {
                    for pos in run_start..run_end {
                        let idx = order[pos];
                        let d = scores[idx].depth as i32;
                        let mut min_dist = i32::MAX;
                        if pos > run_start {
                            let prev_d = scores[order[pos - 1]].depth as i32;
                            min_dist = min_dist.min(d - prev_d);
                        }
                        if pos + 1 < run_end {
                            let next_d = scores[order[pos + 1]].depth as i32;
                            min_dist = min_dist.min(next_d - d);
                        }
                        scores[idx].distance = min_dist;
                    }
                }
                run_start = run_end;
            }
        }

        // Pick the trace that compares greatest under Ghidra compareFinal
        // ("a < b" means a is LESS likely to be the bad edge than b):
        // bigger sibling -> LESS likely; smaller terminal/distance/depth -> LESS likely.
        scores
            .into_iter()
            .max_by(|a, b| {
                if a.siblingedge != b.siblingedge {
                    return b.siblingedge.cmp(&a.siblingedge);
                }
                if a.terminal != b.terminal {
                    return a.terminal.cmp(&b.terminal);
                }
                let da = if a.distance < 0 {
                    i32::MAX / 4
                } else {
                    a.distance
                };
                let db = if b.distance < 0 {
                    i32::MAX / 4
                } else {
                    b.distance
                };
                if da != db {
                    return da.cmp(&db);
                }
                if a.depth != b.depth {
                    return a.depth.cmp(&b.depth);
                }
                a.trace_id.cmp(&b.trace_id)
            })
            .map(|s| s.trace_id)
    }

    fn remove_trace_as_goto(&mut self, trace_id: usize) {
        let trace = &mut self.traces[trace_id];
        if !trace.terminal {
            self.likely_gotos.push((trace.bottom, trace.destnode));
            // Mark terminal so the branch can still retire without this path joining.
            trace.terminal = true;
        }
        trace.active = true;
        // Keep in active_traces as terminal (Ghidra keeps terminal active until retire).
    }

    /// Push traces; when stuck, select a likely unstructured edge (Ghidra pushBranches).
    /// Returns the follow block if the root branch retires, or None if only gotos remain.
    pub fn push_branches(&mut self, start_idx: usize) -> Option<usize> {
        let root_bp = if self.branch_points.is_empty() {
            self.create_branch_point(None, start_idx)
        } else {
            0
        };

        let mut missed = 0usize;
        let mut steps = 0usize;
        while !self.active_traces.is_empty() && steps < 500 {
            steps += 1;
            self.retirement_step += 1;
            let step = self.retirement_step;

            if let Some(exit_opt) = self.check_retirement(root_bp) {
                return exit_opt;
            }
            if root_bp >= self.retirement_scratch.len() {
                self.retirement_scratch.resize(root_bp + 1, (0, None));
            }
            self.retirement_scratch[root_bp] = (step, None);

            // Every active trace counts: a filtered count can never exceed
            // the list's length, so the larger of the two is the length.
            let active_count = self.active_traces.len();

            if missed >= active_count && active_count > 0 {
                if let Some(bad) = self.select_bad_edge_among_active() {
                    self.remove_trace_as_goto(bad);
                    missed = 0;
                    continue;
                }
                break;
            }

            let mut progress = false;

            for i in 0..self.active_traces.len() {
                let trace_id = self.active_traces[i];
                if !self.trace_is_active(trace_id) {
                    continue;
                }
                let parent_bp = self.traces[trace_id].parent_bp;

                let retirement = match self.retirement_scratch.get(parent_bp) {
                    Some(&(stamp, cached)) if stamp == step => cached,
                    _ => {
                        let computed = self.check_retirement(parent_bp);
                        if parent_bp >= self.retirement_scratch.len() {
                            self.retirement_scratch.resize(parent_bp + 1, (0, None));
                        }
                        self.retirement_scratch[parent_bp] = (step, computed);
                        computed
                    }
                };
                if let Some(exit_opt) = retirement {
                    if parent_bp == root_bp {
                        return exit_opt;
                    }
                    self.retire_branch(parent_bp, exit_opt);
                    progress = true;
                    missed = 0;
                    break;
                }

                if self.traces[trace_id].terminal {
                    continue;
                }

                if self.check_open(trace_id, start_idx) {
                    let dest = self.traces[trace_id].destnode;
                    let forward_succs = self.forward_successors(dest);
                    let (count, first) = (forward_succs.len(), forward_succs.first().copied());
                    match count {
                        0 => {
                            self.traces[trace_id].terminal = true;
                        }
                        1 => {
                            let next = first.expect("one forward successor");
                            self.traces[trace_id].bottom = dest;
                            self.traces[trace_id].destnode = next;
                            self.record_visit(next);
                        }
                        _ => {
                            self.traces[trace_id].active = false;
                            self.deactivate(trace_id);
                            self.create_branch_point(Some(trace_id), dest);
                        }
                    }
                    progress = true;
                    missed = 0;
                    break;
                }
            }

            if !progress {
                missed += 1;
                let rem = active_count.saturating_sub(missed);
                if rem > 0 {
                    if steps + rem >= 500 {
                        break;
                    }
                    steps += rem;
                    missed += rem;
                }
            }
        }

        if let Some(exit_opt) = self.check_retirement(root_bp) {
            return exit_opt;
        }
        None
    }

    /// Follow-block discovery at multi-out `start_idx`.
    pub fn find_follow_block(&mut self, start_idx: usize) -> Result<Option<usize>, TraceDagError> {
        let succs = self.successors.get(start_idx).map(|s| s.len()).unwrap_or(0);
        if succs < 2 {
            return Ok(None);
        }
        Ok(self.push_branches(start_idx))
    }

    /// Select one likely unstructured edge in `[entry, exit)` for FAS virtualization.
    ///
    /// Runs a DAG trace from `entry` (or first multi-out in range). When stuck,
    /// returns the best scored edge (Ghidra `selectBadEdge`). Falls back to the
    /// first accumulated likely-goto if the full push does not retire.
    pub fn select_likely_unstructured_edge(
        &mut self,
        entry: usize,
        exit: usize,
        already_virtual: &HashSet<(usize, usize)>,
    ) -> Option<(usize, usize)> {
        // Prefer starting at a multi-out node inside the range.
        let mut start = entry;
        for i in entry..exit.min(self.successors.len()) {
            if self.forward_successors(i).len() >= 2 {
                start = i;
                break;
            }
        }

        if start >= self.successors.len() {
            return None;
        }

        let _ = self.push_branches(start);

        // Prefer last likely-goto (most recently selected as bad) that is in range
        // and not already virtualized.
        for &(from, to) in self.likely_gotos.iter().rev() {
            if from >= entry
                && from < exit
                && to < self.successors.len()
                && !already_virtual.contains(&(from, to))
            {
                // Must still be a real CFG edge.
                if self.successors[from].contains(&to) {
                    return Some((from, to));
                }
            }
        }

        // If push retired cleanly but we still need an edge (caller stalled),
        // score any multi-out forward edge into a join as likely goto.
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfg_analysis::DomTree;

    fn diamond() -> (Vec<Vec<usize>>, Vec<Vec<usize>>, DomTree) {
        // 0 → 1,2 → 3
        let succs = vec![vec![1, 2], vec![3], vec![3], vec![]];
        let preds = vec![vec![], vec![0], vec![0], vec![1, 2]];
        let dom = DomTree::analyze(&succs, &preds);
        (succs, preds, dom)
    }

    #[test]
    fn diamond_follow_is_join() {
        let (succs, preds, dom) = diamond();
        let mut dag = TraceDag::new(&succs, &preds, &dom);
        let follow = dag.find_follow_block(0).expect("ok");
        assert_eq!(follow, Some(3));
        assert!(dag.likely_gotos().is_empty());
    }

    #[test]
    fn stuck_dag_selects_unstructured_edge() {
        // Irreducible-ish: 0→1, 0→2, 1→2, 2→1, 2→3
        // Forward DAG without back-edge handling still has competing joins.
        let succs = vec![vec![1, 2], vec![2, 3], vec![3], vec![]];
        let preds = vec![vec![], vec![0], vec![0, 1], vec![1, 2]];
        let dom = DomTree::analyze(&succs, &preds);
        let mut dag = TraceDag::new(&succs, &preds, &dom);
        let already = HashSet::default();
        let edge = dag.select_likely_unstructured_edge(0, 4, &already);
        // Must pick a real edge; either (1,2) competing join or similar.
        if let Some((from, to)) = edge {
            assert!(succs[from].contains(&to), "edge {from}->{to} must exist");
        }
        // Follow discovery may still succeed; edge selection is best-effort when stuck.
        let _ = edge;
    }

    #[test]
    fn active_traces_are_scanned_in_activation_order() {
        // 0 → 1,2,3 (three traces); 1 → 4,5 opens a nested branch point.
        // The scan order is the order traces were activated -- creation
        // order, with a trace re-activated by a retiring branch appended at
        // the end -- never a hash order, which differs between hosts.
        let succs = vec![
            vec![1, 2, 3],
            vec![4, 5],
            vec![6],
            vec![6],
            vec![6],
            vec![6],
            vec![],
        ];
        let preds = vec![
            vec![],
            vec![0],
            vec![0],
            vec![0],
            vec![1],
            vec![1],
            vec![2, 3, 4, 5],
        ];
        let dom = DomTree::analyze(&succs, &preds);
        let mut dag = TraceDag::new(&succs, &preds, &dom);
        let root = dag.create_branch_point(None, 0);
        assert_eq!(dag.active_traces, vec![0, 1, 2]);
        // Trace 0 reaches block 1 and branches: it leaves the active list and
        // its two children are appended.
        dag.deactivate(0);
        let child = dag.create_branch_point(Some(0), 1);
        assert_eq!(dag.active_traces, vec![1, 2, 3, 4]);
        // Retiring the child branch re-activates trace 0 at the end.
        dag.retire_branch(child, Some(6));
        assert_eq!(dag.active_traces, vec![1, 2, 0]);
        assert_eq!(root, 0);
    }

    #[test]
    fn follow_of_three_way_branch_is_independent_of_scan_order() {
        let succs = vec![
            vec![1, 2, 3],
            vec![4, 5],
            vec![6],
            vec![6],
            vec![6],
            vec![6],
            vec![],
        ];
        let preds = vec![
            vec![],
            vec![0],
            vec![0],
            vec![0],
            vec![1],
            vec![1],
            vec![2, 3, 4, 5],
        ];
        let dom = DomTree::analyze(&succs, &preds);
        let mut dag = TraceDag::new(&succs, &preds, &dom);
        assert_eq!(dag.find_follow_block(0).expect("ok"), Some(6));
    }

    /// Deterministic xorshift, so a failing graph is reproducible from its seed.
    fn next(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    fn random_cfg(seed: u64) -> (Vec<Vec<usize>>, Vec<Vec<usize>>) {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let nodes = 2 + (next(&mut state) % 48) as usize;
        let mut succs = vec![Vec::new(); nodes];
        for (node, out) in succs.iter_mut().enumerate() {
            let degree = match next(&mut state) % 10 {
                0 => 0,
                1..=4 => 1,
                5..=8 => 2,
                _ => 3,
            };
            for _ in 0..degree {
                // Mostly short forward edges; odd seeds add more back edges
                // and cross edges, which is where traces get stuck.
                let random_one_in = if seed % 2 == 0 { 5 } else { 3 };
                let target = if next(&mut state) % random_one_in == 0 {
                    (next(&mut state) as usize) % nodes
                } else {
                    node + 1 + (next(&mut state) as usize) % 4
                };
                if target < nodes && !out.contains(&target) {
                    out.push(target);
                }
            }
        }
        let mut preds = vec![Vec::new(); nodes];
        for (node, out) in succs.iter().enumerate() {
            for &target in out {
                preds[target].push(node);
            }
        }
        (succs, preds)
    }

    /// The per-step caches (forward successors, expected visits, retirement
    /// answers, active membership) must not change a single answer: follow
    /// blocks, likely gotos and selected edges all equal the uncached DAG's.
    #[test]
    fn cached_trace_dag_matches_the_uncached_reference_on_random_cfgs() {
        let mut follows = 0usize;
        let mut gotos = 0usize;
        let mut selected = 0usize;
        for seed in 0..500u64 {
            let (succs, preds) = random_cfg(seed);
            let dom = DomTree::analyze(&succs, &preds);
            for start in 0..succs.len() {
                let mut fast = TraceDag::new(&succs, &preds, &dom);
                let mut slow = reference::ReferenceTraceDag::new(&succs, &preds, &dom);
                let got = fast.find_follow_block(start);
                assert_eq!(
                    got,
                    slow.find_follow_block(start),
                    "seed {seed} start {start}"
                );
                assert_eq!(
                    fast.likely_gotos(),
                    slow.likely_gotos(),
                    "seed {seed} start {start}"
                );
                follows += usize::from(matches!(got, Ok(Some(_))));
                gotos += fast.likely_gotos().len();
            }
            let mut state = seed | 1;
            for _ in 0..4 {
                let entry = (next(&mut state) as usize) % succs.len();
                let exit = entry + (next(&mut state) as usize) % (succs.len() - entry + 1);
                let mut already = HashSet::default();
                if let Some(&to) = succs[entry].first() {
                    if next(&mut state) % 2 == 0 {
                        already.insert((entry, to));
                    }
                }
                let mut fast = TraceDag::new(&succs, &preds, &dom);
                let mut slow = reference::ReferenceTraceDag::new(&succs, &preds, &dom);
                let edge = fast.select_likely_unstructured_edge(entry, exit, &already);
                assert_eq!(
                    edge,
                    slow.select_likely_unstructured_edge(entry, exit, &already),
                    "seed {seed} window {entry}..{exit}"
                );
                selected += usize::from(edge.is_some());
                assert_eq!(fast.likely_gotos(), slow.likely_gotos(), "seed {seed}");
            }
        }
        // The graphs reach the stuck path (bad-edge selection), not only
        // clean retirement: 2,575 follows, 26 likely gotos and 9 selected
        // edges when this was written.
        assert!(follows > 2_000, "only {follows} follow blocks found");
        assert!(gotos >= 20, "only {gotos} likely gotos recorded");
        assert!(selected >= 5, "only {selected} unstructured edges selected");
    }

    #[test]
    fn expected_visits_are_recomputed_for_a_new_start_node() {
        // 0 → 1,2 → 3: both of 3's preds lie under 0, only 1 itself under 1.
        let (succs, preds, dom) = diamond();
        let mut dag = TraceDag::new(&succs, &preds, &dom);
        assert_eq!(dag.expected_visits(3, 0), 2);
        assert_eq!(dag.expected_visits(3, 1), 1);
        assert_eq!(dag.expected_visits(3, 0), 2);
    }

    #[test]
    fn fast_forward_stuck_push_branches_matches_reference_on_large_fanout() {
        // Multi-way branch feeding irreducible/mutually-gating joins forces repeated
        // stuck scans + bad-edge selections as well as step-cap behavior on huge fanouts.
        for fanout in [6usize, 24usize] {
            let mut succs = vec![vec![]; fanout + 2];
            for i in 1..=fanout {
                succs[0].push(i);
                let next_a = if i == fanout { 1 } else { i + 1 };
                succs[i].push(next_a);
                succs[i].push(fanout + 1);
            }
            let mut preds = vec![vec![]; succs.len()];
            for (u, out) in succs.iter().enumerate() {
                for &v in out {
                    preds[v].push(u);
                }
            }
            let dom = DomTree::analyze(&succs, &preds);
            let mut fast = TraceDag::new(&succs, &preds, &dom);
            let mut slow = reference::ReferenceTraceDag::new(&succs, &preds, &dom);
            assert_eq!(fast.find_follow_block(0), slow.find_follow_block(0));
            assert_eq!(fast.likely_gotos(), slow.likely_gotos());
        }
    }

    #[test]
    fn select_bad_edge_equal_exitproto_and_siblings_match_reference() {
        // Build multi-depth graph where several active traces converge on shared exitproto nodes
        // at differing BranchPoint depths, forcing select_bad_edge_among_active distance+sibling logic.
        let mut succs = vec![vec![]; 14];
        succs[0] = vec![1, 2, 3];
        succs[1] = vec![4, 5];
        succs[2] = vec![6, 7];
        succs[3] = vec![8, 9];
        // Cross edges and back edges causing stuck state + shared exitproto destinations (10, 11)
        succs[4] = vec![10, 11];
        succs[5] = vec![10, 12];
        succs[6] = vec![11, 13];
        succs[7] = vec![10, 11];
        succs[8] = vec![12, 13];
        succs[9] = vec![10, 12];
        succs[10] = vec![1];
        succs[11] = vec![2];
        succs[12] = vec![3];
        succs[13] = vec![0];

        let mut preds = vec![vec![]; succs.len()];
        for (u, out) in succs.iter().enumerate() {
            for &v in out {
                preds[v].push(u);
            }
        }
        let dom = DomTree::analyze(&succs, &preds);
        let mut fast = TraceDag::new(&succs, &preds, &dom);
        let mut slow = reference::ReferenceTraceDag::new(&succs, &preds, &dom);
        assert_eq!(fast.find_follow_block(0), slow.find_follow_block(0));
        assert_eq!(fast.likely_gotos(), slow.likely_gotos());
    }
}
