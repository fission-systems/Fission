//! Model-based property tests for [`CollapseGraph`] CFG contraction (#1252).
//!
//! Generates seeded, bounded directed multigraphs and sequences of contraction /
//! edge-virtualization operations, checks live adjacency, block ownership,
//! boundary rewiring, and rejection atomicity against an independent quotient
//! graph model, shrinks failing counterexamples, and verifies faulty test-local
//! mutants are caught.

use fission_midend_structuring::collapse_graph::{CollapseError, CollapseGraph, NodeId};
use std::collections::{BTreeMap, BTreeSet};

const DEFAULT_CASES: usize = 500;
const DEFAULT_SEED: u64 = 0x1252_0001_CAFE_BEEF;

#[derive(Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn chance(&mut self, num: usize, den: usize) -> bool {
        self.gen_range(den) < num
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CollapseOp {
    Collapse { members: Vec<NodeId>, entry: NodeId },
    VirtualizeEdge { from: NodeId, to: NodeId },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CollapseCase {
    cfg: Vec<Vec<usize>>,
    ops: Vec<CollapseOp>,
}

#[derive(Debug, Clone, Default)]
struct CoverageStats {
    input_multi_edges: usize,
    self_loops: usize,
    legal_multi_node_collapses: usize,
    nested_collapses: usize,
    empty_region_rejects: usize,
    dead_member_rejects: usize,
    entry_not_member_rejects: usize,
    side_entry_rejects: usize,
    virtualize_hits: usize,
    virtualize_misses: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GraphSnapshot {
    node_capacity: usize,
    live_count: usize,
    live_nodes: Vec<NodeId>,
    entries: BTreeMap<NodeId, usize>,
    ownership: BTreeMap<NodeId, BTreeSet<usize>>,
    governing: BTreeMap<NodeId, Option<usize>>,
    succs: Vec<Vec<NodeId>>,
    preds: Vec<Vec<NodeId>>,
}

impl GraphSnapshot {
    fn capture(g: &CollapseGraph) -> Self {
        let cap = g.node_capacity();
        let mut entries = BTreeMap::new();
        let mut ownership = BTreeMap::new();
        let mut governing = BTreeMap::new();
        let mut succs = Vec::with_capacity(cap);
        let mut preds = Vec::with_capacity(cap);
        for id in 0..cap {
            succs.push(g.successors(id).to_vec());
            preds.push(g.predecessors(id).to_vec());
            if let Some(node) = g.node(id) {
                entries.insert(id, node.entry_block);
                ownership.insert(id, node.members.iter().collect());
                governing.insert(id, node.governing_block);
            }
        }
        Self {
            node_capacity: cap,
            live_count: g.live_count(),
            live_nodes: g.live_nodes().collect(),
            entries,
            ownership,
            governing,
            succs,
            preds,
        }
    }
}

/// Independent set-theoretic quotient-graph reference model for `CollapseGraph`.
#[derive(Debug, Clone)]
struct QuotientModel {
    n_orig: usize,
    live: BTreeMap<NodeId, BTreeSet<usize>>,
    entry_block: BTreeMap<NodeId, usize>,
    edges: BTreeSet<(NodeId, NodeId)>,
}

impl QuotientModel {
    fn from_cfg(successors: &[Vec<usize>]) -> Self {
        let n = successors.len();
        let mut live = BTreeMap::new();
        let mut entry_block = BTreeMap::new();
        let mut edges = BTreeSet::new();
        for (u, outs) in successors.iter().enumerate() {
            live.insert(u, BTreeSet::from([u]));
            entry_block.insert(u, u);
            for &v in outs {
                if v < n {
                    edges.insert((u, v));
                }
            }
        }
        Self {
            n_orig: n,
            live,
            entry_block,
            edges,
        }
    }

    fn is_live(&self, id: NodeId) -> bool {
        self.live.contains_key(&id)
    }

    fn check_single_entry(&self, members: &[NodeId], entry: NodeId) -> Result<(), CollapseError> {
        if members.is_empty() {
            return Err(CollapseError::EmptyRegion);
        }
        for &m in members {
            if !self.is_live(m) {
                return Err(CollapseError::DeadMember(m));
            }
        }
        if !members.contains(&entry) {
            return Err(CollapseError::EntryNotAMember(entry));
        }
        let set: BTreeSet<NodeId> = members.iter().copied().collect();
        for &m in members {
            if m == entry {
                continue;
            }
            if let Some(&(from, _)) = self
                .edges
                .iter()
                .find(|&&(p, to)| to == m && !set.contains(&p))
            {
                return Err(CollapseError::SideEntry { from, to: m });
            }
        }
        Ok(())
    }

    fn collapse(&mut self, members: &[NodeId], entry: NodeId) -> Result<NodeId, CollapseError> {
        self.check_single_entry(members, entry)?;
        let set: BTreeSet<NodeId> = members.iter().copied().collect();
        let survived_entry = self.entry_block[&entry];

        let mut incoming: BTreeSet<NodeId> = BTreeSet::new();
        let mut outgoing: BTreeSet<NodeId> = BTreeSet::new();
        for &(u, v) in &self.edges {
            if !set.contains(&u) && v == entry {
                incoming.insert(u);
            }
            if set.contains(&u) && !set.contains(&v) {
                outgoing.insert(v);
            }
        }

        let mut merged_blocks = BTreeSet::new();
        for &m in members {
            if let Some(blocks) = self.live.remove(&m) {
                merged_blocks.extend(blocks);
            }
        }
        self.entry_block.retain(|id, _| self.live.contains_key(id));
        self.edges
            .retain(|&(u, v)| !set.contains(&u) && !set.contains(&v));

        self.live.insert(entry, merged_blocks);
        self.entry_block.insert(entry, survived_entry);
        for p in incoming {
            if p != entry {
                self.edges.insert((p, entry));
            }
        }
        for s in outgoing {
            if s != entry {
                self.edges.insert((entry, s));
            }
        }
        Ok(entry)
    }

    fn virtualize_edge(&mut self, from: NodeId, to: NodeId) -> bool {
        if !self.is_live(from) || !self.is_live(to) {
            return false;
        }
        self.edges.remove(&(from, to))
    }
}

fn verify_graph_matches_model(
    graph: &CollapseGraph,
    model: &QuotientModel,
    context: &str,
) -> Result<(), String> {
    if graph.node_capacity() != model.n_orig {
        return Err(format!(
            "{context}: node_capacity {} != n_orig {}",
            graph.node_capacity(),
            model.n_orig
        ));
    }
    let live_ids: Vec<NodeId> = graph.live_nodes().collect();
    let expected_ids: Vec<NodeId> = model.live.keys().copied().collect();
    if live_ids != expected_ids || graph.live_count() != expected_ids.len() {
        return Err(format!(
            "{context}: live set mismatch: graph={live_ids:?} (count={}) vs model={expected_ids:?}",
            graph.live_count()
        ));
    }

    let mut seen_blocks = BTreeSet::new();
    for id in 0..graph.node_capacity() {
        let live_flag = graph.is_live(id);
        let model_live = model.live.get(&id);
        if live_flag != model_live.is_some() {
            return Err(format!("{context}: is_live({id}) disagreed with model"));
        }

        let succ = graph.successors(id);
        let pred = graph.predecessors(id);
        let succ_set: BTreeSet<NodeId> = succ.iter().copied().collect();
        let pred_set: BTreeSet<NodeId> = pred.iter().copied().collect();
        if succ_set.len() != succ.len() {
            return Err(format!(
                "{context}: duplicate successors on node {id}: {succ:?}"
            ));
        }
        if pred_set.len() != pred.len() {
            return Err(format!(
                "{context}: duplicate predecessors on node {id}: {pred:?}"
            ));
        }

        if let Some(expected_blocks) = model_live {
            let node = graph
                .node(id)
                .ok_or_else(|| format!("{context}: live node {id} missing CollapseNode"))?;
            let actual_blocks: BTreeSet<usize> = node.members.iter().collect();
            if &actual_blocks != expected_blocks {
                return Err(format!(
                    "{context}: node {id} ownership {actual_blocks:?} != expected {expected_blocks:?}"
                ));
            }
            for &b in &actual_blocks {
                if !seen_blocks.insert(b) {
                    return Err(format!(
                        "{context}: original block {b} owned by >1 live node"
                    ));
                }
            }
            if node.entry_block != model.entry_block[&id] {
                return Err(format!(
                    "{context}: node {id} entry_block {} != {}",
                    node.entry_block, model.entry_block[&id]
                ));
            }

            let expected_succ: BTreeSet<NodeId> = model
                .edges
                .iter()
                .filter(|&&(u, _)| u == id)
                .map(|&(_, v)| v)
                .collect();
            let expected_pred: BTreeSet<NodeId> = model
                .edges
                .iter()
                .filter(|&&(_, v)| v == id)
                .map(|&(u, _)| u)
                .collect();
            if succ_set != expected_succ {
                return Err(format!(
                    "{context}: node {id} succ {succ_set:?} != expected {expected_succ:?}"
                ));
            }
            if pred_set != expected_pred {
                return Err(format!(
                    "{context}: node {id} pred {pred_set:?} != expected {expected_pred:?}"
                ));
            }
        } else {
            if !succ.is_empty() || !pred.is_empty() {
                return Err(format!(
                    "{context}: tombstoned node {id} retained edges succ={succ:?} pred={pred:?}"
                ));
            }
        }
    }

    let all_orig: BTreeSet<usize> = (0..model.n_orig).collect();
    if seen_blocks != all_orig {
        return Err(format!(
            "{context}: partition mismatch: covered {seen_blocks:?} vs expected {all_orig:?}"
        ));
    }

    if (model.live.len() == 1) != graph.sole_live_node().is_some() {
        return Err(format!("{context}: sole_live_node mismatch"));
    }
    Ok(())
}

fn generate_collapse_case(rng: &mut SplitMix64, stats: &mut CoverageStats) -> CollapseCase {
    let n = rng.gen_range(9); // 0..=8 nodes
    let mut cfg = vec![Vec::new(); n];
    for (u, row) in cfg.iter_mut().enumerate() {
        let edge_budget = if n == 0 { 0 } else { rng.gen_range(5) };
        for _ in 0..edge_budget {
            if rng.chance(1, 14) {
                row.push(n + rng.gen_range(3)); // out-of-bounds target
            } else if rng.chance(1, 5) {
                row.push(u); // self-loop
                stats.self_loops += 1;
            } else {
                let target = rng.gen_range(n);
                row.push(target);
            }
        }
        // Explicitly inject duplicate edge sometimes to exercise dedup convention.
        if !row.is_empty() && rng.chance(1, 4) {
            let dup = row[rng.gen_range(row.len())];
            row.push(dup);
            stats.input_multi_edges += 1;
        }
    }

    // Simulate as we build operations so we generate both legal multi-node folds
    // (including nested folds) AND deliberate rejection modes.
    let mut sim_graph = CollapseGraph::from_cfg(&cfg);
    let mut ops = Vec::new();
    let num_ops = 1 + rng.gen_range(12);
    for _ in 0..num_ops {
        let live: Vec<NodeId> = sim_graph.live_nodes().collect();
        if live.is_empty() || rng.chance(1, 4) {
            // VirtualizeEdge
            let cap = sim_graph.node_capacity();
            let from = if cap == 0 || rng.chance(1, 6) {
                cap + rng.gen_range(2)
            } else {
                rng.gen_range(cap)
            };
            let to = if cap == 0 || rng.chance(1, 6) {
                cap + rng.gen_range(2)
            } else {
                rng.gen_range(cap)
            };
            sim_graph.virtualize_edge(from, to);
            ops.push(CollapseOp::VirtualizeEdge { from, to });
            continue;
        }

        let op = match rng.gen_range(10) {
            0 => CollapseOp::Collapse {
                members: Vec::new(),
                entry: live[0],
            },
            1 => {
                // Dead or out-of-bounds member
                let mut members = vec![live[0]];
                let dead = (0..=sim_graph.node_capacity() + 1)
                    .find(|id| !sim_graph.is_live(*id))
                    .unwrap_or(sim_graph.node_capacity());
                members.push(dead);
                CollapseOp::Collapse {
                    entry: live[0],
                    members,
                }
            }
            2 => {
                // Entry not in members
                let entry_candidate = (0..sim_graph.node_capacity())
                    .find(|id| *id != live[0])
                    .unwrap_or(live[0] + 1);
                CollapseOp::Collapse {
                    members: vec![live[0]],
                    entry: entry_candidate,
                }
            }
            3..=5 => {
                // Guided single-entry region candidate constructed from an entry +
                // reachable neighbors whose predecessors stay inside the set.
                let entry = live[rng.gen_range(live.len())];
                let mut region = BTreeSet::from([entry]);
                let desired = 1 + rng.gen_range(live.len().min(4));
                for _ in 0..desired {
                    let candidates: Vec<NodeId> = region
                        .iter()
                        .flat_map(|&u| sim_graph.successors(u).iter().copied())
                        .filter(|v| !region.contains(v) && sim_graph.is_live(*v))
                        .collect();
                    let legal: Vec<NodeId> = candidates
                        .iter()
                        .copied()
                        .filter(|&cand| {
                            sim_graph
                                .predecessors(cand)
                                .iter()
                                .all(|p| region.contains(p))
                        })
                        .collect();
                    if let Some(&pick) = if !legal.is_empty() {
                        Some(&legal[rng.gen_range(legal.len())])
                    } else {
                        None
                    } {
                        region.insert(pick);
                    }
                }
                CollapseOp::Collapse {
                    members: region.into_iter().collect(),
                    entry,
                }
            }
            _ => {
                // Random subset of live nodes (frequently hits SideEntry)
                let count = 1 + rng.gen_range(live.len().min(4));
                let mut chosen = BTreeSet::new();
                for _ in 0..count {
                    chosen.insert(live[rng.gen_range(live.len())]);
                }
                let members: Vec<NodeId> = chosen.into_iter().collect();
                let entry = members[rng.gen_range(members.len())];
                CollapseOp::Collapse { members, entry }
            }
        };

        if let CollapseOp::Collapse { ref members, entry } = op {
            let _ = sim_graph.collapse(members, entry, Vec::new());
        }
        ops.push(op);
    }

    CollapseCase { cfg, ops }
}

trait ContractionBackend {
    fn init(cfg: &[Vec<usize>]) -> Self;
    fn check(&self, members: &[NodeId], entry: NodeId) -> Result<(), CollapseError>;
    fn collapse(&mut self, members: &[NodeId], entry: NodeId) -> Result<NodeId, CollapseError>;
    fn virtualize(&mut self, from: NodeId, to: NodeId) -> bool;
    fn inspect(&self) -> GraphSnapshot;
}

impl ContractionBackend for CollapseGraph {
    fn init(cfg: &[Vec<usize>]) -> Self {
        CollapseGraph::from_cfg(cfg)
    }

    fn check(&self, members: &[NodeId], entry: NodeId) -> Result<(), CollapseError> {
        self.check_single_entry(members, entry)
    }

    fn collapse(&mut self, members: &[NodeId], entry: NodeId) -> Result<NodeId, CollapseError> {
        self.collapse(members, entry, Vec::new())
    }

    fn virtualize(&mut self, from: NodeId, to: NodeId) -> bool {
        self.virtualize_edge(from, to)
    }

    fn inspect(&self) -> GraphSnapshot {
        GraphSnapshot::capture(self)
    }
}

fn collapse_errors_equivalent(
    actual: &CollapseError,
    expected: &CollapseError,
    pre_edges: &BTreeSet<(NodeId, NodeId)>,
    members: &[NodeId],
    entry: NodeId,
) -> bool {
    match (actual, expected) {
        (
            CollapseError::SideEntry { from: af, to: at },
            CollapseError::SideEntry { to: mt, .. },
        ) => {
            at == mt
                && *at != entry
                && members.contains(at)
                && !members.contains(af)
                && pre_edges.contains(&(*af, *at))
        }
        _ => actual == expected,
    }
}

fn run_collapse_case_with<B: ContractionBackend>(
    case: &CollapseCase,
    mut stats: Option<&mut CoverageStats>,
    check_boundary_against: Option<&dyn Fn(&CollapseGraph)>,
) -> Result<(), String> {
    let _ = check_boundary_against;
    let mut model = QuotientModel::from_cfg(&case.cfg);
    let mut graph = B::init(&case.cfg);

    for (step_idx, op) in case.ops.iter().enumerate() {
        let snap_before = graph.inspect();
        let pre_edges = model.edges.clone();
        match op {
            CollapseOp::Collapse { members, entry } => {
                let model_res = model.collapse(members, *entry);
                let pre_check = graph.check(members, *entry);
                if pre_check.is_ok() != model_res.is_ok() {
                    return Err(format!(
                        "step {step_idx}: check_single_entry({members:?}, {entry}) mismatch: actual={pre_check:?}, model={model_res:?}"
                    ));
                }
                let actual_res = graph.collapse(members, *entry);
                if let Some(st) = stats.as_deref_mut() {
                    match &actual_res {
                        Ok(_) => {
                            if members.len() > 1 {
                                st.legal_multi_node_collapses += 1;
                                if members.iter().any(|&m| snap_before.ownership[&m].len() > 1) {
                                    st.nested_collapses += 1;
                                }
                            }
                        }
                        Err(CollapseError::EmptyRegion) => st.empty_region_rejects += 1,
                        Err(CollapseError::DeadMember(_)) => st.dead_member_rejects += 1,
                        Err(CollapseError::EntryNotAMember(_)) => st.entry_not_member_rejects += 1,
                        Err(CollapseError::SideEntry { .. }) => st.side_entry_rejects += 1,
                    }
                }
                match (&actual_res, &model_res) {
                    (Ok(a_id), Ok(m_id)) => {
                        if a_id != m_id {
                            return Err(format!(
                                "step {step_idx}: surviving id {a_id} != model {m_id}"
                            ));
                        }
                    }
                    (Err(a_err), Err(m_err)) => {
                        // Error parity + state unchanged on rejection.
                        if !collapse_errors_equivalent(a_err, m_err, &pre_edges, members, *entry) {
                            return Err(format!(
                                "step {step_idx}: error variant mismatch: actual={a_err:?} model={m_err:?}"
                            ));
                        }
                        if graph.inspect() != snap_before {
                            return Err(format!(
                                "step {step_idx}: rejected collapse {actual_res:?} mutated graph state"
                            ));
                        }
                    }
                    _ => {
                        return Err(format!(
                            "step {step_idx}: collapse result mismatch: actual={actual_res:?} model={model_res:?}"
                        ));
                    }
                }
            }
            CollapseOp::VirtualizeEdge { from, to } => {
                let model_res = model.virtualize_edge(*from, *to);
                let actual_res = graph.virtualize(*from, *to);
                if let Some(st) = stats.as_deref_mut() {
                    if actual_res {
                        st.virtualize_hits += 1;
                    } else {
                        st.virtualize_misses += 1;
                    }
                }
                if actual_res != model_res {
                    return Err(format!(
                        "step {step_idx}: virtualize_edge({from}, {to}) actual={actual_res} != model={model_res}"
                    ));
                }
            }
        }

        // Compare full snapshot against model-rendered snapshot!
        let actual = graph.inspect();
        let expected_live: Vec<NodeId> = model.live.keys().copied().collect();
        if actual.live_nodes != expected_live || actual.live_count != expected_live.len() {
            return Err(format!(
                "step {step_idx}: live nodes {:?} != model {expected_live:?}",
                actual.live_nodes
            ));
        }
        if actual.ownership != model.live {
            return Err(format!(
                "step {step_idx}: ownership {:?} != model {:?}",
                actual.ownership, model.live
            ));
        }
        if actual.entries != model.entry_block {
            return Err(format!(
                "step {step_idx}: entry_block {:?} != model {:?}",
                actual.entries, model.entry_block
            ));
        }
        for id in 0..actual.node_capacity {
            let succ_set: BTreeSet<NodeId> = actual.succs[id].iter().copied().collect();
            let pred_set: BTreeSet<NodeId> = actual.preds[id].iter().copied().collect();
            if succ_set.len() != actual.succs[id].len() {
                return Err(format!(
                    "step {step_idx}: duplicate succs on node {id}: {:?}",
                    actual.succs[id]
                ));
            }
            if pred_set.len() != actual.preds[id].len() {
                return Err(format!(
                    "step {step_idx}: duplicate preds on node {id}: {:?}",
                    actual.preds[id]
                ));
            }
            let expected_succ: BTreeSet<NodeId> = model
                .edges
                .iter()
                .filter(|&&(u, _)| u == id)
                .map(|&(_, v)| v)
                .collect();
            let expected_pred: BTreeSet<NodeId> = model
                .edges
                .iter()
                .filter(|&&(_, v)| v == id)
                .map(|&(u, _)| u)
                .collect();
            if succ_set != expected_succ {
                return Err(format!(
                    "step {step_idx}: node {id} succ {succ_set:?} != model {expected_succ:?}"
                ));
            }
            if pred_set != expected_pred {
                return Err(format!(
                    "step {step_idx}: node {id} pred {pred_set:?} != model {expected_pred:?}"
                ));
            }
        }
    }
    Ok(())
}

fn verify_production_collapse_case(
    case: &CollapseCase,
    stats: Option<&mut CoverageStats>,
) -> Result<(), String> {
    // Run direct invariant checks on CollapseGraph itself AND backend comparison.
    let mut model = QuotientModel::from_cfg(&case.cfg);
    let mut graph = CollapseGraph::from_cfg(&case.cfg);
    verify_graph_matches_model(&graph, &model, "init")?;
    for (i, op) in case.ops.iter().enumerate() {
        let snap = GraphSnapshot::capture(&graph);
        let pre_edges = model.edges.clone();
        match op {
            CollapseOp::Collapse { members, entry } => {
                let pre = graph.check_single_entry(members, *entry);
                let m = model.collapse(members, *entry);
                let a = graph.collapse(members, *entry, Vec::new());
                let eq = match (&a, &m) {
                    (Ok(x), Ok(y)) => x == y,
                    (Err(ae), Err(me)) => {
                        collapse_errors_equivalent(ae, me, &pre_edges, members, *entry)
                    }
                    _ => false,
                };
                if pre.is_ok() != m.is_ok() || !eq {
                    return Err(format!(
                        "op {i} collapse({members:?}, {entry}): pre={pre:?} a={a:?} m={m:?}"
                    ));
                }
                if a.is_err() && GraphSnapshot::capture(&graph) != snap {
                    return Err(format!("op {i} rejected collapse mutated graph"));
                }
            }
            CollapseOp::VirtualizeEdge { from, to } => {
                let m = model.virtualize_edge(*from, *to);
                let a = graph.virtualize_edge(*from, *to);
                if a != m {
                    return Err(format!("op {i} virtualize({from},{to}): a={a} m={m}"));
                }
            }
        }
        verify_graph_matches_model(&graph, &model, &format!("after op {i}"))?;
    }
    run_collapse_case_with::<CollapseGraph>(case, stats, None)
}

/// Validity-preserving shrinker: keeps `members` distinct and drops ops/edges/nodes
/// only while the predicate still fails.
fn shrink_collapse_case(
    initial: CollapseCase,
    pred: impl Fn(&CollapseCase) -> bool,
) -> CollapseCase {
    let mut best = initial;
    loop {
        let mut improved = false;

        // 1. Shrink operation list (never empty if failure depends on at least 1 op)
        for idx in (0..best.ops.len()).rev() {
            if best.ops.len() <= 1 {
                break;
            }
            let mut cand = best.clone();
            cand.ops.remove(idx);
            if pred(&cand) {
                best = cand;
                improved = true;
                break;
            }
        }
        if improved {
            continue;
        }

        // 2. Shrink Collapse member sets while keeping `entry` when present
        for op_idx in 0..best.ops.len() {
            if let CollapseOp::Collapse { members, entry } = &best.ops[op_idx]
                && members.len() > 2
            {
                for m_idx in (0..members.len()).rev() {
                    if members[m_idx] == *entry {
                        continue;
                    }
                    let mut cand = best.clone();
                    if let CollapseOp::Collapse {
                        members: cand_members,
                        ..
                    } = &mut cand.ops[op_idx]
                    {
                        cand_members.remove(m_idx);
                    }
                    if pred(&cand) {
                        best = cand;
                        improved = true;
                        break;
                    }
                }
            }
            if improved {
                break;
            }
        }
        if improved {
            continue;
        }

        // 3. Drop individual CFG edges
        for u in 0..best.cfg.len() {
            for e_idx in (0..best.cfg[u].len()).rev() {
                let mut cand = best.clone();
                cand.cfg[u].remove(e_idx);
                if pred(&cand) {
                    best = cand;
                    improved = true;
                    break;
                }
            }
            if improved {
                break;
            }
        }
        if improved {
            continue;
        }

        // 4. Trim trailing node if unreferenced by any edge or op
        if best.cfg.len() > 1 {
            let last = best.cfg.len() - 1;
            let last_unused = best.cfg[last].is_empty()
                && best.cfg.iter().all(|outs| !outs.contains(&last))
                && best.ops.iter().all(|op| match op {
                    CollapseOp::Collapse { members, entry } => {
                        *entry != last && !members.contains(&last)
                    }
                    CollapseOp::VirtualizeEdge { from, to } => *from != last && *to != last,
                });
            if last_unused {
                let mut cand = best.clone();
                cand.cfg.pop();
                if pred(&cand) {
                    best = cand;
                    improved = true;
                }
            }
        }

        if !improved {
            break;
        }
    }
    best
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| {
            let trimmed = v.trim();
            if let Some(hex) = trimmed.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).ok()
            } else {
                trimmed.parse().ok()
            }
        })
        .unwrap_or(default)
}

#[test]
fn seeded_property_campaign_matches_independent_quotient_model() {
    let seed = env_u64("FISSION_PROP_SEED", DEFAULT_SEED);
    let cases = env_usize("FISSION_PROP_CASES", DEFAULT_CASES);
    let mut rng = SplitMix64(seed);
    let mut stats = CoverageStats::default();

    for case_idx in 0..cases {
        let case = generate_collapse_case(&mut rng, &mut stats);
        if let Err(err) = verify_production_collapse_case(&case, Some(&mut stats)) {
            let min =
                shrink_collapse_case(case, |c| verify_production_collapse_case(c, None).is_err());
            panic!(
                "CollapseGraph property failure (seed=0x{seed:x}, case={case_idx}): {err}\nminimal counterexample: {min:?}"
            );
        }
    }

    assert!(stats.input_multi_edges > 0, "{stats:?}");
    assert!(stats.self_loops > 0, "{stats:?}");
    assert!(stats.legal_multi_node_collapses > 0, "{stats:?}");
    assert!(stats.nested_collapses > 0, "{stats:?}");
    assert!(stats.empty_region_rejects > 0, "{stats:?}");
    assert!(stats.dead_member_rejects > 0, "{stats:?}");
    assert!(stats.entry_not_member_rejects > 0, "{stats:?}");
    assert!(stats.side_entry_rejects > 0, "{stats:?}");
    assert!(stats.virtualize_hits > 0, "{stats:?}");
    assert!(stats.virtualize_misses > 0, "{stats:?}");
}

#[test]
fn minimized_regression_cases_replay_deterministically() {
    let cases = [
        // 1. Self-loop + chain retired into a single node.
        CollapseCase {
            cfg: vec![vec![0, 1], vec![0]],
            ops: vec![CollapseOp::Collapse {
                members: vec![0, 1],
                entry: 0,
            }],
        },
        // 2. Diamond region folded cleanly then chained with exit node.
        CollapseCase {
            cfg: vec![vec![1, 2], vec![3], vec![3], vec![]],
            ops: vec![CollapseOp::Collapse {
                members: vec![0, 1, 2, 3],
                entry: 0,
            }],
        },
        // 3. Side entry blocks region initially, then becomes legal once neighbor folds away.
        CollapseCase {
            cfg: vec![vec![1, 2], vec![2], vec![3], vec![]],
            ops: vec![
                CollapseOp::Collapse {
                    members: vec![2, 3],
                    entry: 2,
                },
                CollapseOp::Collapse {
                    members: vec![0, 1],
                    entry: 0,
                },
                CollapseOp::Collapse {
                    members: vec![0, 2],
                    entry: 0,
                },
            ],
        },
        // 4. Multi-edge + out-of-bounds target + rejected side-entry + edge virtualization.
        CollapseCase {
            cfg: vec![vec![1, 1, 99], vec![2], vec![1]],
            ops: vec![
                CollapseOp::Collapse {
                    members: vec![1, 2],
                    entry: 1,
                },
                CollapseOp::VirtualizeEdge { from: 0, to: 1 },
                CollapseOp::Collapse {
                    members: vec![1, 2],
                    entry: 1,
                },
            ],
        },
    ];
    for (idx, case) in cases.iter().enumerate() {
        verify_production_collapse_case(case, None)
            .unwrap_or_else(|e| panic!("minimized regression {idx} failed: {e}"));
    }
}

/// Deliberately faulty test-local mutant implementations to prove the oracle
/// and shrinker catch real bugs.
#[derive(Clone, Copy)]
enum FaultyMode {
    DropsExternalOutgoingEdge,
    IgnoresSideEntryCheck,
    LeavesStalePredecessorOnTombstone,
}

struct FaultyContractionGraph {
    model: QuotientModel,
    stale_preds: BTreeMap<NodeId, BTreeSet<NodeId>>,
    mode: FaultyMode,
}

impl ContractionBackend for FaultyContractionGraph {
    fn init(cfg: &[Vec<usize>]) -> Self {
        Self {
            model: QuotientModel::from_cfg(cfg),
            stale_preds: BTreeMap::new(),
            mode: FaultyMode::DropsExternalOutgoingEdge,
        }
    }

    fn check(&self, members: &[NodeId], entry: NodeId) -> Result<(), CollapseError> {
        if matches!(self.mode, FaultyMode::IgnoresSideEntryCheck) {
            if members.is_empty() {
                return Err(CollapseError::EmptyRegion);
            }
            for &m in members {
                if !self.model.is_live(m) {
                    return Err(CollapseError::DeadMember(m));
                }
            }
            if !members.contains(&entry) {
                return Err(CollapseError::EntryNotAMember(entry));
            }
            return Ok(());
        }
        self.model.check_single_entry(members, entry)
    }

    fn collapse(&mut self, members: &[NodeId], entry: NodeId) -> Result<NodeId, CollapseError> {
        self.check(members, entry)?;
        let saved_edges = self.model.edges.clone();
        // Bypass `check_single_entry` in model when testing `IgnoresSideEntryCheck`.
        if matches!(self.mode, FaultyMode::IgnoresSideEntryCheck) {
            let set: BTreeSet<NodeId> = members.iter().copied().collect();
            let survived_entry = self.model.entry_block[&entry];
            let mut merged = BTreeSet::new();
            for &m in members {
                if let Some(blocks) = self.model.live.remove(&m) {
                    merged.extend(blocks);
                }
            }
            self.model
                .entry_block
                .retain(|id, _| self.model.live.contains_key(id));
            self.model
                .edges
                .retain(|&(u, v)| !set.contains(&u) && !set.contains(&v));
            self.model.live.insert(entry, merged);
            self.model.entry_block.insert(entry, survived_entry);
            return Ok(entry);
        }

        let res = self.model.collapse(members, entry)?;
        match self.mode {
            FaultyMode::DropsExternalOutgoingEdge => {
                // Bug: drop one outgoing edge from `entry`.
                if let Some(edge) = self.model.edges.iter().find(|&&(u, _)| u == entry).copied() {
                    self.model.edges.remove(&edge);
                }
            }
            FaultyMode::LeavesStalePredecessorOnTombstone => {
                let set: BTreeSet<NodeId> = members.iter().copied().collect();
                for &m in members {
                    if m != entry {
                        for &(u, v) in &saved_edges {
                            if v == m && !set.contains(&u) {
                                self.stale_preds.entry(m).or_default().insert(u);
                            }
                        }
                        if saved_edges.iter().any(|&(u, v)| u == entry && v == m) {
                            self.stale_preds.entry(m).or_default().insert(entry);
                        }
                    }
                }
            }
            FaultyMode::IgnoresSideEntryCheck => {}
        }
        Ok(res)
    }

    fn virtualize(&mut self, from: NodeId, to: NodeId) -> bool {
        self.model.virtualize_edge(from, to)
    }

    fn inspect(&self) -> GraphSnapshot {
        let mut owned = BTreeMap::new();
        let mut entries = BTreeMap::new();
        let mut governing = BTreeMap::new();
        let mut live_nodes = Vec::new();
        let mut succs = vec![Vec::new(); self.model.n_orig];
        let mut preds = vec![Vec::new(); self.model.n_orig];
        for (id, blocks) in &self.model.live {
            live_nodes.push(*id);
            owned.insert(*id, blocks.clone());
            entries.insert(*id, self.model.entry_block[id]);
            governing.insert(*id, if blocks.len() == 1 { Some(*id) } else { None });
        }
        for &(u, v) in &self.model.edges {
            succs[u].push(v);
            preds[v].push(u);
        }
        for (tomb, extra) in &self.stale_preds {
            if !self.model.is_live(*tomb) {
                preds[*tomb].extend(extra.iter().copied());
            }
        }
        GraphSnapshot {
            node_capacity: self.model.n_orig,
            live_count: live_nodes.len(),
            live_nodes,
            entries,
            ownership: owned,
            governing,
            succs,
            preds,
        }
    }
}

fn run_faulty(case: &CollapseCase, mode: FaultyMode) -> Result<(), String> {
    let mut b = FaultyContractionGraph {
        model: QuotientModel::from_cfg(&case.cfg),
        stale_preds: BTreeMap::new(),
        mode,
    };
    let mut model = QuotientModel::from_cfg(&case.cfg);
    for (step_idx, op) in case.ops.iter().enumerate() {
        let snap_before = b.inspect();
        match op {
            CollapseOp::Collapse { members, entry } => {
                let model_res = model.collapse(members, *entry);
                let pre = b.check(members, *entry);
                if pre.is_ok() != model_res.is_ok() {
                    return Err(format!("step {step_idx}: check mismatch"));
                }
                let actual_res = b.collapse(members, *entry);
                if actual_res != model_res {
                    return Err(format!("step {step_idx}: collapse result mismatch"));
                }
                if actual_res.is_err() && b.inspect() != snap_before {
                    return Err(format!("step {step_idx}: error mutated state"));
                }
            }
            CollapseOp::VirtualizeEdge { from, to } => {
                if b.virtualize(*from, *to) != model.virtualize_edge(*from, *to) {
                    return Err(format!("step {step_idx}: virtualize mismatch"));
                }
            }
        }
        let actual = b.inspect();
        for id in 0..actual.node_capacity {
            let exp_succ: BTreeSet<NodeId> = model
                .edges
                .iter()
                .filter(|&&(u, _)| u == id)
                .map(|&(_, v)| v)
                .collect();
            let exp_pred: BTreeSet<NodeId> = model
                .edges
                .iter()
                .filter(|&&(_, v)| v == id)
                .map(|&(u, _)| u)
                .collect();
            if actual.succs[id].iter().copied().collect::<BTreeSet<_>>() != exp_succ
                || actual.preds[id].iter().copied().collect::<BTreeSet<_>>() != exp_pred
            {
                return Err(format!("step {step_idx}: edge mismatch on node {id}"));
            }
        }
    }
    Ok(())
}

#[test]
fn property_harness_detects_faulty_contraction_implementations() {
    let mut rng = SplitMix64(DEFAULT_SEED ^ 0x5555);
    let mut stats = CoverageStats::default();
    let corpus: Vec<CollapseCase> = (0..100)
        .map(|_| generate_collapse_case(&mut rng, &mut stats))
        .collect();

    for mode in [
        FaultyMode::DropsExternalOutgoingEdge,
        FaultyMode::IgnoresSideEntryCheck,
        FaultyMode::LeavesStalePredecessorOnTombstone,
    ] {
        let caught = corpus.iter().any(|c| run_faulty(c, mode).is_err());
        assert!(caught, "faulty mutant should have been caught");
    }
}

#[test]
fn shrinker_minimizes_faulty_contraction_counterexample() {
    // Non-minimal 6-node CFG + noisy operations where the bug only needs a 3-node
    // subgraph with 1 collapse operation (`0 -> 1 -> 2` collapsing `{0, 1}`).
    let bloated = CollapseCase {
        cfg: vec![vec![1, 3], vec![2], vec![], vec![4], vec![5], vec![]],
        ops: vec![
            CollapseOp::VirtualizeEdge { from: 4, to: 5 },
            CollapseOp::Collapse {
                members: vec![3, 4],
                entry: 3,
            },
            CollapseOp::Collapse {
                members: vec![0, 1],
                entry: 0,
            },
            CollapseOp::VirtualizeEdge { from: 0, to: 3 },
        ],
    };
    assert!(run_faulty(&bloated, FaultyMode::DropsExternalOutgoingEdge).is_err());
    let minimal = shrink_collapse_case(bloated.clone(), |c| {
        run_faulty(c, FaultyMode::DropsExternalOutgoingEdge).is_err()
    });
    assert!(
        minimal.ops.len() < bloated.ops.len(),
        "expected fewer ops: {:?}",
        minimal
    );
    assert!(
        minimal.cfg.len() < bloated.cfg.len(),
        "expected smaller CFG: {:?}",
        minimal
    );
    assert_eq!(minimal.ops.len(), 1, "minimal op sequence: {:?}", minimal);
}
