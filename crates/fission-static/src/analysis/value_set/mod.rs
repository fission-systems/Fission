//! Value Set Analysis (VSA) and Constant Propagation module.
//!
//! Provides static analysis facts about the values that registers or memory locations
//! can hold at a given address, enabling jump-table resolution, read/write xref refinement,
//! and constant propagation without full decompilation.

use fission_pcode_ir::block_cfg::{ReachableSccCondensation, compute_reachable_scc_condensation};
use fission_pcode_ir::{PcodeFunction, PcodeOpcode, Varnode};
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::hash::{Hash, Hasher};

/// Represents the known possible states of a value during analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbstractValue {
    /// Value is completely unknown.
    Top,
    /// Value is known to be exactly this constant.
    Constant(u64),
    /// Value is a set of known constants (useful for jump tables).
    Set(Vec<u64>),
    /// Value is within a bounded range.
    Range { min: u64, max: u64 },
}

impl Default for AbstractValue {
    fn default() -> Self {
        Self::Top
    }
}

impl AbstractValue {
    pub fn merge(&self, other: &Self) -> Self {
        if self == other {
            return self.clone();
        }
        match (self, other) {
            (Self::Top, _) | (_, Self::Top) => Self::Top,
            (Self::Constant(a), Self::Constant(b)) => {
                let mut values = vec![*a, *b];
                values.sort_unstable();
                values.dedup();
                Self::Set(values)
            }
            (Self::Set(a), Self::Constant(b)) | (Self::Constant(b), Self::Set(a)) => {
                let mut s = a.clone();
                if !s.contains(b) {
                    s.push(*b);
                }
                s.sort_unstable();
                if s.len() > 8 { Self::Top } else { Self::Set(s) }
            }
            (Self::Set(a), Self::Set(b)) => {
                let mut s = a.clone();
                for val in b {
                    if !s.contains(val) {
                        s.push(*val);
                    }
                }
                s.sort_unstable();
                if s.len() > 8 { Self::Top } else { Self::Set(s) }
            }
            _ => Self::Top,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VarnodeKey {
    pub space_id: u64,
    pub offset: u64,
}

impl From<&Varnode> for VarnodeKey {
    fn from(v: &Varnode) -> Self {
        Self {
            space_id: v.space_id,
            offset: v.offset,
        }
    }
}

/// Abstract state at a single program point.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValueState {
    /// Maps varnode offset/ID to their abstract values.
    pub varnodes: FxHashMap<VarnodeKey, AbstractValue>,
}

impl ValueState {
    pub fn merge(&mut self, other: &Self) -> bool {
        let mut changed = false;
        let mut keys: Vec<VarnodeKey> = self.varnodes.keys().cloned().collect();
        keys.extend(
            other
                .varnodes
                .keys()
                .filter(|key| !self.varnodes.contains_key(key))
                .cloned(),
        );
        keys.sort_by_key(|key| (key.space_id, key.offset));

        for key in keys {
            // A missing definition means Top at a join.  The join must be
            // commutative: inserting a value merely because it arrived in
            // `other` would make the result depend on predecessor order.
            let merged = match (self.varnodes.get(&key), other.varnodes.get(&key)) {
                (Some(left), Some(right)) => left.merge(right),
                _ => AbstractValue::Top,
            };
            let old = self.varnodes.get(&key).cloned().unwrap_or_default();
            if old == merged {
                continue;
            }
            changed = true;
            if merged == AbstractValue::Top {
                self.varnodes.remove(&key);
            } else {
                self.varnodes.insert(key, merged);
            }
        }
        changed
    }

    pub fn get_value(&self, v: &Varnode) -> AbstractValue {
        if v.is_constant {
            return AbstractValue::Constant(mask_for_size(v.constant_val as u64, v.size));
        }
        self.varnodes
            .get(&VarnodeKey::from(v))
            .cloned()
            .unwrap_or(AbstractValue::Top)
    }

    pub fn set_value(&mut self, v: &Varnode, val: AbstractValue) {
        let masked = mask_abstract_value(val, v.size);
        if masked == AbstractValue::Top {
            self.varnodes.remove(&VarnodeKey::from(v));
        } else {
            self.varnodes.insert(VarnodeKey::from(v), masked);
        }
    }
}

fn mask_for_size(value: u64, size: u32) -> u64 {
    match size {
        0 => 0,
        1..=7 => value & ((1u64 << (size * 8)) - 1),
        _ => value,
    }
}

fn sign_extend_for_size(value: u64, size: u32) -> i64 {
    let bits = size.saturating_mul(8);
    if bits == 0 {
        return 0;
    }
    if bits >= 64 {
        return value as i64;
    }
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

fn mask_abstract_value(val: AbstractValue, size: u32) -> AbstractValue {
    match val {
        AbstractValue::Constant(c) => AbstractValue::Constant(mask_for_size(c, size)),
        AbstractValue::Set(mut vals) => {
            for v in &mut vals {
                *v = mask_for_size(*v, size);
            }
            vals.sort_unstable();
            vals.dedup();
            AbstractValue::Set(vals)
        }
        other => other,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VsaFact {
    DataRead {
        instruction_addr: u64,
        target_addr: u64,
        pcode_op: PcodeOpcode,
    },
    DataWrite {
        instruction_addr: u64,
        target_addr: u64,
        pcode_op: PcodeOpcode,
    },
    JumpTableTarget {
        instruction_addr: u64,
        targets: Vec<u64>,
        pcode_op: PcodeOpcode,
    },
}

/// Accounting counters for VSA fact accumulation and deduplication.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VsaFactStats {
    pub total_emissions: u64,
    pub unique_facts: usize,
    pub duplicate_emissions: u64,
    pub equality_checks: u64,
}

enum FactBucket {
    Single(usize),
    Many(Vec<usize>),
}

#[inline]
fn hash_vsa_fact(fact: &VsaFact) -> u64 {
    let mut hasher = FxHasher::default();
    fact.hash(&mut hasher);
    hasher.finish()
}

/// Resource bounds enforced by [`ValueSetAnalyzer::analyze_with_budget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VsaWorkBudget {
    /// Maximum total basic-block transfers (`first_visits + repeat_transfers`).
    pub max_block_transfers: usize,
    /// Maximum repeat basic-block transfers inside cyclic SCCs.
    pub max_repeat_transfers: usize,
    /// Maximum outgoing CFG edge relaxations.
    pub max_edge_relaxations: usize,
}

impl Default for VsaWorkBudget {
    fn default() -> Self {
        Self {
            max_block_transfers: 100_000,
            max_repeat_transfers: 10_000,
            max_edge_relaxations: 250_000,
        }
    }
}

/// Reason why VSA terminated before reaching a fixed point across all reachable blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VsaIncompleteReason {
    EmptyFunction,
    BlockTransferBudgetExhausted,
    RepeatTransferBudgetExhausted,
    EdgeRelaxationBudgetExhausted,
}

/// Explicit completion outcome of [`ValueSetAnalyzer::analyze_with_budget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VsaAnalysisStatus {
    Converged,
    Incomplete(VsaIncompleteReason),
}

impl VsaAnalysisStatus {
    pub fn is_converged(&self) -> bool {
        matches!(self, Self::Converged)
    }
}

/// Deterministic work accounting for one [`ValueSetAnalyzer`] execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VsaWorkStats {
    pub total_blocks: usize,
    pub reachable_blocks: usize,
    pub reachable_edges: usize,
    pub scc_count: usize,
    pub cyclic_scc_count: usize,
    pub first_visits: u64,
    pub repeat_transfers: u64,
    pub edge_relaxations: u64,
    pub state_changes: u64,
    pub ops_evaluated: u64,
    pub estimated_memory_bytes: usize,
}

impl VsaWorkStats {
    pub fn total_transfers(&self) -> u64 {
        self.first_visits + self.repeat_transfers
    }
}

/// Computes Value Set Analysis over a Pcode function.
#[derive(Default)]
pub struct ValueSetAnalyzer {
    /// The abstract state at the beginning of each block.
    pub block_states: FxHashMap<usize, ValueState>,
    /// Facts extracted during analysis, preserved in insertion order.
    facts: Vec<VsaFact>,
    /// Canonical hash index mapping `hash_vsa_fact(&fact)` to indices in `facts`.
    fact_index: FxHashMap<u64, FactBucket>,
    /// Instrumentation for total emissions, duplicates suppressed, and equality comparisons.
    fact_stats: VsaFactStats,
    /// Work accounting for the most recent analysis run.
    work_stats: VsaWorkStats,
    /// Explicit convergence/incompleteness status for the most recent run.
    last_status: Option<VsaAnalysisStatus>,
}

impl ValueSetAnalyzer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Return work accounting recorded during the most recent analysis call.
    pub fn work_stats(&self) -> VsaWorkStats {
        self.work_stats
    }

    /// Return whether the most recent analysis converged or hit a limit.
    pub fn last_status(&self) -> Option<VsaAnalysisStatus> {
        self.last_status
    }

    /// Return extracted facts in deterministic insertion order.
    pub fn facts(&self) -> &[VsaFact] {
        &self.facts
    }

    /// Number of distinct extracted facts.
    pub fn fact_count(&self) -> usize {
        self.facts.len()
    }

    /// Return fact deduplication and comparison telemetry.
    pub fn fact_stats(&self) -> VsaFactStats {
        self.fact_stats
    }

    /// Insert a fact if not already present, maintaining canonical hash index consistency.
    /// Returns `true` when inserted and `false` when an exact duplicate was suppressed.
    pub fn push_fact(&mut self, fact: VsaFact) -> bool {
        self.emit_fact(fact)
    }

    /// Clear all accumulated facts and reset the canonical hash index and counters.
    pub fn clear_facts(&mut self) {
        self.facts.clear();
        self.fact_index.clear();
        self.fact_stats = VsaFactStats::default();
    }

    /// Record a fact unless this exact fact is already recorded. A block is
    /// evaluated again whenever its entry state grows, so the same load or
    /// indirect branch reaches here once per visit; the facts a visit adds
    /// that an earlier one did not (a wider target set, a new address) are
    /// still new facts and are kept.
    fn emit_fact(&mut self, fact: VsaFact) -> bool {
        self.fact_stats.total_emissions += 1;
        let hash = hash_vsa_fact(&fact);

        if let Some(bucket) = self.fact_index.get_mut(&hash) {
            match bucket {
                FactBucket::Single(existing_idx) => {
                    self.fact_stats.equality_checks += 1;
                    if self.facts[*existing_idx] == fact {
                        self.fact_stats.duplicate_emissions += 1;
                        return false;
                    }
                    let new_idx = self.facts.len();
                    let first_idx = *existing_idx;
                    self.facts.push(fact);
                    *bucket = FactBucket::Many(vec![first_idx, new_idx]);
                    self.fact_stats.unique_facts = self.facts.len();
                    return true;
                }
                FactBucket::Many(indices) => {
                    for &idx in indices.iter() {
                        self.fact_stats.equality_checks += 1;
                        if self.facts[idx] == fact {
                            self.fact_stats.duplicate_emissions += 1;
                            return false;
                        }
                    }
                    let new_idx = self.facts.len();
                    self.facts.push(fact);
                    indices.push(new_idx);
                    self.fact_stats.unique_facts = self.facts.len();
                    return true;
                }
            }
        }

        let idx = self.facts.len();
        self.facts.push(fact);
        self.fact_index.insert(hash, FactBucket::Single(idx));
        self.fact_stats.unique_facts = self.facts.len();
        true
    }

    /// Converts all collected VSA facts into `Xref` instances.
    ///
    /// Each distinct `(from, to, kind)` appears once: a jump-table fact that
    /// grows from `[A]` to `[A, B]` over two visits otherwise reports `A` twice.
    pub fn into_xrefs(&self) -> Vec<crate::analysis::xrefs::Xref> {
        let mut xrefs = Vec::new();
        for fact in &self.facts {
            match fact {
                VsaFact::DataRead {
                    instruction_addr,
                    target_addr,
                    pcode_op: _,
                } => {
                    xrefs.push(crate::analysis::xrefs::Xref {
                        from_addr: *instruction_addr,
                        to_addr: *target_addr,
                        xref_type: crate::analysis::xrefs::XrefType::DataRead,
                        operand_index: -1,
                        sleigh_kind: None,
                        flow_kind: None,
                    });
                }
                VsaFact::DataWrite {
                    instruction_addr,
                    target_addr,
                    pcode_op: _,
                } => {
                    xrefs.push(crate::analysis::xrefs::Xref {
                        from_addr: *instruction_addr,
                        to_addr: *target_addr,
                        xref_type: crate::analysis::xrefs::XrefType::DataWrite,
                        operand_index: -1,
                        sleigh_kind: None,
                        flow_kind: None,
                    });
                }
                VsaFact::JumpTableTarget {
                    instruction_addr,
                    targets,
                    pcode_op,
                } => {
                    for &target in targets {
                        xrefs.push(crate::analysis::xrefs::Xref {
                            from_addr: *instruction_addr,
                            to_addr: target,
                            xref_type: if *pcode_op == PcodeOpcode::CallInd {
                                crate::analysis::xrefs::XrefType::Call
                            } else {
                                crate::analysis::xrefs::XrefType::Jump
                            },
                            operand_index: -1,
                            sleigh_kind: None,
                            flow_kind: None,
                        });
                    }
                }
            }
        }
        let mut seen = std::collections::HashSet::new();
        xrefs.retain(|x| seen.insert((x.from_addr, x.to_addr, x.xref_type as u8)));
        xrefs
    }

    /// Analyzes a single PcodeFunction and populates abstract states using the default work budget.
    pub fn analyze(&mut self, function: &PcodeFunction) -> bool {
        self.analyze_with_budget(function, VsaWorkBudget::default())
            .is_converged()
    }

    /// Analyzes a single [`PcodeFunction`] by scheduling reachable SCCs in topological
    /// condensation order and iterating cyclic SCCs with a deterministic intra-SCC RPO worklist.
    ///
    /// First-time block evaluations, repeat cyclic transfers, and edge relaxations are accounted
    /// separately under `budget`, and incomplete runs are explicitly distinguished from fixed-point
    /// convergence.
    pub fn analyze_with_budget(
        &mut self,
        function: &PcodeFunction,
        budget: VsaWorkBudget,
    ) -> VsaAnalysisStatus {
        self.block_states.clear();
        self.work_stats = VsaWorkStats {
            total_blocks: function.blocks.len(),
            ..VsaWorkStats::default()
        };

        if function.blocks.is_empty() {
            let status = VsaAnalysisStatus::Incomplete(VsaIncompleteReason::EmptyFunction);
            self.last_status = Some(status);
            return status;
        }

        let n = function.blocks.len();
        let mut adj: Vec<Vec<usize>> = Vec::with_capacity(n);
        let mut seen_succ = FxHashSet::default();
        for block in &function.blocks {
            seen_succ.clear();
            let mut row = Vec::new();
            for &succ in &block.successors {
                let s = succ as usize;
                if s < n && seen_succ.insert(s) {
                    row.push(s);
                }
            }
            adj.push(row);
        }

        let condensation = compute_reachable_scc_condensation(n, 0, &adj);
        self.work_stats.reachable_blocks = condensation.reachable_nodes;
        self.work_stats.reachable_edges = condensation.reachable_edges;
        self.work_stats.scc_count = condensation.components.len();
        self.work_stats.cyclic_scc_count = condensation
            .components
            .iter()
            .filter(|comp| comp.is_cyclic)
            .count();

        self.block_states.insert(0, ValueState::default());
        let mut visited = vec![false; n];
        let mut local_rpo = vec![0usize; n];
        let mut scc_heap: BinaryHeap<Reverse<usize>> = BinaryHeap::new();
        let mut in_worklist: Vec<bool> = Vec::new();

        for (comp_idx, component) in condensation.components.iter().enumerate() {
            if !component.is_cyclic {
                let Some(&block_idx) = component.nodes.first() else {
                    continue;
                };
                if !self.block_states.contains_key(&block_idx) {
                    continue;
                }
                if self.work_stats.total_transfers() >= budget.max_block_transfers as u64 {
                    return self.finish_incomplete(
                        VsaIncompleteReason::BlockTransferBudgetExhausted,
                        &adj,
                        &condensation,
                        visited.len(),
                        local_rpo.len(),
                    );
                }
                visited[block_idx] = true;
                self.work_stats.first_visits += 1;

                if let Some(reason) =
                    self.transfer_and_propagate(function, &adj, block_idx, budget, |_, _| {})
                {
                    return self.finish_incomplete(
                        reason,
                        &adj,
                        &condensation,
                        visited.len(),
                        local_rpo.len(),
                    );
                }
                continue;
            }

            let comp_len = component.nodes.len();
            in_worklist.clear();
            in_worklist.resize(comp_len, false);
            scc_heap.clear();

            for (rpo_idx, &node) in component.nodes.iter().enumerate() {
                local_rpo[node] = rpo_idx;
                if self.block_states.contains_key(&node) {
                    in_worklist[rpo_idx] = true;
                    scc_heap.push(Reverse(rpo_idx));
                }
            }

            while let Some(Reverse(rpo_idx)) = scc_heap.pop() {
                in_worklist[rpo_idx] = false;
                let block_idx = component.nodes[rpo_idx];

                if self.work_stats.total_transfers() >= budget.max_block_transfers as u64 {
                    return self.finish_incomplete(
                        VsaIncompleteReason::BlockTransferBudgetExhausted,
                        &adj,
                        &condensation,
                        visited.len(),
                        local_rpo.len(),
                    );
                }
                if visited[block_idx] {
                    if self.work_stats.repeat_transfers >= budget.max_repeat_transfers as u64 {
                        return self.finish_incomplete(
                            VsaIncompleteReason::RepeatTransferBudgetExhausted,
                            &adj,
                            &condensation,
                            visited.len(),
                            local_rpo.len(),
                        );
                    }
                    self.work_stats.repeat_transfers += 1;
                } else {
                    visited[block_idx] = true;
                    self.work_stats.first_visits += 1;
                }

                if let Some(reason) = self.transfer_and_propagate(
                    function,
                    &adj,
                    block_idx,
                    budget,
                    |succ_idx, changed| {
                        if changed && condensation.component_of[succ_idx] == Some(comp_idx) {
                            let succ_rpo = local_rpo[succ_idx];
                            if !in_worklist[succ_rpo] {
                                in_worklist[succ_rpo] = true;
                                scc_heap.push(Reverse(succ_rpo));
                            }
                        }
                    },
                ) {
                    return self.finish_incomplete(
                        reason,
                        &adj,
                        &condensation,
                        visited.len(),
                        local_rpo.len(),
                    );
                }
            }
        }

        self.work_stats.estimated_memory_bytes = estimate_analyzer_memory(
            &self.block_states,
            &adj,
            &condensation,
            visited.len(),
            local_rpo.len(),
        );
        self.emit_converged_facts(function);
        let status = VsaAnalysisStatus::Converged;
        self.last_status = Some(status);
        status
    }

    /// Emit VSA facts once per reachable block from the converged entry state.
    ///
    /// Emitting inside the fixed-point loop produces order-dependent,
    /// speculative pre-widening facts (for example a transient `target_addr = 0`
    /// store when a pointer register starts at 0 and widens to `Top` along a
    /// backedge). Evaluating each converged block once in block-index order
    /// keeps facts sound, deterministic, and independent of worklist order.
    fn emit_converged_facts(&mut self, function: &PcodeFunction) {
        let mut block_ids: Vec<usize> = self.block_states.keys().copied().collect();
        block_ids.sort_unstable();
        for block_idx in block_ids {
            let Some(block) = function.blocks.get(block_idx) else {
                continue;
            };
            let Some(mut state) = self.block_states.get(&block_idx).cloned() else {
                continue;
            };
            for op in &block.ops {
                self.evaluate_op_with_facts(&mut state, op, true);
            }
        }
    }

    fn finish_incomplete(
        &mut self,
        reason: VsaIncompleteReason,
        adj: &[Vec<usize>],
        condensation: &ReachableSccCondensation,
        visited_len: usize,
        local_rpo_len: usize,
    ) -> VsaAnalysisStatus {
        self.work_stats.estimated_memory_bytes = estimate_analyzer_memory(
            &self.block_states,
            adj,
            condensation,
            visited_len,
            local_rpo_len,
        );
        let status = VsaAnalysisStatus::Incomplete(reason);
        self.last_status = Some(status);
        status
    }

    fn transfer_and_propagate(
        &mut self,
        function: &PcodeFunction,
        adj: &[Vec<usize>],
        block_idx: usize,
        budget: VsaWorkBudget,
        mut on_edge: impl FnMut(usize, bool),
    ) -> Option<VsaIncompleteReason> {
        let block = function.blocks.get(block_idx)?;
        let mut state = self
            .block_states
            .get(&block_idx)
            .cloned()
            .unwrap_or_default();

        self.work_stats.ops_evaluated += block.ops.len() as u64;
        for op in &block.ops {
            self.evaluate_op_with_facts(&mut state, op, false);
        }

        for &succ_idx in &adj[block_idx] {
            if self.work_stats.edge_relaxations >= budget.max_edge_relaxations as u64 {
                return Some(VsaIncompleteReason::EdgeRelaxationBudgetExhausted);
            }
            self.work_stats.edge_relaxations += 1;

            let changed = if let Some(next_state) = self.block_states.get_mut(&succ_idx) {
                next_state.merge(&state)
            } else {
                self.block_states.insert(succ_idx, state.clone());
                true
            };
            if changed {
                self.work_stats.state_changes += 1;
            }
            on_edge(succ_idx, changed);
        }

        None
    }

    /// Evaluate a single P-code operation against `state`, recording any discovered VSA facts.
    pub fn evaluate_op(&mut self, state: &mut ValueState, op: &fission_pcode_ir::PcodeOp) {
        self.evaluate_op_with_facts(state, op, true);
    }

    fn evaluate_op_with_facts(
        &mut self,
        state: &mut ValueState,
        op: &fission_pcode_ir::PcodeOp,
        emit_facts: bool,
    ) {
        match op.opcode {
            PcodeOpcode::Copy => {
                if let (Some(out), Some(in0)) = (&op.output, op.inputs.first()) {
                    let val = mask_abstract_value(state.get_value(in0), out.size);
                    state.set_value(out, val);
                }
            }
            PcodeOpcode::IntZExt => {
                if let (Some(out), Some(in0)) = (&op.output, op.inputs.first()) {
                    match state.get_value(in0) {
                        AbstractValue::Constant(a) => {
                            let extended = mask_for_size(mask_for_size(a, in0.size), out.size);
                            state.set_value(out, AbstractValue::Constant(extended));
                        }
                        _ => state.set_value(out, AbstractValue::Top),
                    }
                }
            }
            PcodeOpcode::IntSExt => {
                if let (Some(out), Some(in0)) = (&op.output, op.inputs.first()) {
                    match state.get_value(in0) {
                        AbstractValue::Constant(a) => {
                            let extended =
                                mask_for_size(sign_extend_for_size(a, in0.size) as u64, out.size);
                            state.set_value(out, AbstractValue::Constant(extended));
                        }
                        _ => state.set_value(out, AbstractValue::Top),
                    }
                }
            }
            PcodeOpcode::IntAdd => {
                if let (Some(out), Some(in0), Some(in1)) =
                    (&op.output, op.inputs.first(), op.inputs.get(1))
                {
                    match (state.get_value(in0), state.get_value(in1)) {
                        (AbstractValue::Constant(a), AbstractValue::Constant(b)) => {
                            state.set_value(
                                out,
                                AbstractValue::Constant(mask_for_size(a.wrapping_add(b), out.size)),
                            );
                        }
                        _ => state.set_value(out, AbstractValue::Top),
                    }
                }
            }
            PcodeOpcode::IntSub => {
                if let (Some(out), Some(in0), Some(in1)) =
                    (&op.output, op.inputs.first(), op.inputs.get(1))
                {
                    match (state.get_value(in0), state.get_value(in1)) {
                        (AbstractValue::Constant(a), AbstractValue::Constant(b)) => {
                            state.set_value(
                                out,
                                AbstractValue::Constant(mask_for_size(a.wrapping_sub(b), out.size)),
                            );
                        }
                        _ => state.set_value(out, AbstractValue::Top),
                    }
                }
            }
            PcodeOpcode::IntMult => {
                if let (Some(out), Some(in0), Some(in1)) =
                    (&op.output, op.inputs.first(), op.inputs.get(1))
                {
                    match (state.get_value(in0), state.get_value(in1)) {
                        (AbstractValue::Constant(a), AbstractValue::Constant(b)) => {
                            state.set_value(
                                out,
                                AbstractValue::Constant(mask_for_size(a.wrapping_mul(b), out.size)),
                            );
                        }
                        _ => state.set_value(out, AbstractValue::Top),
                    }
                }
            }
            PcodeOpcode::IntLeft => {
                if let (Some(out), Some(in0), Some(in1)) =
                    (&op.output, op.inputs.first(), op.inputs.get(1))
                {
                    match (state.get_value(in0), state.get_value(in1)) {
                        (AbstractValue::Constant(a), AbstractValue::Constant(b)) => {
                            let width = u64::from(out.size.saturating_mul(8));
                            let shifted = if width == 0 || b >= width {
                                0
                            } else {
                                mask_for_size(a.wrapping_shl(b as u32), out.size)
                            };
                            state.set_value(out, AbstractValue::Constant(shifted));
                        }
                        _ => state.set_value(out, AbstractValue::Top),
                    }
                }
            }
            PcodeOpcode::IntRight => {
                if let (Some(out), Some(in0), Some(in1)) =
                    (&op.output, op.inputs.first(), op.inputs.get(1))
                {
                    match (state.get_value(in0), state.get_value(in1)) {
                        (AbstractValue::Constant(a), AbstractValue::Constant(b)) => {
                            let width = u64::from(in0.size.saturating_mul(8));
                            let val = mask_for_size(a, in0.size);
                            let shifted = if width == 0 || b >= width {
                                0
                            } else {
                                mask_for_size(val >> (b as u32), out.size)
                            };
                            state.set_value(out, AbstractValue::Constant(shifted));
                        }
                        _ => state.set_value(out, AbstractValue::Top),
                    }
                }
            }
            PcodeOpcode::IntSRight => {
                if let (Some(out), Some(in0), Some(in1)) =
                    (&op.output, op.inputs.first(), op.inputs.get(1))
                {
                    match (state.get_value(in0), state.get_value(in1)) {
                        (AbstractValue::Constant(a), AbstractValue::Constant(b)) => {
                            let width = u64::from(in0.size.saturating_mul(8));
                            let signed = sign_extend_for_size(a, in0.size);
                            let raw = if width == 0 {
                                0
                            } else if b >= width {
                                if signed < 0 { u64::MAX } else { 0 }
                            } else {
                                (signed >> (b as u32)) as u64
                            };
                            state.set_value(
                                out,
                                AbstractValue::Constant(mask_for_size(raw, out.size)),
                            );
                        }
                        _ => state.set_value(out, AbstractValue::Top),
                    }
                }
            }
            PcodeOpcode::IntAnd => {
                if let (Some(out), Some(in0), Some(in1)) =
                    (&op.output, op.inputs.first(), op.inputs.get(1))
                {
                    match (state.get_value(in0), state.get_value(in1)) {
                        (AbstractValue::Constant(a), AbstractValue::Constant(b)) => {
                            state.set_value(
                                out,
                                AbstractValue::Constant(mask_for_size(a & b, out.size)),
                            );
                        }
                        _ => state.set_value(out, AbstractValue::Top),
                    }
                }
            }
            PcodeOpcode::IntOr => {
                if let (Some(out), Some(in0), Some(in1)) =
                    (&op.output, op.inputs.first(), op.inputs.get(1))
                {
                    match (state.get_value(in0), state.get_value(in1)) {
                        (AbstractValue::Constant(a), AbstractValue::Constant(b)) => {
                            state.set_value(
                                out,
                                AbstractValue::Constant(mask_for_size(a | b, out.size)),
                            );
                        }
                        _ => state.set_value(out, AbstractValue::Top),
                    }
                }
            }
            PcodeOpcode::IntXor => {
                if let (Some(out), Some(in0), Some(in1)) =
                    (&op.output, op.inputs.first(), op.inputs.get(1))
                {
                    match (state.get_value(in0), state.get_value(in1)) {
                        (AbstractValue::Constant(a), AbstractValue::Constant(b)) => {
                            state.set_value(
                                out,
                                AbstractValue::Constant(mask_for_size(a ^ b, out.size)),
                            );
                        }
                        _ => state.set_value(out, AbstractValue::Top),
                    }
                }
            }
            PcodeOpcode::Load => {
                if emit_facts && let Some(addr_in) = op.inputs.get(1) {
                    // inputs[0] is space ID, inputs[1] is pointer
                    match state.get_value(addr_in) {
                        AbstractValue::Constant(addr) => {
                            self.emit_fact(VsaFact::DataRead {
                                instruction_addr: op.address,
                                target_addr: addr,
                                pcode_op: op.opcode,
                            });
                        }
                        AbstractValue::Set(addrs) => {
                            for addr in addrs {
                                self.emit_fact(VsaFact::DataRead {
                                    instruction_addr: op.address,
                                    target_addr: addr,
                                    pcode_op: op.opcode,
                                });
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(out) = &op.output {
                    state.set_value(out, AbstractValue::Top); // Load result is unknown without memory model
                }
            }
            PcodeOpcode::Store => {
                if emit_facts && let Some(addr_in) = op.inputs.get(1) {
                    // inputs[0] is space ID, inputs[1] is pointer
                    match state.get_value(addr_in) {
                        AbstractValue::Constant(addr) => {
                            self.emit_fact(VsaFact::DataWrite {
                                instruction_addr: op.address,
                                target_addr: addr,
                                pcode_op: op.opcode,
                            });
                        }
                        AbstractValue::Set(addrs) => {
                            for addr in addrs {
                                self.emit_fact(VsaFact::DataWrite {
                                    instruction_addr: op.address,
                                    target_addr: addr,
                                    pcode_op: op.opcode,
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            PcodeOpcode::BranchInd | PcodeOpcode::CallInd => {
                if emit_facts && let Some(target_in) = op.inputs.get(0) {
                    match state.get_value(target_in) {
                        AbstractValue::Constant(target) => {
                            self.emit_fact(VsaFact::JumpTableTarget {
                                instruction_addr: op.address,
                                targets: vec![target],
                                pcode_op: op.opcode,
                            });
                        }
                        AbstractValue::Set(addrs) => {
                            self.emit_fact(VsaFact::JumpTableTarget {
                                instruction_addr: op.address,
                                targets: addrs,
                                pcode_op: op.opcode,
                            });
                        }
                        _ => {}
                    }
                }
            }
            _ => {
                // If it has an output, we must mark it as Top to prevent stale values
                if let Some(out) = &op.output {
                    state.set_value(out, AbstractValue::Top);
                }
            }
        }
    }
}

fn estimate_analyzer_memory(
    block_states: &FxHashMap<usize, ValueState>,
    adj: &[Vec<usize>],
    condensation: &ReachableSccCondensation,
    visited_len: usize,
    local_rpo_len: usize,
) -> usize {
    let states_bytes = block_states.capacity()
        * (std::mem::size_of::<usize>() + std::mem::size_of::<ValueState>())
        + block_states
            .values()
            .map(|state| {
                state.varnodes.capacity()
                    * (std::mem::size_of::<VarnodeKey>() + std::mem::size_of::<AbstractValue>())
                    + state
                        .varnodes
                        .values()
                        .map(|val| match val {
                            AbstractValue::Set(vals) => {
                                vals.capacity() * std::mem::size_of::<u64>()
                            }
                            _ => 0,
                        })
                        .sum::<usize>()
            })
            .sum::<usize>();
    let adj_bytes = adj.len() * std::mem::size_of::<Vec<usize>>()
        + adj
            .iter()
            .map(|row| row.capacity() * std::mem::size_of::<usize>())
            .sum::<usize>();
    let scratch_bytes =
        visited_len * std::mem::size_of::<bool>() + local_rpo_len * std::mem::size_of::<usize>();
    states_bytes + adj_bytes + condensation.estimated_memory_bytes() + scratch_bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_pcode_ir::{PcodeBasicBlock, PcodeOp};

    #[test]
    fn test_abstract_value_default() {
        assert_eq!(AbstractValue::default(), AbstractValue::Top);
    }

    #[test]
    fn test_value_state_default() {
        let state = ValueState::default();
        assert!(state.varnodes.is_empty());
    }

    #[test]
    fn test_value_set_analyzer_empty() {
        let mut analyzer = ValueSetAnalyzer::new();
        let function = PcodeFunction { blocks: vec![] };
        assert!(!analyzer.analyze(&function));
    }

    #[test]
    fn value_state_merge_is_commutative_and_missing_is_top() {
        let var = Varnode {
            space_id: 1,
            offset: 0x10,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };

        let mut left = ValueState::default();
        left.set_value(&var, AbstractValue::Constant(2));
        let mut right = ValueState::default();
        right.set_value(&var, AbstractValue::Constant(1));

        let mut left_then_right = left.clone();
        left_then_right.merge(&right);
        let mut right_then_left = right.clone();
        right_then_left.merge(&left);
        assert_eq!(left_then_right, right_then_left);
        assert_eq!(
            left_then_right.get_value(&var),
            AbstractValue::Set(vec![1, 2])
        );

        let empty = ValueState::default();
        let mut defined_then_empty = left;
        defined_then_empty.merge(&empty);
        let mut empty_then_defined = empty;
        empty_then_defined.merge(&right);
        assert_eq!(defined_then_empty.get_value(&var), AbstractValue::Top);
        assert_eq!(empty_then_defined.get_value(&var), AbstractValue::Top);
    }

    #[test]
    fn constant_indirect_target_emits_jump_fact() {
        let mut analyzer = ValueSetAnalyzer::new();
        let mut state = ValueState::default();
        analyzer.evaluate_op(
            &mut state,
            &PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::BranchInd,
                address: 0x1000,
                output: None,
                inputs: vec![Varnode::constant(0x401000, 8)],
                asm_mnemonic: None,
            },
        );

        assert_eq!(
            analyzer.facts(),
            &[VsaFact::JumpTableTarget {
                instruction_addr: 0x1000,
                targets: vec![0x401000],
                pcode_op: PcodeOpcode::BranchInd,
            }]
        );
    }

    #[test]
    fn test_vsa_constant_propagation() {
        let mut analyzer = ValueSetAnalyzer::new();

        let mut block = PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![],
        };
        let var_out = Varnode {
            space_id: 1,
            offset: 0x10,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let cst_10 = Varnode::constant(10, 8);
        let cst_20 = Varnode::constant(20, 8);

        block.ops.push(PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::IntAdd,
            address: 0x1000,
            output: Some(var_out.clone()),
            inputs: vec![cst_10.clone(), cst_20.clone()],
            asm_mnemonic: None,
        });

        let mut state = ValueState::default();
        analyzer.evaluate_op(&mut state, &block.ops[0]);

        assert_eq!(state.get_value(&var_out), AbstractValue::Constant(30));
    }

    /// Block 0 sets `r = 0x2000` and falls into block 1; block 1 reads memory
    /// at `r`, then adds 8 to `r` and loops to itself. The worklist visits
    /// block 1 more than once before it settles.
    fn looping_read() -> PcodeFunction {
        let r = Varnode {
            space_id: 1,
            offset: 0x10,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let loaded = Varnode {
            space_id: 1,
            offset: 0x40,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let op = |seq, opcode, address, output: Option<Varnode>, inputs: Vec<Varnode>| PcodeOp {
            seq_num: seq,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        };
        PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![1],
                    ops: vec![op(
                        0,
                        PcodeOpcode::Copy,
                        0x1000,
                        Some(r.clone()),
                        vec![Varnode::constant(0x2000, 8)],
                    )],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1010,
                    successors: vec![1],
                    ops: vec![
                        op(
                            1,
                            PcodeOpcode::Load,
                            0x1010,
                            Some(loaded),
                            vec![Varnode::constant(0, 4), r.clone()],
                        ),
                        op(
                            2,
                            PcodeOpcode::IntAdd,
                            0x1014,
                            Some(r.clone()),
                            vec![r, Varnode::constant(8, 8)],
                        ),
                    ],
                },
            ],
        }
    }

    #[test]
    fn widening_loop_does_not_emit_pre_widening_facts() {
        let mut analyzer = ValueSetAnalyzer::new();
        assert!(analyzer.analyze(&looping_read()));
        assert!(
            analyzer.facts().is_empty(),
            "loop pointer widened to Top must not emit speculative pre-widening facts: {:?}",
            analyzer.facts()
        );
        assert!(analyzer.into_xrefs().is_empty());
    }

    #[test]
    fn cyclic_scc_does_not_emit_transient_zero_store_xref() {
        let r = Varnode {
            space_id: 1,
            offset: 0x10,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let src = Varnode {
            space_id: 1,
            offset: 0x20,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let op = |seq, opcode, address, output: Option<Varnode>, inputs: Vec<Varnode>| PcodeOp {
            seq_num: seq,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        };
        // Entry sets r = 0 and can enter the cycle at either block 1 (store [r])
        // or block 3 (loads Top into r). At the fixed point r is Top everywhere
        // in the cycle, so emitting a transient DataWrite to address 0 on the
        // first RPO visit is unsound and depends on traversal order.
        let func = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![1, 3],
                    ops: vec![op(
                        0,
                        PcodeOpcode::Copy,
                        0x1000,
                        Some(r.clone()),
                        vec![Varnode::constant(0, 8)],
                    )],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1010,
                    successors: vec![2],
                    ops: vec![],
                },
                PcodeBasicBlock {
                    index: 2,
                    start_address: 0x1020,
                    successors: vec![3],
                    ops: vec![op(
                        1,
                        PcodeOpcode::Store,
                        0x1020,
                        None,
                        vec![Varnode::constant(0, 4), r.clone(), r.clone()],
                    )],
                },
                PcodeBasicBlock {
                    index: 3,
                    start_address: 0x1030,
                    successors: vec![1],
                    ops: vec![op(
                        2,
                        PcodeOpcode::Load,
                        0x1030,
                        Some(r.clone()),
                        vec![Varnode::constant(0, 4), src],
                    )],
                },
            ],
        };

        let mut analyzer = ValueSetAnalyzer::new();
        assert!(analyzer.analyze(&func));
        assert_eq!(analyzer.block_states[&2].get_value(&r), AbstractValue::Top);
        assert!(
            analyzer.facts().is_empty(),
            "transient target_addr=0 store must not be emitted: {:?}",
            analyzer.facts()
        );
    }

    #[test]
    fn a_block_revisited_during_convergence_emits_each_fact_once() {
        let r = Varnode {
            space_id: 1,
            offset: 0x10,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let i = Varnode {
            space_id: 1,
            offset: 0x18,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let loaded = Varnode {
            space_id: 1,
            offset: 0x40,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let op = |seq, opcode, address, output: Option<Varnode>, inputs: Vec<Varnode>| PcodeOp {
            seq_num: seq,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        };
        // `i` increments and forces multiple visits of block 1, while `r`
        // remains constant `0x2000` at the fixed point.
        let func = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![1],
                    ops: vec![
                        op(
                            0,
                            PcodeOpcode::Copy,
                            0x1000,
                            Some(r.clone()),
                            vec![Varnode::constant(0x2000, 8)],
                        ),
                        op(
                            1,
                            PcodeOpcode::Copy,
                            0x1004,
                            Some(i.clone()),
                            vec![Varnode::constant(0, 8)],
                        ),
                    ],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1010,
                    successors: vec![1],
                    ops: vec![
                        op(
                            2,
                            PcodeOpcode::Load,
                            0x1010,
                            Some(loaded),
                            vec![Varnode::constant(0, 4), r],
                        ),
                        op(
                            3,
                            PcodeOpcode::IntAdd,
                            0x1014,
                            Some(i.clone()),
                            vec![i, Varnode::constant(1, 8)],
                        ),
                    ],
                },
            ],
        };
        let mut analyzer = ValueSetAnalyzer::new();
        assert!(analyzer.analyze(&func));
        assert!(analyzer.work_stats().repeat_transfers > 0);
        let xrefs = analyzer.into_xrefs();
        assert_eq!(xrefs.len(), 1, "expected exactly one xref, got {xrefs:?}");
        assert_eq!(xrefs[0].from_addr, 0x1010);
        assert_eq!(xrefs[0].to_addr, 0x2000);
    }

    #[test]
    fn copy_without_inputs_does_not_panic_and_sub64_ops_mask_width() {
        let mut analyzer = ValueSetAnalyzer::new();
        let mut state = ValueState::default();

        let out32 = Varnode {
            space_id: 1,
            offset: 0x00,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };

        // Malformed Copy with empty inputs must not panic.
        analyzer.evaluate_op(
            &mut state,
            &PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Copy,
                address: 0x1000,
                output: Some(out32.clone()),
                inputs: vec![],
                asm_mnemonic: None,
            },
        );
        assert_eq!(state.get_value(&out32), AbstractValue::Top);

        // 32-bit IntAdd wraps modulo 2^32, not 2^64.
        analyzer.evaluate_op(
            &mut state,
            &PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::IntAdd,
                address: 0x1004,
                output: Some(out32.clone()),
                inputs: vec![Varnode::constant(0xFFFF_FFFF, 4), Varnode::constant(1, 4)],
                asm_mnemonic: None,
            },
        );
        assert_eq!(state.get_value(&out32), AbstractValue::Constant(0));

        // 32-bit IntLeft by >= 32 yields 0, not wrapping_shl(32) on 64 bits.
        analyzer.evaluate_op(
            &mut state,
            &PcodeOp {
                seq_num: 2,
                opcode: PcodeOpcode::IntLeft,
                address: 0x1008,
                output: Some(out32.clone()),
                inputs: vec![Varnode::constant(1, 4), Varnode::constant(32, 4)],
                asm_mnemonic: None,
            },
        );
        assert_eq!(state.get_value(&out32), AbstractValue::Constant(0));

        // 32-bit IntLeft within width masks high bits.
        analyzer.evaluate_op(
            &mut state,
            &PcodeOp {
                seq_num: 3,
                opcode: PcodeOpcode::IntLeft,
                address: 0x100c,
                output: Some(out32.clone()),
                inputs: vec![Varnode::constant(0x1_0001, 4), Varnode::constant(16, 4)],
                asm_mnemonic: None,
            },
        );
        assert_eq!(
            state.get_value(&out32),
            AbstractValue::Constant(0x0001_0000)
        );
    }
}
