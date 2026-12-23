use crate::ast::{FloatLayout, FpConversion, Sort, SymExpr};
use crate::expr_dag::ExprDag;
use crate::validate::{DagNodeId, DagOp, MAX_EXPR_DEPTH};
use std::collections::{HashMap, HashSet};
use std::fmt;

mod adaptive;
mod affine;
mod circuits;
mod dag;
mod demand;
mod eval;
mod expr_ops;
mod fp;
mod lowering;
#[cfg(test)]
mod tests;

pub use affine::ModularAffineForm;
use expr_ops::const_to_bits;
pub(crate) use expr_ops::{clone_sym_expr_iterative, dag_child_at, sym_child_at};

/// Default maximum AST visits allowed during [`AigManager::lower_expr`].
pub const DEFAULT_MAX_LOWERING_EXPR_VISITS: usize = 1_000_000;

/// Default maximum unique hash-consed DAG nodes interned by an [`AigManager`].
pub const DEFAULT_MAX_LOWERING_UNIQUE_NODES: usize = 250_000;

/// Default maximum AIG nodes (`Var` + `And`) materialized by an [`AigManager`].
pub const DEFAULT_MAX_LOWERING_AIG_NODES: usize = 2_000_000;

/// Largest AIG node count an [`AigLit`] can address: the literal is
/// `index << 1 | inverted` in a `u32`, with index 0 reserved. A budget above
/// this (`LoweringBudget::unlimited()`) is clamped to it, so the index can
/// never wrap onto an existing node.
const MAX_ADDRESSABLE_AIG_NODES: usize = (u32::MAX >> 1) as usize - 2;

/// Static circuit cost used by adaptive lowering to choose between candidate
/// implementations before materializing gates. It estimates AND gates, carry
/// depth and temporary bit allocations; lower is better.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CircuitCost {
    pub(crate) and_gates: u64,
    pub(crate) carry_depth: u32,
    pub(crate) alloc_bits: u64,
}

impl CircuitCost {
    pub(crate) const fn new(and_gates: u64, carry_depth: u32, alloc_bits: u64) -> Self {
        Self {
            and_gates,
            carry_depth,
            alloc_bits,
        }
    }

    pub(crate) fn score(self) -> u64 {
        self.and_gates
            .saturating_mul(4)
            .saturating_add(u64::from(self.carry_depth).saturating_mul(2))
            .saturating_add(self.alloc_bits / 64)
    }

    pub(crate) fn better_than(self, other: Self) -> bool {
        (
            self.score(),
            self.and_gates,
            self.carry_depth,
            self.alloc_bits,
        ) < (
            other.score(),
            other.and_gates,
            other.carry_depth,
            other.alloc_bits,
        )
    }

    pub(crate) fn add(self, other: Self) -> Self {
        Self {
            and_gates: self.and_gates.saturating_add(other.and_gates),
            carry_depth: self.carry_depth.saturating_add(other.carry_depth),
            alloc_bits: self.alloc_bits.saturating_add(other.alloc_bits),
        }
    }
}

/// Which pre-SAT lowering resource bound was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoweringBudgetKind {
    Depth { limit: usize },
    ExprVisits { limit: usize },
    UniqueNodes { limit: usize },
    AigNodes { limit: usize },
}

impl fmt::Display for LoweringBudgetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Depth { limit } => write!(f, "expression nesting depth limit ({limit})"),
            Self::ExprVisits { limit } => write!(f, "expression visit limit ({limit})"),
            Self::UniqueNodes { limit } => write!(f, "unique DAG node limit ({limit})"),
            Self::AigNodes { limit } => write!(f, "AIG gate/variable limit ({limit})"),
        }
    }
}

/// Explicit pre-SAT traversal and circuit-size bounds for [`AigManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoweringBudget {
    pub max_depth: usize,
    pub max_expr_visits: usize,
    pub max_unique_nodes: usize,
    pub max_aig_nodes: usize,
}

impl Default for LoweringBudget {
    fn default() -> Self {
        Self {
            max_depth: MAX_EXPR_DEPTH,
            max_expr_visits: DEFAULT_MAX_LOWERING_EXPR_VISITS,
            max_unique_nodes: DEFAULT_MAX_LOWERING_UNIQUE_NODES,
            max_aig_nodes: DEFAULT_MAX_LOWERING_AIG_NODES,
        }
    }
}

impl LoweringBudget {
    /// Configuration with maximal limits for callers that opt out of bounding.
    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            max_depth: usize::MAX,
            max_expr_visits: usize::MAX,
            max_unique_nodes: usize::MAX,
            max_aig_nodes: usize::MAX,
        }
    }
}

/// Pre-SAT symbolic lowering telemetry accumulated on an [`AigManager`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoweringStats {
    /// Total AST node occurrences visited before DAG deduplication.
    pub tree_occurrences: u64,
    /// Distinct hash-consed DAG subexpressions interned across calls.
    pub unique_subexpressions: u64,
    /// Number of times DAG interning reused an existing node ID.
    pub dag_cache_hits: u64,
    /// Number of times bit-blasting reused already-lowered DAG node bits.
    pub lowered_cache_hits: u64,
    /// Number of local word-level rewrites applied while interning.
    pub word_rewrite_hits: u64,
    /// Number of raw-op interning hits served by a cached rewrite alias.
    pub rewrite_cache_hits: u64,
    /// Number of constant-condition `Ite` dead branches elided before
    /// interning (not counted in `word_rewrite_hits` because no raw alias can
    /// be formed without the dead branch node).
    pub ite_branch_elisions: u64,
    /// Number of rewrites justified by the modular range analysis.
    pub range_rewrite_hits: u64,
    /// Output bits replaced by constants from the cached known-bits value.
    pub known_bit_substitutions: u64,
    /// Arithmetic nodes lowered over a provably sufficient effective width.
    pub effective_width_operations: u64,
    /// Bit positions omitted from adaptive carry chains.
    pub carry_chain_prunings: u64,
    /// Comparators narrowed or decided from constant/equal high bits.
    pub comparator_narrowings: u64,
    /// Multiplications specialized with a constant or effective-width operand.
    pub constant_multiplications: u64,
    /// Non-constant multiplications that skipped known-zero partial products.
    pub range_aware_multiplications: u64,
    /// Partial-product candidate pairs skipped by range-aware multiplication.
    pub skipped_partial_products: u64,
    /// Divisions lowered with a constant-divisor specialization.
    pub constant_divisions: u64,
    /// Circuit-cost comparisons that selected a lowering strategy.
    pub cost_model_decisions: u64,
    /// Nodes lowered with a partial output-bit demand.
    pub partial_lowerings: u64,
    /// Output bits left unmaterialized by partial lowering cache entries.
    pub omitted_output_bits: u64,
    /// Adaptive lowering decisions that reduced or substituted work.
    pub adaptive_lowering_hits: u64,
    /// Unique nodes whose sort/width was computed and memoized.
    pub width_inference_visits: u64,
    /// Distinct AIG nodes (`Var` + `And`) pushed into `self.nodes`.
    pub aig_nodes_created: u64,
    /// Structural-hashing hits inside `add_and`.
    pub strash_hits: u64,
    /// Constant-time Boolean rewrites applied during AIG construction.
    pub aig_local_rewrites: u64,
    /// XOR and ITE calls normalized to a shared circuit phase.
    pub aig_phase_normalizations: u64,
    /// Number of nodes lowered via modular affine normalization.
    pub modular_affine_rewrites: u64,
    /// First lowering budget exhausted, if any.
    pub budget_exceeded: Option<LoweringBudgetKind>,
    /// Cumulative pre-SAT lowering wall time in nanoseconds.
    pub lowering_time_ns: u64,
}

#[derive(Debug, Clone)]
pub(super) struct LoweredDagEntry {
    pub(super) bits: Vec<AigLit>,
    pub(super) unsupported: Vec<String>,
}

#[derive(Debug, Clone)]
pub(super) struct PartialLoweredEntry {
    /// `Some` only for materialized output bit positions; a partial entry is
    /// never treated as a complete lowered vector.
    pub(super) bits: Vec<Option<AigLit>>,
    pub(super) unsupported: Vec<String>,
}

/// An ID representing a node in the AIG.
/// The LSB is the sign bit (1 = inverted, 0 = non-inverted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AigLit(pub u32);

impl AigLit {
    pub const FALSE: AigLit = AigLit(0);
    pub const TRUE: AigLit = AigLit(1);

    pub fn new(index: u32, inverted: bool) -> Self {
        Self((index << 1) | (inverted as u32))
    }

    pub fn index(self) -> u32 {
        self.0 >> 1
    }

    pub fn is_inverted(self) -> bool {
        (self.0 & 1) != 0
    }

    pub fn not(self) -> Self {
        Self(self.0 ^ 1)
    }
}

/// A node in the And-Inverter Graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AigNode {
    /// External variable / input
    Var(u32),
    /// AND gate of two literals
    And(AigLit, AigLit),
}

/// Which way a shift goes, and what fills the bits it vacates.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ShiftKind {
    Left,
    LogicalRight,
    ArithmeticRight,
}

/// The three signed division results, which share one unsigned divider.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SignedDivision {
    Quotient,
    Remainder,
    Modulus,
}

/// An And-Inverter Graph manager for converting ASTs.
#[derive(Clone)]
pub struct AigManager {
    pub(super) nodes: Vec<AigNode>,
    /// Structural hashing to deduplicate AND nodes
    strash: HashMap<(AigLit, AigLit), u32>,
    /// Maps AST Node ID to its vector of AIG literals (one per bit)
    pub(super) var_map: HashMap<u32, Vec<AigLit>>,
    /// Sort recorded for each AST variable ID to catch conflicting ID/sort aliasing.
    pub(super) var_sorts: HashMap<u32, Sort>,
    /// Maps ArraySelect nodes to their vector of AIG literals
    pub(super) array_select_map: HashMap<DagNodeId, Vec<AigLit>>,
    /// Query/manager-local persistent hash-consed expression DAG (never shared
    /// across solvers), canonicalized by the word-level rewrite rules.
    pub(super) expr_dag: ExprDag,
    /// Memoized fully materialized AIG bit-vectors + unsupported notes keyed by [`DagNodeId`].
    pub(super) dag_lowered: HashMap<DagNodeId, LoweredDagEntry>,
    /// Partial-demand lowering cache; entries may leave output bits `None`.
    pub(super) dag_partial: HashMap<DagNodeId, PartialLoweredEntry>,
    /// Explicit resource budgets for traversal, interning, and AIG construction.
    pub(super) budget: LoweringBudget,
    /// Cumulative instrumentation metrics for pre-SAT lowering.
    pub(super) stats: LoweringStats,
    /// Budget exceeded during the active `lower_expr` call.
    pub(super) call_budget_exceeded: Option<LoweringBudgetKind>,
    /// Whether width-preserving modular affine normalization is active.
    pub(super) modular_affine_enabled: bool,
    /// Whether abstract-analysis-guided adaptive lowering is active.
    pub(super) adaptive_lowering_enabled: bool,
    pub last_cnf_node: usize,
    /// When true, [`Solver`](crate::solver::Solver) supplies `ArrayTheory` axioms for
    /// `ArraySelect` over `Var` / `ArrayStore` / `Ite` chains.
    pub(super) array_axioms_enabled: bool,
    /// Operations met during lowering that have no circuit here. Any entry
    /// makes an answer about this problem untrustworthy, and the solver
    /// reports `Unknown` rather than a verdict.
    unsupported: Vec<String>,
    /// Every note raised since the active lowering call began, *not*
    /// deduplicated. `unsupported` drops a message it already holds, so a
    /// node that raised an already-recorded message would be cached without
    /// it, and a later cache hit would lower it to free bits silently. Per-node
    /// cache notes are cut from this log instead.
    pub(super) note_log: Vec<String>,
    /// `expr_dag.len()` when the active lowering call began; the unique-node
    /// budget bounds growth since then, not the manager's lifetime total.
    pub(super) dag_base: usize,
    /// `nodes.len()` when the active lowering call began; see `dag_base`.
    pub(super) aig_base: usize,
    /// Unspecified `fp.min`/`fp.max` results for `(+0, -0)` and `(-0, +0)`,
    /// one pair of sign bits per (is_max, width): a function of the operand
    /// order alone, as in SMT-LIB (z3 keeps one per declaration).
    pub(super) fp_minmax_zero_sign: HashMap<(bool, usize), [AigLit; 2]>,
}

impl Default for AigManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AigManager {
    pub fn new() -> Self {
        Self {
            nodes: vec![], // Index 0 is reserved (constant 0)
            strash: HashMap::new(),
            var_map: HashMap::new(),
            var_sorts: HashMap::new(),
            array_select_map: HashMap::new(),
            expr_dag: ExprDag::new(),
            dag_lowered: HashMap::new(),
            dag_partial: HashMap::new(),
            budget: LoweringBudget::default(),
            stats: LoweringStats::default(),
            call_budget_exceeded: None,
            modular_affine_enabled: true,
            adaptive_lowering_enabled: true,
            last_cnf_node: 0,
            array_axioms_enabled: false,
            unsupported: Vec::new(),
            note_log: Vec::new(),
            dag_base: 0,
            aig_base: 0,
            fp_minmax_zero_sign: HashMap::new(),
        }
    }

    pub fn set_array_axioms_enabled(&mut self, enabled: bool) {
        if self.array_axioms_enabled != enabled {
            self.array_axioms_enabled = enabled;
            // Cached ArraySelect unsupported notes depend on whether axioms are attached.
            self.dag_lowered.clear();
            self.dag_partial.clear();
        }
    }

    /// Configure explicit pre-SAT lowering budgets for subsequent operations.
    pub fn set_lowering_budget(&mut self, budget: LoweringBudget) {
        self.budget = budget;
        self.call_budget_exceeded = None;
    }

    #[must_use]
    pub fn lowering_budget(&self) -> LoweringBudget {
        self.budget
    }

    #[must_use]
    pub fn lowering_stats(&self) -> LoweringStats {
        self.stats
    }

    pub fn reset_lowering_stats(&mut self) {
        self.stats = LoweringStats::default();
    }

    #[must_use]
    pub(crate) fn smt_nodes(&self) -> &[AigNode] {
        &self.nodes
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn dag_node_count(&self) -> usize {
        self.expr_dag.len()
    }

    /// Number of cached raw-op rewrite aliases in this manager's DAG.
    #[must_use]
    pub fn dag_alias_count(&self) -> usize {
        self.expr_dag.alias_len()
    }

    /// Bound the raw-op rewrite alias cache. Alias entries are only a cache:
    /// canonical lookup re-applies rewrite rules on a miss, so changing this
    /// limit affects speed but never semantics or model completeness.
    pub fn set_dag_alias_limit(&mut self, limit: usize) {
        self.expr_dag.set_alias_limit(limit);
    }

    /// Enable or disable context-independent known-bits analysis and its
    /// word-level rewrites. The mode is fixed once this manager has interned
    /// or lowered anything; changing it then returns false and leaves the
    /// current mode untouched, preserving the canonical-lookup contract.
    /// Construct a fresh manager (or rebuild a `Solver`) to switch modes.
    pub fn set_known_bits_enabled(&mut self, enabled: bool) -> bool {
        if self.known_bits_enabled() == enabled {
            return true;
        }
        if !self.is_pristine() {
            return false;
        }
        self.expr_dag.set_known_bits_enabled(enabled)
    }

    fn is_pristine(&self) -> bool {
        self.nodes.is_empty()
            && self.var_map.is_empty()
            && self.var_sorts.is_empty()
            && self.array_select_map.is_empty()
            && self.expr_dag.len() == 0
            && self.expr_dag.alias_len() == 0
            && self.dag_lowered.is_empty()
            && self.dag_partial.is_empty()
            && self.unsupported.is_empty()
            && self.note_log.is_empty()
            && self.last_cnf_node == 0
            && self.fp_minmax_zero_sign.is_empty()
            && self.stats == LoweringStats::default()
    }

    #[must_use]
    pub fn known_bits_enabled(&self) -> bool {
        self.expr_dag.known_bits_enabled()
    }

    pub(crate) fn dag_known_bits(&self, id: DagNodeId) -> Option<crate::known_bits::KnownBits> {
        self.expr_dag.known_bits(id)
    }

    pub(crate) fn dag_range(&self, id: DagNodeId) -> Option<crate::range::RangeValue> {
        self.expr_dag.range(id)
    }

    /// Intern `expr` into this manager's canonical DAG and return its
    /// context-independent known bits. The expression is simplified by the
    /// same canonical rules as lowering; no AIG bits are allocated.
    pub fn known_bits_of(&mut self, expr: &SymExpr) -> Option<crate::known_bits::KnownBits> {
        let root = self.intern_simplified_root(expr).ok()?;
        self.dag_known_bits(root)
    }

    /// Enable or disable modular range analysis and its rewrites. Like the
    /// known-bits switch, the mode is fixed once this manager has any state;
    /// a populated manager refuses the change and returns false.
    pub fn set_range_enabled(&mut self, enabled: bool) -> bool {
        if self.range_enabled() == enabled {
            return true;
        }
        if !self.is_pristine() {
            return false;
        }
        self.expr_dag.set_range_enabled(enabled)
    }

    #[must_use]
    pub fn range_enabled(&self) -> bool {
        self.expr_dag.range_enabled()
    }

    /// Intern `expr` into this manager's canonical DAG and return its
    /// context-independent modular range without allocating AIG bits.
    pub fn range_of(&mut self, expr: &SymExpr) -> Option<crate::range::RangeValue> {
        let root = self.intern_simplified_root(expr).ok()?;
        self.dag_range(root)
    }

    /// Enable or disable the width-preserving modular affine normalization pilot.
    pub fn set_modular_affine_enabled(&mut self, enabled: bool) {
        if self.modular_affine_enabled != enabled {
            self.modular_affine_enabled = enabled;
            self.dag_lowered.clear();
            self.dag_partial.clear();
        }
    }

    #[must_use]
    pub fn modular_affine_enabled(&self) -> bool {
        self.modular_affine_enabled
    }

    /// Enable or disable abstract-analysis-guided adaptive lowering. Like
    /// the analysis switches, the mode is fixed once this manager has interned
    /// or lowered anything: changing it on a populated manager could reintroduce
    /// different AIG literals alongside an existing SAT model/CNF. Returns true
    /// when the requested mode is in force (including a no-op); construct a
    /// fresh manager (or rebuild a `Solver`) to switch modes.
    pub fn set_adaptive_lowering_enabled(&mut self, enabled: bool) -> bool {
        if self.adaptive_lowering_enabled == enabled {
            return true;
        }
        if !self.is_pristine() {
            return false;
        }
        self.adaptive_lowering_enabled = enabled;
        true
    }

    #[must_use]
    pub fn adaptive_lowering_enabled(&self) -> bool {
        self.adaptive_lowering_enabled
    }

    pub(super) fn record_budget_exceeded(&mut self, kind: LoweringBudgetKind) {
        if self.call_budget_exceeded.is_none() {
            self.call_budget_exceeded = Some(kind);
        }
        if self.stats.budget_exceeded.is_none() {
            self.stats.budget_exceeded = Some(kind);
        }
        self.note_unsupported(format!("lowering budget exceeded: {kind}"));
    }

    /// Whether one more AIG node would pass this call's budget, or the
    /// largest node count a literal can address.
    fn aig_budget_reached(&self) -> bool {
        self.nodes.len().saturating_sub(self.aig_base) >= self.budget.max_aig_nodes
            || self.nodes.len() >= MAX_ADDRESSABLE_AIG_NODES
    }

    fn allocate_raw_var(&mut self) -> Option<AigLit> {
        if self.call_budget_exceeded.is_some() {
            return None;
        }
        if self.aig_budget_reached() {
            self.record_budget_exceeded(LoweringBudgetKind::AigNodes {
                limit: self.budget.max_aig_nodes,
            });
            return None;
        }
        let idx = self.nodes.len() as u32 + 1;
        self.nodes.push(AigNode::Var(idx));
        self.stats.aig_nodes_created += 1;
        Some(AigLit::new(idx, false))
    }

    /// Why `ArrayTheory`'s axioms do not describe a read of `array`, if they
    /// do not (iterative over the DAG so deep `ArrayStore`/`Ite` trees cannot overflow).
    ///
    /// A store whose value is not of the element sort is not one of the
    /// reasons checked here: `finish_dag_node` validates the whole array
    /// term before it asks, and validation rejects such a store
    /// (`ValidationError::ArrayValueSortMismatch`). The axiom for it would
    /// be `select(store(a, i, v), i) == v`, where equality zero-extends the
    /// element, so a wide `v` would be forced below `2^element` -- the false
    /// UNSAT `tests/integration/array_sort_contract.rs` guards.
    pub(super) fn array_axiom_gap_dag(&self, array_id: DagNodeId) -> Option<String> {
        let mut visited = HashSet::new();
        let mut stack = vec![array_id];
        while let Some(id) = stack.pop() {
            if !visited.insert(id) {
                continue;
            }
            let node = &self.expr_dag.node(id);
            match &node.op {
                // `ArrayTheory` skips an array whose index or element is not a
                // 1-to-64-bit scalar, and a read it wrote no axioms for is a
                // free value: two reads at the same index could differ.
                DagOp::Var { sort, .. } => {
                    let supported = matches!(
                        sort,
                        Sort::Array { domain, range }
                            if matches!(domain.as_ref(), Sort::BitVector(w) | Sort::Float(w) if (1..=64).contains(w))
                                && matches!(range.as_ref(), Sort::BitVector(w) | Sort::Float(w) if (1..=64).contains(w))
                    );
                    if !supported {
                        return Some(format!("ArraySelect over an array of sort {sort:?}"));
                    }
                }
                DagOp::ArrayStore { array: inner, .. } => {
                    stack.push(*inner);
                }
                DagOp::Ite { t, f, .. } => {
                    stack.push(*f);
                    stack.push(*t);
                }
                _ => return Some("ArraySelect over a term without array axioms".to_string()),
            }
        }
        None
    }

    /// Create a new variable of `size` bits.
    pub fn add_var(&mut self, ast_id: u32, size: u32) -> Vec<AigLit> {
        let mut bits = Vec::with_capacity(size as usize);
        for _ in 0..size {
            if let Some(lit) = self.allocate_raw_var() {
                bits.push(lit);
            } else {
                bits.push(AigLit::FALSE);
            }
        }
        if self.call_budget_exceeded.is_none() {
            self.var_map.insert(ast_id, bits.clone());
        }
        bits
    }

    /// Return the AIG literal bits for a previously registered AST variable, if known.
    pub fn get_var_bits(&self, ast_id: u32) -> Option<&Vec<AigLit>> {
        self.var_map.get(&ast_id)
    }

    /// Inspect only the immediate children of a gate. The existing graph
    /// remains immutable, including nodes already emitted to CNF.
    fn and_children(&self, literal: AigLit) -> Option<(AigLit, AigLit)> {
        let index = literal.index().checked_sub(1)? as usize;
        match *self.nodes.get(index)? {
            AigNode::And(left, right) => Some((left, right)),
            AigNode::Var(_) => None,
        }
    }

    /// Constant-time local absorption and restriction. A replacement pair is
    /// interned without a recursive rewrite, so circuit construction remains
    /// bounded even when its operands are deep, shared AIGs.
    fn restrict_and(&self, a: AigLit, b: AigLit) -> Option<Result<AigLit, (AigLit, AigLit)>> {
        let (left, right) = self.and_children(b)?;
        for (matched, other) in [(left, right), (right, left)] {
            if a == matched {
                return Some(if b.is_inverted() {
                    Err((a, other.not()))
                } else {
                    Ok(b)
                });
            }
            if a == matched.not() {
                return Some(Ok(if b.is_inverted() { a } else { AigLit::FALSE }));
            }
        }
        None
    }

    /// Add an AND gate, returning the literal. Applies structural hashing.
    pub fn add_and(&mut self, a: AigLit, b: AigLit) -> AigLit {
        if a == AigLit::FALSE || b == AigLit::FALSE {
            return AigLit::FALSE;
        }
        if a == AigLit::TRUE {
            return b;
        }
        if b == AigLit::TRUE {
            return a;
        }
        if a == b {
            return a;
        }
        if a == b.not() {
            return AigLit::FALSE;
        }
        if self.call_budget_exceeded.is_some() {
            return AigLit::FALSE;
        }

        // Reuse an exact structural match before inspecting its children.
        let key = (a.min(b), a.max(b));
        if let Some(&idx) = self.strash.get(&key) {
            self.stats.strash_hits += 1;
            return AigLit::new(idx, false);
        }
        if let Some(rewrite) = self.restrict_and(a, b).or_else(|| self.restrict_and(b, a)) {
            self.stats.aig_local_rewrites += 1;
            return match rewrite {
                Ok(literal) => literal,
                Err((left, right)) => self.intern_and(left, right),
            };
        }
        self.allocate_and(key)
    }

    /// Intern a normalized pair without invoking the local rewrite again.
    fn intern_and(&mut self, a: AigLit, b: AigLit) -> AigLit {
        // One key per unordered pair: `a & b` and `b & a` are one gate.
        let key = (a.min(b), a.max(b));
        if let Some(&idx) = self.strash.get(&key) {
            self.stats.strash_hits += 1;
            return AigLit::new(idx, false);
        }
        self.allocate_and(key)
    }

    fn allocate_and(&mut self, key: (AigLit, AigLit)) -> AigLit {
        if self.aig_budget_reached() {
            self.record_budget_exceeded(LoweringBudgetKind::AigNodes {
                limit: self.budget.max_aig_nodes,
            });
            return AigLit::FALSE;
        }

        let idx = self.nodes.len() as u32 + 1;
        self.nodes.push(AigNode::And(key.0, key.1));
        self.stats.aig_nodes_created += 1;
        self.strash.insert(key, idx);
        AigLit::new(idx, false)
    }

    /// Add an XOR gate using AND and NOT. Normalize input phases so all
    /// complemented and commuted variants share the same structural keys.
    pub fn add_xor(&mut self, a: AigLit, b: AigLit) -> AigLit {
        let inverted = a.is_inverted() ^ b.is_inverted();
        if a.is_inverted() || b.is_inverted() {
            self.stats.aig_phase_normalizations += 1;
        }
        let a = AigLit::new(a.index(), false);
        let b = AigLit::new(b.index(), false);
        let (a, b) = (a.min(b), a.max(b));
        // a XOR b = (a AND !b) OR (!a AND b)
        let t1 = self.add_and(a, b.not());
        let t2 = self.add_and(a.not(), b);
        let result = self.add_and(t1.not(), t2.not()).not();
        if inverted {
            result.not()
        } else {
            result
        }
    }

    pub fn add_or(&mut self, a: AigLit, b: AigLit) -> AigLit {
        // a OR b = !(!a AND !b)
        self.add_and(a.not(), b.not()).not()
    }

    pub fn add_eq(&mut self, a_bits: &[AigLit], b_bits: &[AigLit]) -> AigLit {
        let len = std::cmp::max(a_bits.len(), b_bits.len());
        let mut eq = AigLit::TRUE;
        for i in 0..len {
            if self.call_budget_exceeded.is_some() {
                return AigLit::FALSE;
            }
            let a = a_bits.get(i).copied().unwrap_or(AigLit::FALSE);
            let b = b_bits.get(i).copied().unwrap_or(AigLit::FALSE);
            let xor = self.add_xor(a, b);
            let xnor = xor.not();
            eq = self.add_and(eq, xnor);
        }
        eq
    }

    pub fn add_neq(&mut self, a_bits: &[AigLit], b_bits: &[AigLit]) -> AigLit {
        self.add_eq(a_bits, b_bits).not()
    }

    /// What lowering met and could not encode, in the order it was met.
    pub fn unsupported(&self) -> &[String] {
        &self.unsupported
    }

    pub(crate) fn take_unsupported(&mut self) -> Vec<String> {
        std::mem::take(&mut self.unsupported)
    }

    /// Drains any unsupported notes recorded at or beyond `prior_len`,
    /// preserving earlier persistent notes (for example from permanent
    /// assertions) across a query-local transaction.
    pub(crate) fn drain_unsupported_since(&mut self, prior_len: usize) -> Vec<String> {
        if prior_len >= self.unsupported.len() {
            Vec::new()
        } else {
            self.unsupported.drain(prior_len..).collect()
        }
    }

    pub fn note_unsupported(&mut self, what: String) {
        self.note_log.push(what.clone());
        if !self.unsupported.contains(&what) {
            self.unsupported.push(what);
        }
    }

    /// `n` fresh, unconstrained bits.
    pub(super) fn fresh_bits(&mut self, n: usize) -> Vec<AigLit> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.allocate_raw_var().unwrap_or(AigLit::FALSE));
        }
        out
    }

    /// `c ? t : e` for one bit. Normalize the selector and output phases
    /// before interning the circuit, without changing existing nodes.
    pub fn add_ite(&mut self, mut c: AigLit, mut t: AigLit, mut e: AigLit) -> AigLit {
        if c == AigLit::TRUE || t == e {
            return t;
        }
        if c == AigLit::FALSE {
            return e;
        }
        // A constant arm is already a one-gate function. Do not
        // complement both arms and materialize a redundant intermediate.
        if t == AigLit::FALSE {
            return self.add_and(c.not(), e);
        }
        if t == AigLit::TRUE {
            return self.add_or(c, e);
        }
        if e == AigLit::FALSE {
            return self.add_and(c, t);
        }
        if e == AigLit::TRUE {
            return self.add_or(c.not(), t);
        }
        let swapped = c.is_inverted();
        if swapped {
            c = c.not();
            std::mem::swap(&mut t, &mut e);
        }
        let inverted = t.is_inverted();
        if inverted {
            t = t.not();
            e = e.not();
        }
        if swapped || inverted {
            self.stats.aig_phase_normalizations += 1;
        }
        let then_side = self.add_and(c, t);
        let else_side = self.add_and(c.not(), e);
        let result = self.add_or(then_side, else_side);
        if inverted {
            result.not()
        } else {
            result
        }
    }

    /// Converts the entire AIG into a CNF formula.
    pub fn to_cnf(&mut self, cnf: &mut crate::cnf::CnfBuilder) {
        for i in self.last_cnf_node..self.nodes.len() {
            let node = &self.nodes[i];
            let idx = (i + 1) as u32;
            if let AigNode::And(a, b) = node {
                cnf.add_and_gate(idx, *a, *b);
            }
        }
        self.last_cnf_node = self.nodes.len();
    }
}
