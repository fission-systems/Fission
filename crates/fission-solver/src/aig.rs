use crate::ast::{
    bitvector_mask, FloatLayout, FpConversion, FpOperation, Sort, SymExpr, SymNodeId,
};
use crate::expr_dag::ExprDag;
use crate::known_bits::KnownBits;
use crate::validate::{
    sort_bit_width, validate_expr, DagNodeId, DagOp, ValidationError, MAX_EXPR_DEPTH,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::time::Instant;

mod fp;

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

/// Maximum leaf terms tracked in one [`ModularAffineForm`].
const MAX_AFFINE_TERMS: usize = 32;

/// Maximum AST/DAG operations inspected while assembling a [`ModularAffineForm`].
const MAX_AFFINE_OPS: usize = 256;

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
    /// XOR and ITE calls whose input phases were complemented to share a circuit.
    pub aig_phase_normalizations: u64,
    /// Number of nodes lowered via modular affine normalization.
    pub modular_affine_rewrites: u64,
    /// First lowering budget exhausted, if any.
    pub budget_exceeded: Option<LoweringBudgetKind>,
    /// Cumulative pre-SAT lowering wall time in nanoseconds.
    pub lowering_time_ns: u64,
}

/// Canonical width-preserving modular affine normal form:
/// `(constant + sum_i (coeff_i * term_i)) mod 2^width`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModularAffineForm {
    pub width: u32,
    pub constant: u64,
    pub terms: BTreeMap<DagNodeId, u64>,
}

#[derive(Debug, Clone)]
struct LoweredDagEntry {
    bits: Vec<AigLit>,
    unsupported: Vec<String>,
}

#[derive(Debug, Clone)]
struct PartialLoweredEntry {
    /// `Some` only for materialized output bit positions; a partial entry is
    /// never treated as a complete lowered vector.
    bits: Vec<Option<AigLit>>,
    unsupported: Vec<String>,
}

#[derive(Debug, Clone)]
enum ExtractedAffine {
    Constant(u64),
    Term {
        form: ModularAffineForm,
        cancelled_vars: Vec<(SymNodeId, Sort)>,
        simplified: bool,
    },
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
enum ShiftKind {
    Left,
    LogicalRight,
    ArithmeticRight,
}

/// The three signed division results, which share one unsigned divider.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SignedDivision {
    Quotient,
    Remainder,
    Modulus,
}

/// An And-Inverter Graph manager for converting ASTs.
#[derive(Clone)]
pub struct AigManager {
    nodes: Vec<AigNode>,
    /// Structural hashing to deduplicate AND nodes
    strash: HashMap<(AigLit, AigLit), u32>,
    /// Maps AST Node ID to its vector of AIG literals (one per bit)
    var_map: HashMap<u32, Vec<AigLit>>,
    /// Sort recorded for each AST variable ID to catch conflicting ID/sort aliasing.
    var_sorts: HashMap<u32, Sort>,
    /// Maps ArraySelect nodes to their vector of AIG literals
    array_select_map: HashMap<DagNodeId, Vec<AigLit>>,
    /// Query/manager-local persistent hash-consed expression DAG (never shared
    /// across solvers), canonicalized by the word-level rewrite rules.
    expr_dag: ExprDag,
    /// Memoized fully materialized AIG bit-vectors + unsupported notes keyed by [`DagNodeId`].
    dag_lowered: HashMap<DagNodeId, LoweredDagEntry>,
    /// Partial-demand lowering cache; entries may leave output bits `None`.
    dag_partial: HashMap<DagNodeId, PartialLoweredEntry>,
    /// Explicit resource budgets for traversal, interning, and AIG construction.
    budget: LoweringBudget,
    /// Cumulative instrumentation metrics for pre-SAT lowering.
    stats: LoweringStats,
    /// Budget exceeded during the active `lower_expr` call.
    call_budget_exceeded: Option<LoweringBudgetKind>,
    /// Whether width-preserving modular affine normalization is active.
    modular_affine_enabled: bool,
    /// Whether abstract-analysis-guided adaptive lowering is active.
    adaptive_lowering_enabled: bool,
    pub last_cnf_node: usize,
    /// When true, [`Solver`](crate::solver::Solver) supplies `ArrayTheory` axioms for
    /// `ArraySelect` over `Var` / `ArrayStore` / `Ite` chains.
    array_axioms_enabled: bool,
    /// Operations met during lowering that have no circuit here. Any entry
    /// makes an answer about this problem untrustworthy, and the solver
    /// reports `Unknown` rather than a verdict.
    unsupported: Vec<String>,
    /// Every note raised since the active lowering call began, *not*
    /// deduplicated. `unsupported` drops a message it already holds, so a
    /// node that raised an already-recorded message would be cached without
    /// it, and a later cache hit would lower it to free bits silently. Per-node
    /// cache notes are cut from this log instead.
    note_log: Vec<String>,
    /// `expr_dag.len()` when the active lowering call began; the unique-node
    /// budget bounds growth since then, not the manager's lifetime total.
    dag_base: usize,
    /// `nodes.len()` when the active lowering call began; see `dag_base`.
    aig_base: usize,
    /// Unspecified `fp.min`/`fp.max` results for `(+0, -0)` and `(-0, +0)`,
    /// one pair of sign bits per (is_max, width): a function of the operand
    /// order alone, as in SMT-LIB (z3 keeps one per declaration).
    fp_minmax_zero_sign: HashMap<(bool, usize), [AigLit; 2]>,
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

    fn record_budget_exceeded(&mut self, kind: LoweringBudgetKind) {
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
    fn array_axiom_gap_dag(&self, array_id: DagNodeId) -> Option<String> {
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

    /// Read-only structural evaluation of AIG literals under a SAT model.
    ///
    /// Leaves (`AigNode::Var`) take their assigned value from the CNF/SAT
    /// mapping; AND gates, including gates materialized after the SAT call,
    /// are evaluated from their children instead of requiring a CNF mapping
    /// of their own. Returns `(values, exact)` where `exact` is false when a
    /// leaf variable has no SAT assignment and was default-completed as zero.
    pub(crate) fn evaluate_literals_in_model(
        &self,
        cnf: &crate::cnf::CnfBuilder,
        sat: &crate::sat::SatSolver,
        literals: &[AigLit],
    ) -> (Vec<bool>, bool) {
        let mut memo: HashMap<u32, (bool, bool)> = HashMap::new();
        let mut values = Vec::with_capacity(literals.len());
        let mut all_exact = true;
        for &literal in literals {
            if literal.index() == 0 {
                values.push(literal.is_inverted());
                continue;
            }
            self.evaluate_node_memo(literal.index(), cnf, sat, &mut memo);
            let (raw, exact) = memo
                .get(&literal.index())
                .copied()
                .unwrap_or((false, false));
            values.push(raw != literal.is_inverted());
            all_exact &= exact;
        }
        (values, all_exact)
    }

    fn evaluate_node_memo(
        &self,
        root_index: u32,
        cnf: &crate::cnf::CnfBuilder,
        sat: &crate::sat::SatSolver,
        memo: &mut HashMap<u32, (bool, bool)>,
    ) {
        if root_index == 0 || memo.contains_key(&root_index) {
            return;
        }
        let mut stack = vec![root_index];
        while let Some(&current) = stack.last() {
            if current == 0 || memo.contains_key(&current) {
                stack.pop();
                continue;
            }
            let Some(node) = self.nodes.get(current.saturating_sub(1) as usize) else {
                memo.insert(current, (false, false));
                stack.pop();
                continue;
            };
            match *node {
                AigNode::Var(_) => {
                    let cnf_var = cnf.get_cnf_var_for_aig(current);
                    let value = if cnf_var == 0 {
                        (false, false)
                    } else {
                        match sat.get_var_value(cnf_var) {
                            crate::sat::LBool::True => (true, true),
                            crate::sat::LBool::False => (false, true),
                            crate::sat::LBool::Undef => (false, false),
                        }
                    };
                    memo.insert(current, value);
                    stack.pop();
                }
                AigNode::And(a, b) => {
                    let ready = |literal: AigLit, memo: &HashMap<u32, (bool, bool)>| {
                        literal.index() == 0 || memo.contains_key(&literal.index())
                    };
                    if !ready(a, memo) {
                        stack.push(a.index());
                        continue;
                    }
                    if !ready(b, memo) {
                        stack.push(b.index());
                        continue;
                    }
                    let eval = |literal: AigLit, memo: &HashMap<u32, (bool, bool)>| {
                        if literal.index() == 0 {
                            (literal.is_inverted(), true)
                        } else {
                            let (raw, exact) = memo
                                .get(&literal.index())
                                .copied()
                                .unwrap_or((false, false));
                            (raw != literal.is_inverted(), exact)
                        }
                    };
                    let (a_value, a_exact) = eval(a, memo);
                    let (b_value, b_exact) = eval(b, memo);
                    memo.insert(current, (a_value && b_value, a_exact && b_exact));
                    stack.pop();
                }
            }
        }
    }

    pub fn get_array_select_bits(&self, expr: &SymExpr) -> Option<&Vec<AigLit>> {
        if !matches!(expr, SymExpr::ArraySelect { .. }) {
            return None;
        }
        let id = self.canonical_dag_id(expr)?;
        self.array_select_map.get(&id)
    }

    /// Resolve a raw `SymExpr` to its canonical DAG node without mutating the
    /// DAG. Lookup mirrors interning's rewrite and constant-Ite selection
    /// semantics: a cache miss re-applies the same rules to find the existing
    /// canonical result, so alias eviction/bounds never change model lookup
    /// completeness and an elided Ite dead branch is never traversed.
    fn canonical_dag_id(&self, root: &SymExpr) -> Option<DagNodeId> {
        fn existing_rewrite(dag: &ExprDag, rewrite: crate::simplify::Rewrite) -> Option<DagNodeId> {
            use crate::simplify::{BinaryConstOp, Rewrite};
            match rewrite {
                Rewrite::Existing(id) => Some(id),
                Rewrite::Const { val, size } => dag.lookup(&DagOp::Const {
                    val: val & bitvector_mask(size),
                    size,
                }),
                Rewrite::BinaryConst {
                    op,
                    var,
                    value,
                    width,
                } => {
                    let const_id = dag.lookup(&DagOp::Const {
                        val: value & bitvector_mask(width),
                        size: width,
                    })?;
                    let op = match op {
                        BinaryConstOp::Add => DagOp::Add(var, const_id),
                        BinaryConstOp::Sub => DagOp::Sub(var, const_id),
                        BinaryConstOp::Xor => DagOp::Xor(var, const_id),
                    };
                    dag.lookup(&op)
                }
                Rewrite::Extract { expr, lsb, size } => {
                    dag.lookup(&DagOp::Extract { expr, lsb, size })
                }
            }
        }

        struct Frame<'a> {
            expr: &'a SymExpr,
            next_child: u8,
            children: [Option<DagNodeId>; 4],
            ite_selected: Option<u8>,
            ite_result: Option<DagNodeId>,
        }

        let lookup_or_rewrite = |op: &DagOp| -> Option<DagNodeId> {
            if let Some((id, _)) = self.expr_dag.lookup_with_alias(op) {
                return Some(id);
            }
            let rewrite = crate::simplify::rewrite_dag_op(&self.expr_dag, op)?;
            existing_rewrite(&self.expr_dag, rewrite)
        };

        let mut stack = vec![Frame {
            expr: root,
            next_child: 0,
            children: [None, None, None, None],
            ite_selected: None,
            ite_result: None,
        }];
        loop {
            let frame = stack.last_mut()?;
            let cur = frame.expr;
            if frame.next_child == 0 {
                let leaf = match cur {
                    SymExpr::Const { val, size } => Some(DagOp::Const {
                        val: *val,
                        size: *size,
                    }),
                    SymExpr::Var { id, name, sort } => Some(DagOp::Var {
                        id: *id,
                        name: name.clone(),
                        sort: sort.clone(),
                    }),
                    _ => None,
                };
                if let Some(op) = leaf {
                    let id = self.expr_dag.lookup(&op)?;
                    stack.pop();
                    if let Some(parent) = stack.last_mut() {
                        let slot = usize::from(parent.next_child.checked_sub(1)?);
                        parent.children[slot] = Some(id);
                    } else {
                        return Some(id);
                    }
                    continue;
                }
            }

            // Mirror intern_expr_iterative_mode's constant-Ite branch
            // selection so lookup never walks an elided dead branch.
            if matches!(cur, SymExpr::Ite { .. }) {
                let live_bv_width = |id: DagNodeId| {
                    let node = self.expr_dag.node(id);
                    if !node.is_pure_bv {
                        return None;
                    }
                    match node.sort {
                        Sort::BitVector(width) if (1..=64).contains(&width) => Some(width),
                        _ => None,
                    }
                };
                let branch_fits_ite_width = |live: DagNodeId, dead: &SymExpr| {
                    let Some(live_width) = live_bv_width(live) else {
                        return false;
                    };
                    sym_expr_bv_width(dead).is_some_and(|dead_width| dead_width <= live_width)
                };
                match frame.ite_selected {
                    Some(1) if frame.next_child == 2 => {
                        if let Some(live) = frame.children[1] {
                            let dead = match cur {
                                SymExpr::Ite { f, .. } => f.as_ref(),
                                _ => unreachable!("Ite frame has Ite expr"),
                            };
                            if branch_fits_ite_width(live, dead) {
                                frame.ite_selected = None;
                                frame.ite_result = Some(live);
                                frame.next_child = u8::MAX;
                            } else {
                                frame.ite_selected = None;
                            }
                        }
                    }
                    Some(2) if frame.next_child == 3 => {
                        if let Some(live) = frame.children[2] {
                            let dead = match cur {
                                SymExpr::Ite { t, .. } => t.as_ref(),
                                _ => unreachable!("Ite frame has Ite expr"),
                            };
                            if branch_fits_ite_width(live, dead) {
                                frame.ite_selected = None;
                                frame.ite_result = Some(live);
                                frame.next_child = u8::MAX;
                            } else {
                                frame.ite_selected = Some(4);
                                frame.next_child = 1;
                            }
                        }
                    }
                    Some(4) if frame.children[1].is_some() && frame.children[2].is_some() => {
                        frame.ite_selected = None;
                        frame.next_child = u8::MAX;
                    }
                    None if frame.next_child == 1 => {
                        if let Some(cond_id) = frame.children[0] {
                            if let DagOp::Const { val, size: 1 } = self.expr_dag.node(cond_id).op {
                                let selected = if val & 1 == 1 { 1 } else { 2 };
                                frame.ite_selected = Some(selected);
                                if selected == 2 {
                                    frame.next_child = 2;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }

            if let Some(child) = sym_child_at(cur, frame.next_child) {
                frame.next_child += 1;
                stack.push(Frame {
                    expr: child,
                    next_child: 0,
                    children: [None, None, None, None],
                    ite_selected: None,
                    ite_result: None,
                });
                continue;
            }
            let done = stack.pop()?;
            let id = if let Some(live) = done.ite_result {
                live
            } else {
                let (op, _, _) = self.build_dag_node_fields(
                    done.expr,
                    done.children[0],
                    done.children[1],
                    done.children[2],
                    done.children[3],
                );
                lookup_or_rewrite(&op)?
            };
            if let Some(parent) = stack.last_mut() {
                let slot = usize::from(parent.next_child.checked_sub(1)?);
                parent.children[slot] = Some(id);
            } else {
                return Some(id);
            }
        }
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
    fn fresh_bits(&mut self, n: usize) -> Vec<AigLit> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.allocate_raw_var().unwrap_or(AigLit::FALSE));
        }
        out
    }

    /// `c ? t : e` for one bit. Normalize the output phase before interning
    /// the circuit, without changing existing nodes.
    ///
    /// `!c ? e : t` interns the same gates without swapping the arms, since
    /// AND keys are sorted. Swapping would create them in the other order and
    /// so renumber the SAT variables, which the search order depends on.
    pub fn add_ite(&mut self, c: AigLit, mut t: AigLit, mut e: AigLit) -> AigLit {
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
        // The arm of the positive selector decides, so that both spellings of
        // one mux agree.
        let inverted = if c.is_inverted() { e } else { t }.is_inverted();
        if inverted {
            t = t.not();
            e = e.not();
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

    /// `a - b` and whether it did *not* borrow -- that is, whether `a >= b`.
    fn add_subtracter(&mut self, a: &[AigLit], b: &[AigLit]) -> (Vec<AigLit>, AigLit) {
        let len = a.len().max(b.len());
        let mut diff = Vec::with_capacity(len);
        let mut carry = AigLit::TRUE;
        for i in 0..len {
            if self.call_budget_exceeded.is_some() {
                diff.resize(len, AigLit::FALSE);
                return (diff, AigLit::FALSE);
            }
            let x = a.get(i).copied().unwrap_or(AigLit::FALSE);
            let y = b.get(i).copied().unwrap_or(AigLit::FALSE).not();
            let (sum, next) = self.add_full_adder(x, y, carry);
            diff.push(sum);
            carry = next;
        }
        (diff, carry)
    }

    /// `a * b` modulo `2^width`, shift-and-add.
    fn add_multiplier(&mut self, a: &[AigLit], b: &[AigLit]) -> Vec<AigLit> {
        let width = a.len().max(b.len());
        let bit = |bits: &[AigLit], i: usize| bits.get(i).copied().unwrap_or(AigLit::FALSE);
        let mut product = vec![AigLit::FALSE; width];
        for i in 0..width {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let multiplier_bit = bit(b, i);
            let mut partial = vec![AigLit::FALSE; width];
            for j in 0..width - i {
                if self.call_budget_exceeded.is_some() {
                    break;
                }
                partial[i + j] = self.add_and(bit(a, j), multiplier_bit);
            }
            product = self.add_ripple_carry_adder(&product, &partial, AigLit::FALSE);
        }
        product
    }

    fn adaptive_known_bit(known: &KnownBits, index: usize) -> Option<AigLit> {
        if index >= known.width() as usize {
            return None;
        }
        let bit = index as u32;
        if known.known_zero().bit(bit) {
            Some(AigLit::FALSE)
        } else if known.known_one().bit(bit) {
            Some(AigLit::TRUE)
        } else {
            None
        }
    }

    fn effective_width_from_bits(bits: &[AigLit]) -> usize {
        bits.iter()
            .rposition(|&bit| bit != AigLit::FALSE)
            .map_or(0, |index| index + 1)
    }

    fn constant_value_from_bits(bits: &[AigLit]) -> Option<u64> {
        if bits.len() > 64 {
            return None;
        }
        let mut value = 0u64;
        for (index, &bit) in bits.iter().enumerate() {
            if bit == AigLit::TRUE {
                value |= 1u64 << index;
            } else if bit != AigLit::FALSE {
                return None;
            }
        }
        Some(value)
    }

    fn add_majority_adaptive(&mut self, a: AigLit, b: AigLit, c: AigLit) -> AigLit {
        if a == AigLit::FALSE {
            return self.add_and(b, c);
        }
        if a == AigLit::TRUE {
            return self.add_or(b, c);
        }
        if b == AigLit::FALSE {
            return self.add_and(a, c);
        }
        if b == AigLit::TRUE {
            return self.add_or(a, c);
        }
        if c == AigLit::FALSE {
            return self.add_and(a, b);
        }
        if c == AigLit::TRUE {
            return self.add_or(a, b);
        }
        // (a & b) | (c & (a | b))
        let both = self.add_and(a, b);
        let either = self.add_or(a, b);
        let carried = self.add_and(c, either);
        self.add_or(both, carried)
    }

    fn add_ripple_carry_adder_adaptive(
        &mut self,
        a_bits: &[AigLit],
        b_bits: &[AigLit],
        cin: AigLit,
        width: usize,
        known: Option<&KnownBits>,
    ) -> (Vec<AigLit>, AigLit) {
        self.add_ripple_carry_adder_adaptive_masked(
            a_bits,
            b_bits,
            cin,
            width,
            known,
            full_bits_mask(width),
        )
    }

    fn add_ripple_carry_adder_adaptive_masked(
        &mut self,
        a_bits: &[AigLit],
        b_bits: &[AigLit],
        cin: AigLit,
        width: usize,
        known: Option<&KnownBits>,
        output_mask: u64,
    ) -> (Vec<AigLit>, AigLit) {
        let mut sum_bits = Vec::with_capacity(width);
        let mut carry = cin;
        for index in 0..width {
            if self.call_budget_exceeded.is_some() {
                sum_bits.resize(width, AigLit::FALSE);
                return (sum_bits, AigLit::FALSE);
            }
            let a = a_bits.get(index).copied().unwrap_or(AigLit::FALSE);
            let b = b_bits.get(index).copied().unwrap_or(AigLit::FALSE);
            let demanded = (output_mask >> index) & 1 == 1;
            if !demanded {
                // The carry still propagates, but an undemanded sum gate is
                // dead: compute only the majority transition.
                carry = self.add_majority_adaptive(a, b, carry);
                sum_bits.push(AigLit::FALSE);
                continue;
            }
            if let Some(fixed) = known.and_then(|bits| Self::adaptive_known_bit(bits, index)) {
                carry = self.add_majority_adaptive(a, b, carry);
                sum_bits.push(fixed);
                self.stats.known_bit_substitutions += 1;
                self.stats.adaptive_lowering_hits += 1;
                continue;
            }
            let (sum, next) = if a == AigLit::FALSE && b == AigLit::FALSE {
                (carry, AigLit::FALSE)
            } else if a == AigLit::TRUE && b == AigLit::TRUE {
                (carry, AigLit::TRUE)
            } else if (a == AigLit::FALSE && b == AigLit::TRUE)
                || (a == AigLit::TRUE && b == AigLit::FALSE)
            {
                (carry.not(), carry)
            } else {
                self.add_full_adder(a, b, carry)
            };
            sum_bits.push(sum);
            carry = next;
        }
        (sum_bits, carry)
    }

    fn add_multiplier_by_constant(
        &mut self,
        a_bits: &[AigLit],
        value: u64,
        width: usize,
    ) -> Vec<AigLit> {
        let mask = if width >= 64 {
            u64::MAX
        } else {
            (1u64 << width) - 1
        };
        let value = value & mask;
        let mut padded = a_bits.to_vec();
        padded.resize(width, AigLit::FALSE);
        if value == 0 {
            return vec![AigLit::FALSE; width];
        }
        if value == 1 {
            return padded;
        }
        if value.is_power_of_two() {
            return Self::shift_by_constant(
                &padded,
                u64::from(value.trailing_zeros()),
                ShiftKind::Left,
            );
        }
        enum ConstantMulStrategy {
            ShiftAdd,
            Mersenne(u32),
            Complement(u64),
        }
        let mut best_cost = Self::constant_mul_shift_add_cost(value, width);
        let mut strategy = ConstantMulStrategy::ShiftAdd;
        let mut candidates = 1u64;
        if value.count_ones() > 2 {
            if let Some(shift) = value
                .checked_add(1)
                .filter(|next| next.is_power_of_two())
                .map(|next| next.trailing_zeros())
                .or_else(|| (value == mask).then_some(width as u32))
            {
                if shift <= 64 {
                    candidates += 1;
                    let cost = Self::constant_mul_sub_cost(width);
                    if cost.better_than(best_cost) {
                        best_cost = cost;
                        strategy = ConstantMulStrategy::Mersenne(shift);
                    }
                }
            }
        }
        let modulus_complement = value.wrapping_neg() & mask;
        if modulus_complement != 0 && modulus_complement.count_ones() < value.count_ones() {
            candidates += 1;
            let cost = Self::constant_mul_negate_cost(width)
                .add(Self::constant_mul_best_cost(modulus_complement, width));
            if cost.better_than(best_cost) {
                strategy = ConstantMulStrategy::Complement(modulus_complement);
            }
        }
        if candidates > 1 {
            self.stats.cost_model_decisions += 1;
        }
        match strategy {
            ConstantMulStrategy::Mersenne(shift) => {
                let shifted = Self::shift_by_constant(&padded, u64::from(shift), ShiftKind::Left);
                return self.sub_adaptive(&shifted, &padded, None);
            }
            ConstantMulStrategy::Complement(modulus_complement) => {
                let inner = self.add_multiplier_by_constant(&padded, modulus_complement, width);
                let inverted: Vec<AigLit> = inner.iter().map(|bit| bit.not()).collect();
                return self
                    .add_ripple_carry_adder_adaptive(&inverted, &[], AigLit::TRUE, width, None)
                    .0;
            }
            ConstantMulStrategy::ShiftAdd => {}
        }
        let mut accumulator: Option<Vec<AigLit>> = None;
        let mut bits = value;
        while bits != 0 {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let shift = bits.trailing_zeros();
            let partial = Self::shift_by_constant(&padded, u64::from(shift), ShiftKind::Left);
            accumulator = Some(match accumulator {
                None => partial,
                Some(previous) => self.add_ripple_carry_adder(&previous, &partial, AigLit::FALSE),
            });
            bits &= bits - 1;
        }
        accumulator.unwrap_or_else(|| vec![AigLit::FALSE; width])
    }

    fn constant_mul_shift_add_cost(value: u64, width: usize) -> CircuitCost {
        let additions = u64::from(value.count_ones().saturating_sub(1));
        let w = width as u64;
        CircuitCost::new(
            additions.saturating_mul(w).saturating_mul(7),
            additions.saturating_mul(w).min(u64::from(u32::MAX)) as u32,
            additions.saturating_mul(w),
        )
    }

    pub(crate) fn constant_mul_negate_cost(width: usize) -> CircuitCost {
        let w = width as u64;
        CircuitCost::new(w.saturating_mul(7), w.min(u64::from(u32::MAX)) as u32, w)
    }

    fn constant_mul_sub_cost(width: usize) -> CircuitCost {
        Self::constant_mul_negate_cost(width)
    }

    pub(crate) fn constant_mul_best_cost(value: u64, width: usize) -> CircuitCost {
        let mask = if width >= 64 {
            u64::MAX
        } else {
            (1u64 << width) - 1
        };
        let value = value & mask;
        if value == 0 || value == 1 || value.is_power_of_two() {
            return CircuitCost::new(0, 0, width as u64);
        }
        let mut best = Self::constant_mul_shift_add_cost(value, width);
        if value.count_ones() > 2 {
            if let Some(shift) = value
                .checked_add(1)
                .filter(|next| next.is_power_of_two())
                .map(|next| next.trailing_zeros())
                .or_else(|| (value == mask).then_some(width as u32))
            {
                if shift <= 64 {
                    let candidate = Self::constant_mul_sub_cost(width);
                    if candidate.better_than(best) {
                        best = candidate;
                    }
                }
            }
        }
        let complement = value.wrapping_neg() & mask;
        if complement != 0 && complement.count_ones() < value.count_ones() {
            let candidate = Self::constant_mul_negate_cost(width)
                .add(Self::constant_mul_best_cost(complement, width));
            if candidate.better_than(best) {
                best = candidate;
            }
        }
        best
    }

    fn add_multiplier_sparse(
        &mut self,
        a_bits: &[AigLit],
        b_bits: &[AigLit],
        width: usize,
    ) -> Vec<AigLit> {
        if width == 0 {
            return Vec::new();
        }
        let a_active: Vec<usize> = (0..width)
            .filter(|&i| a_bits.get(i).copied().unwrap_or(AigLit::FALSE) != AigLit::FALSE)
            .collect();
        let b_active: Vec<usize> = (0..width)
            .filter(|&i| b_bits.get(i).copied().unwrap_or(AigLit::FALSE) != AigLit::FALSE)
            .collect();
        if a_active.is_empty() || b_active.is_empty() {
            return vec![AigLit::FALSE; width];
        }
        let full_candidates = (width as u64).saturating_mul(width as u64 + 1) / 2;
        let mut candidate_pairs = 0u64;
        // Use the operand with fewer set/unknown bits as the outer row, so a
        // sparse multiplier skips entire zero rows and inner zero terms.
        let (outer_indices, outer_bits, inner_indices, inner_bits) =
            if b_active.len() <= a_active.len() {
                (&b_active, b_bits, &a_active, a_bits)
            } else {
                (&a_active, a_bits, &b_active, b_bits)
            };
        let mut product: Option<Vec<AigLit>> = None;
        for &i in outer_indices {
            if i >= width || self.call_budget_exceeded.is_some() {
                continue;
            }
            let multiplier_bit = outer_bits.get(i).copied().unwrap_or(AigLit::FALSE);
            if multiplier_bit == AigLit::FALSE {
                continue;
            }
            let mut partial = vec![AigLit::FALSE; width];
            let mut any_terms = false;
            for &j in inner_indices {
                let Some(position) = i.checked_add(j).filter(|&pos| pos < width) else {
                    if j > width.saturating_sub(i) {
                        break;
                    }
                    continue;
                };
                candidate_pairs += 1;
                let inner_bit = inner_bits.get(j).copied().unwrap_or(AigLit::FALSE);
                let term = self.add_and(inner_bit, multiplier_bit);
                if term != AigLit::FALSE {
                    partial[position] = term;
                    any_terms = true;
                }
            }
            if !any_terms {
                continue;
            }
            product = Some(match product {
                None => partial,
                Some(previous) => self.add_product_row(&previous, &partial, width),
            });
        }
        if candidate_pairs < full_candidates {
            self.stats.range_aware_multiplications += 1;
            self.stats.skipped_partial_products += full_candidates - candidate_pairs;
            self.stats.adaptive_lowering_hits += 1;
        }
        product.unwrap_or_else(|| vec![AigLit::FALSE; width])
    }

    fn add_product_row(
        &mut self,
        product: &[AigLit],
        partial: &[AigLit],
        width: usize,
    ) -> Vec<AigLit> {
        let effective =
            Self::effective_width_from_bits(product).max(Self::effective_width_from_bits(partial));
        let needed = if effective == 0 {
            0
        } else {
            effective.saturating_add(1).min(width)
        };
        if needed == 0 {
            return vec![AigLit::FALSE; width];
        }
        let mut sum =
            self.add_ripple_carry_adder(&product[..needed], &partial[..needed], AigLit::FALSE);
        sum.resize(width, AigLit::FALSE);
        sum
    }

    fn mul_adaptive(&mut self, a_bits: &[AigLit], b_bits: &[AigLit]) -> Vec<AigLit> {
        let width = a_bits.len().max(b_bits.len());
        if width == 0 {
            return Vec::new();
        }
        let constant_case = if let Some(value) = Self::constant_value_from_bits(a_bits) {
            Some((value, b_bits))
        } else {
            Self::constant_value_from_bits(b_bits).map(|value| (value, a_bits))
        };
        if let Some((value, operand)) = constant_case {
            self.stats.constant_multiplications += 1;
            self.stats.adaptive_lowering_hits += 1;
            let mask = if width >= 64 {
                u64::MAX
            } else {
                (1u64 << width) - 1
            };
            let value = value & mask;
            let effective_operand = Self::effective_width_from_bits(operand);
            if value == 0 || effective_operand == 0 {
                return vec![AigLit::FALSE; width];
            }
            let constant_width = 64 - value.leading_zeros() as usize;
            let needed = effective_operand.saturating_add(constant_width).min(width);
            if needed < width {
                self.stats.effective_width_operations += 1;
            }
            let mut product = self.add_multiplier_by_constant(operand, value, needed);
            product.resize(width, AigLit::FALSE);
            return product;
        }
        let effective_a = Self::effective_width_from_bits(a_bits);
        let effective_b = Self::effective_width_from_bits(b_bits);
        let needed = effective_a.saturating_add(effective_b).min(width);
        if needed == 0 {
            return vec![AigLit::FALSE; width];
        }
        if needed < width {
            self.stats.effective_width_operations += 1;
            self.stats.adaptive_lowering_hits += 1;
        }
        let mut product = self.add_multiplier_sparse(a_bits, b_bits, needed);
        product.resize(width, AigLit::FALSE);
        product
    }

    fn add_adaptive(
        &mut self,
        a_bits: &[AigLit],
        b_bits: &[AigLit],
        known: Option<&KnownBits>,
    ) -> Vec<AigLit> {
        let width = a_bits.len().max(b_bits.len());
        if width == 0 {
            return Vec::new();
        }
        let max_effective =
            Self::effective_width_from_bits(a_bits).max(Self::effective_width_from_bits(b_bits));
        let needed = if max_effective == 0 {
            0
        } else {
            max_effective.saturating_add(1).min(width)
        };
        let mut sum = if needed == 0 {
            Vec::new()
        } else {
            self.add_ripple_carry_adder_adaptive(a_bits, b_bits, AigLit::FALSE, needed, known)
                .0
        };
        if needed < width {
            sum.resize(width, AigLit::FALSE);
            self.stats.effective_width_operations += 1;
            self.stats.carry_chain_prunings += (width - needed) as u64;
            self.stats.adaptive_lowering_hits += 1;
        }
        sum
    }

    fn sub_adaptive(
        &mut self,
        a_bits: &[AigLit],
        b_bits: &[AigLit],
        known: Option<&KnownBits>,
    ) -> Vec<AigLit> {
        let width = a_bits.len().max(b_bits.len());
        if width == 0 {
            return Vec::new();
        }
        let max_effective =
            Self::effective_width_from_bits(a_bits).max(Self::effective_width_from_bits(b_bits));
        let needed = max_effective.min(width);
        let b_inverted: Vec<AigLit> = (0..needed)
            .map(|index| b_bits.get(index).copied().unwrap_or(AigLit::FALSE).not())
            .collect();
        let (mut difference, carry) = if needed == 0 {
            (Vec::new(), AigLit::TRUE)
        } else {
            self.add_ripple_carry_adder_adaptive(a_bits, &b_inverted, AigLit::TRUE, needed, known)
        };
        let tail = carry.not();
        if needed < width {
            difference.resize(width, tail);
            self.stats.effective_width_operations += 1;
            self.stats.carry_chain_prunings += (width - needed) as u64;
            self.stats.adaptive_lowering_hits += 1;
        }
        difference
    }

    fn add_ult_core(&mut self, a: &[AigLit], b: &[AigLit], width: usize) -> AigLit {
        let mut carry = AigLit::TRUE;
        for index in 0..width {
            if self.call_budget_exceeded.is_some() {
                return AigLit::FALSE;
            }
            let x = a.get(index).copied().unwrap_or(AigLit::FALSE);
            let y = b.get(index).copied().unwrap_or(AigLit::FALSE).not();
            carry = self.add_majority_adaptive(x, y, carry);
        }
        carry.not()
    }

    fn add_ult_adaptive(&mut self, a: &[AigLit], b: &[AigLit]) -> AigLit {
        let width = a.len().max(b.len());
        let mut effective = width;
        while effective > 0 {
            let index = effective - 1;
            let ai = a.get(index).copied().unwrap_or(AigLit::FALSE);
            let bi = b.get(index).copied().unwrap_or(AigLit::FALSE);
            if ai == bi {
                effective -= 1;
                continue;
            }
            if ai == AigLit::TRUE && bi == AigLit::FALSE {
                self.stats.comparator_narrowings += 1;
                self.stats.adaptive_lowering_hits += 1;
                return AigLit::FALSE;
            }
            if ai == AigLit::FALSE && bi == AigLit::TRUE {
                self.stats.comparator_narrowings += 1;
                self.stats.adaptive_lowering_hits += 1;
                return AigLit::TRUE;
            }
            break;
        }
        if effective == 0 {
            if width > 0 {
                self.stats.comparator_narrowings += 1;
                self.stats.adaptive_lowering_hits += 1;
            }
            return AigLit::FALSE;
        }
        if effective < width {
            self.stats.comparator_narrowings += 1;
            self.stats.adaptive_lowering_hits += 1;
        }
        self.add_ult_core(a, b, effective)
    }

    fn add_slt_adaptive(&mut self, a: &[AigLit], b: &[AigLit]) -> AigLit {
        let width = a.len().max(b.len());
        if width == 0 {
            return AigLit::FALSE;
        }
        let padded = |bits: &[AigLit]| -> Vec<AigLit> {
            (0..width)
                .map(|index| bits.get(index).copied().unwrap_or(AigLit::FALSE))
                .collect()
        };
        let mut a_padded = padded(a);
        let mut b_padded = padded(b);
        let sign_a = a_padded[width - 1];
        let sign_b = b_padded[width - 1];
        if sign_a == sign_b {
            self.stats.comparator_narrowings += 1;
            self.stats.adaptive_lowering_hits += 1;
            if width == 1 {
                return AigLit::FALSE;
            }
            return self.add_ult_adaptive(&a_padded[..width - 1], &b_padded[..width - 1]);
        }
        if sign_a == AigLit::TRUE && sign_b == AigLit::FALSE {
            self.stats.comparator_narrowings += 1;
            self.stats.adaptive_lowering_hits += 1;
            return AigLit::TRUE;
        }
        if sign_a == AigLit::FALSE && sign_b == AigLit::TRUE {
            self.stats.comparator_narrowings += 1;
            self.stats.adaptive_lowering_hits += 1;
            return AigLit::FALSE;
        }
        a_padded[width - 1] = sign_a.not();
        b_padded[width - 1] = sign_b.not();
        self.add_ult_adaptive(&a_padded, &b_padded)
    }

    fn apply_adaptive_known_bits(&mut self, id: DagNodeId, bits: &mut [AigLit]) {
        if !self.adaptive_lowering_enabled || !self.expr_dag.node(id).is_pure_bv {
            return;
        }
        let Some(known) = self.expr_dag.known_bits(id) else {
            return;
        };
        if known.width() as usize != bits.len() {
            return;
        }
        let mut changed = 0u64;
        for (index, bit) in bits.iter_mut().enumerate() {
            if let Some(fixed) = Self::adaptive_known_bit(&known, index) {
                if *bit != fixed {
                    *bit = fixed;
                    changed += 1;
                }
            }
        }
        if changed > 0 {
            self.stats.known_bit_substitutions += changed;
            self.stats.adaptive_lowering_hits += 1;
        }
    }

    /// Unsigned `a / b` and `a % b`, by restoring division -- the circuit
    /// Z3 builds in `bit_blaster_tpl_def.h`'s `mk_udiv_urem` (MIT License,
    /// Copyright (c) Microsoft Corporation).
    ///
    /// Division by zero needs no special case and gets the SMT-LIB answer:
    /// every subtraction of zero succeeds, so the quotient is all ones and the
    /// remainder is the dividend.
    fn add_udiv_urem(&mut self, a: &[AigLit], b: &[AigLit]) -> (Vec<AigLit>, Vec<AigLit>) {
        let width = a.len().max(b.len());
        if self.adaptive_lowering_enabled && width <= 64 {
            if let Some(divisor) = Self::constant_value_from_bits(b) {
                return self.add_udiv_urem_by_constant(a, divisor, width);
            }
        }
        let pad = |bits: &[AigLit]| -> Vec<AigLit> {
            (0..width)
                .map(|i| bits.get(i).copied().unwrap_or(AigLit::FALSE))
                .collect()
        };
        let (a, b) = (pad(a), pad(b));
        let mut partial = vec![AigLit::FALSE; width];
        partial[0] = a[width - 1];
        let mut quotient = vec![AigLit::FALSE; width];
        for step in 0..width {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let (difference, fits) = self.add_subtracter(&partial, &b);
            quotient[width - 1 - step] = fits;
            if step < width - 1 {
                // Keep the difference if it fitted, then bring the next
                // dividend bit down. The top bit that falls off is always
                // zero: a partial remainder before the last step holds at
                // most `step + 1` bits.
                let mut next = vec![AigLit::FALSE; width];
                for j in (1..width).rev() {
                    if self.call_budget_exceeded.is_some() {
                        break;
                    }
                    next[j] = self.add_ite(fits, difference[j - 1], partial[j - 1]);
                }
                next[0] = a[width - step - 2];
                partial = next;
            } else {
                for j in 0..width {
                    if self.call_budget_exceeded.is_some() {
                        break;
                    }
                    partial[j] = self.add_ite(fits, difference[j], partial[j]);
                }
            }
        }
        (quotient, partial)
    }

    fn add_udiv_urem_by_constant(
        &mut self,
        a: &[AigLit],
        divisor: u64,
        width: usize,
    ) -> (Vec<AigLit>, Vec<AigLit>) {
        let mask = if width >= 64 {
            u64::MAX
        } else {
            (1u64 << width) - 1
        };
        let divisor = divisor & mask;
        let pad = |bits: &[AigLit], len: usize| -> Vec<AigLit> {
            (0..len)
                .map(|i| bits.get(i).copied().unwrap_or(AigLit::FALSE))
                .collect()
        };
        if divisor == 0 {
            self.stats.constant_divisions += 1;
            self.stats.adaptive_lowering_hits += 1;
            return (vec![AigLit::TRUE; width], pad(a, width));
        }
        if divisor == 1 {
            self.stats.constant_divisions += 1;
            self.stats.adaptive_lowering_hits += 1;
            return (pad(a, width), vec![AigLit::FALSE; width]);
        }
        if divisor.is_power_of_two() {
            self.stats.constant_divisions += 1;
            self.stats.adaptive_lowering_hits += 1;
            let shift = divisor.trailing_zeros() as usize;
            let quotient = (0..width)
                .map(|i| a.get(i + shift).copied().unwrap_or(AigLit::FALSE))
                .collect();
            let remainder = (0..width)
                .map(|i| {
                    if i < shift {
                        a.get(i).copied().unwrap_or(AigLit::FALSE)
                    } else {
                        AigLit::FALSE
                    }
                })
                .collect();
            return (quotient, remainder);
        }
        let dividend_effective = Self::effective_width_from_bits(a).min(width);
        if dividend_effective == 0 {
            self.stats.constant_divisions += 1;
            self.stats.adaptive_lowering_hits += 1;
            return (vec![AigLit::FALSE; width], vec![AigLit::FALSE; width]);
        }
        let divide_width = dividend_effective;
        if divide_width < 64 && (divisor >> divide_width) != 0 {
            self.stats.constant_divisions += 1;
            self.stats.adaptive_lowering_hits += 1;
            return (vec![AigLit::FALSE; width], pad(a, width));
        }
        let a_div = pad(a, divide_width);
        let divisor_bits: Vec<AigLit> = (0..divide_width)
            .map(|i| {
                if (divisor >> i) & 1 == 1 {
                    AigLit::TRUE
                } else {
                    AigLit::FALSE
                }
            })
            .collect();
        let divisor_width = 64 - divisor.leading_zeros() as usize;
        let remainder_width = divisor_width.saturating_add(1).min(divide_width);
        let mut partial = vec![AigLit::FALSE; remainder_width];
        partial[0] = a_div[divide_width - 1];
        let mut quotient = vec![AigLit::FALSE; divide_width];
        for step in 0..divide_width {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let (difference, fits) =
                self.add_subtracter(&partial, &divisor_bits[..remainder_width]);
            quotient[divide_width - 1 - step] = fits;
            if step < divide_width - 1 {
                let mut next = vec![AigLit::FALSE; remainder_width];
                for j in (1..remainder_width).rev() {
                    if self.call_budget_exceeded.is_some() {
                        break;
                    }
                    next[j] = self.add_ite(fits, difference[j - 1], partial[j - 1]);
                }
                next[0] = a_div[divide_width - step - 2];
                partial = next;
            } else {
                for j in 0..remainder_width {
                    if self.call_budget_exceeded.is_some() {
                        break;
                    }
                    partial[j] = self.add_ite(fits, difference[j], partial[j]);
                }
            }
        }
        self.stats.constant_divisions += 1;
        self.stats.adaptive_lowering_hits += 1;
        quotient.resize(width, AigLit::FALSE);
        partial.resize(width, AigLit::FALSE);
        (quotient, partial)
    }

    /// Two's-complement negation: invert and add one.
    fn add_neg(&mut self, a: &[AigLit]) -> Vec<AigLit> {
        let inverted: Vec<AigLit> = a.iter().map(|lit| lit.not()).collect();
        self.add_ripple_carry_adder(&inverted, &[], AigLit::TRUE)
    }

    /// `c ? t : e` bit by bit, padding the shorter side with zeros.
    fn mux_bits(&mut self, c: AigLit, t: &[AigLit], e: &[AigLit]) -> Vec<AigLit> {
        let width = t.len().max(e.len());
        (0..width)
            .map(|i| {
                let then_bit = t.get(i).copied().unwrap_or(AigLit::FALSE);
                let else_bit = e.get(i).copied().unwrap_or(AigLit::FALSE);
                self.add_ite(c, then_bit, else_bit)
            })
            .collect()
    }

    /// A shift by a symbolic amount: a barrel shifter, one stage per amount
    /// bit that can still move something, then saturation for everything
    /// larger. SMT-LIB: shifting by the width or more gives zero, or all sign
    /// bits for an arithmetic right shift.
    ///
    /// This used to be the identity -- `x << y` lowered as `x` -- so
    /// `x << 1 == 2` for `x = 1` came back UNSAT.
    fn add_shift(&mut self, a: &[AigLit], amount: &[AigLit], kind: ShiftKind) -> Vec<AigLit> {
        let width = a.len();
        if width == 0 {
            return Vec::new();
        }
        let fill = if kind == ShiftKind::ArithmeticRight {
            a[width - 1]
        } else {
            AigLit::FALSE
        };
        // The caller refuses an amount of another width (noted unsupported).
        debug_assert_eq!(amount.len(), width, "a shift amount has the value's width");
        let mut out = a.to_vec();
        let mut stage = 0usize;
        while (1usize << stage) < width {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let step = 1usize << stage;
            let shifted: Vec<AigLit> = (0..width)
                .map(|j| match kind {
                    ShiftKind::Left if j >= step => out[j - step],
                    ShiftKind::Left => AigLit::FALSE,
                    _ if j + step < width => out[j + step],
                    _ => fill,
                })
                .collect();
            out = self.mux_bits(amount[stage], &shifted, &out);
            stage += 1;
        }
        // Any higher amount bit set means a shift of at least the width.
        let mut too_far = AigLit::FALSE;
        for &bit in &amount[stage..] {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            too_far = self.add_or(too_far, bit);
        }
        let saturated = vec![fill; width];
        self.mux_bits(too_far, &saturated, &out)
    }

    /// A shift by a constant, without building a shifter -- and without
    /// allocating the shift amount: this used to start from
    /// `vec![FALSE; shift]`, so a large constant allocated that many bits.
    fn shift_by_constant(a: &[AigLit], amount: u64, kind: ShiftKind) -> Vec<AigLit> {
        let width = a.len();
        let fill = match (kind, a.last()) {
            (ShiftKind::ArithmeticRight, Some(&msb)) => msb,
            _ => AigLit::FALSE,
        };
        let shift = usize::try_from(amount).unwrap_or(usize::MAX);
        (0..width)
            .map(|j| match kind {
                ShiftKind::Left => j.checked_sub(shift).map_or(AigLit::FALSE, |from| a[from]),
                _ => j
                    .checked_add(shift)
                    .filter(|&from| from < width)
                    .map_or(fill, |from| a[from]),
            })
            .collect()
    }

    /// Signed quotient, remainder or modulus, straight from the SMT-LIB
    /// definitions: divide the magnitudes once, then fix the sign.
    ///
    /// Z3's `mk_sdiv_srem_smod` builds four unsigned dividers, one per sign
    /// combination, and chooses between them; one divider over absolute
    /// values computes the same functions. Division by zero needs no special
    /// case: it inherits `bvudiv`/`bvurem`'s answers through the formulas.
    fn add_signed_division(
        &mut self,
        a: &[AigLit],
        b: &[AigLit],
        kind: SignedDivision,
    ) -> Vec<AigLit> {
        let width = a.len().max(b.len());
        if width == 0 {
            return Vec::new();
        }
        let pad = |bits: &[AigLit]| -> Vec<AigLit> {
            (0..width)
                .map(|i| bits.get(i).copied().unwrap_or(AigLit::FALSE))
                .collect()
        };
        let (a, b) = (pad(a), pad(b));
        let (a_negative, b_negative) = (a[width - 1], b[width - 1]);

        let neg_a = self.add_neg(&a);
        let neg_b = self.add_neg(&b);
        let abs_a = self.mux_bits(a_negative, &neg_a, &a);
        let abs_b = self.mux_bits(b_negative, &neg_b, &b);
        let (quotient, remainder) = self.add_udiv_urem(&abs_a, &abs_b);

        match kind {
            // Negative exactly when the signs differ.
            SignedDivision::Quotient => {
                let signs_differ = self.add_xor(a_negative, b_negative);
                let negated = self.add_neg(&quotient);
                self.mux_bits(signs_differ, &negated, &quotient)
            }
            // The dividend's sign.
            SignedDivision::Remainder => {
                let negated = self.add_neg(&remainder);
                self.mux_bits(a_negative, &negated, &remainder)
            }
            // The divisor's sign -- and zero stays zero, which is the case a
            // sign fix-up applied unconditionally gets wrong: `-u + t` would
            // turn a zero remainder into `t`.
            SignedDivision::Modulus => {
                let negated = self.add_neg(&remainder);
                let negated_plus_b = self.add_ripple_carry_adder(&negated, &b, AigLit::FALSE);
                let plus_b = self.add_ripple_carry_adder(&remainder, &b, AigLit::FALSE);
                // (a<0, b<0) -> -u ; (a<0, b>=0) -> -u + b
                let when_a_negative = self.mux_bits(b_negative, &negated, &negated_plus_b);
                // (a>=0, b<0) -> u + b ; (a>=0, b>=0) -> u
                let when_a_positive = self.mux_bits(b_negative, &plus_b, &remainder);
                let signed = self.mux_bits(a_negative, &when_a_negative, &when_a_positive);
                let zero = vec![AigLit::FALSE; width];
                let remainder_is_zero = self.add_eq(&remainder, &zero);
                self.mux_bits(remainder_is_zero, &zero, &signed)
            }
        }
    }

    /// `a < b`, unsigned: the borrow out of `a - b`, as a carry chain.
    ///
    /// Both operands at the wider width. This used to size the chain by `a`
    /// alone, so a wider `b` had its high bits ignored.
    fn add_ult(&mut self, a: &[AigLit], b: &[AigLit]) -> AigLit {
        let width = a.len().max(b.len());
        let mut carry = AigLit::TRUE;
        for i in 0..width {
            if self.call_budget_exceeded.is_some() {
                return AigLit::FALSE;
            }
            let x = a.get(i).copied().unwrap_or(AigLit::FALSE);
            let y = b.get(i).copied().unwrap_or(AigLit::FALSE).not();
            let x_xor_y = self.add_xor(x, y);
            let both = self.add_and(x, y);
            let propagated = self.add_and(x_xor_y, carry);
            carry = self.add_or(both, propagated);
        }
        // carry out set: no borrow, a >= b.
        carry.not()
    }

    /// `a < b`, signed: flip both sign bits, then compare unsigned.
    ///
    /// On the bits themselves, with no constant involved. This used to XOR
    /// with the constant `1 << (size * 8 - 1)` -- a size read as *bytes*.
    /// Called with a size in bits, as fission-dir and every test do, a 6-bit
    /// operand got the mask `1 << 47`, which truncates to zero: the flip did
    /// nothing, and every signed comparison was silently unsigned. `27 <s 62`
    /// (62 being -2 in six bits) came back SAT. At 64 bits the mask was
    /// `1 << 511`, which overflows.
    fn add_slt(&mut self, a: &[AigLit], b: &[AigLit]) -> AigLit {
        let width = a.len().max(b.len());
        if width == 0 {
            return AigLit::FALSE;
        }
        let pad = |bits: &[AigLit]| -> Vec<AigLit> {
            (0..width)
                .map(|i| bits.get(i).copied().unwrap_or(AigLit::FALSE))
                .collect()
        };
        let (mut a, mut b) = (pad(a), pad(b));
        a[width - 1] = a[width - 1].not();
        b[width - 1] = b[width - 1].not();
        self.add_ult(&a, &b)
    }

    pub fn add_full_adder(&mut self, a: AigLit, b: AigLit, cin: AigLit) -> (AigLit, AigLit) {
        // Seven gates, not nine: `a ^ b` is built from `a & b` and `!a & !b`
        // so the carry reuses `a & b`, and `(a ^ b) ^ cin` is built from
        // `(a ^ b) & cin` so the carry reuses that too.
        let both = self.add_and(a, b);
        let neither = self.add_and(a.not(), b.not());
        let a_xor_b = self.add_and(both.not(), neither.not());
        let carried = self.add_and(a_xor_b, cin);
        let cleared = self.add_and(a_xor_b.not(), cin.not());
        let sum = self.add_and(carried.not(), cleared.not());
        // cout = (a & b) | ((a ^ b) & cin)
        let cout = self.add_and(both.not(), carried.not()).not();
        (sum, cout)
    }

    pub fn add_ripple_carry_adder(
        &mut self,
        a_bits: &[AigLit],
        b_bits: &[AigLit],
        cin: AigLit,
    ) -> Vec<AigLit> {
        let len = std::cmp::max(a_bits.len(), b_bits.len());
        let mut sum_bits = Vec::with_capacity(len);
        let mut carry = cin;
        for i in 0..len {
            if self.call_budget_exceeded.is_some() {
                sum_bits.resize(len, AigLit::FALSE);
                return sum_bits;
            }
            let a = a_bits.get(i).copied().unwrap_or(AigLit::FALSE);
            let b = b_bits.get(i).copied().unwrap_or(AigLit::FALSE);
            let (sum, next_carry) = self.add_full_adder(a, b, carry);
            sum_bits.push(sum);
            carry = next_carry;
        }
        sum_bits
    }

    /// Lower a `SymExpr` into a vector of `AigLit`s (one per bit, LSB first)
    /// using iterative DAG interning, memoized width/sort inference, explicit
    /// resource budgets, and optional width-preserving modular affine
    /// normalization.
    pub fn lower_expr(&mut self, expr: &SymExpr) -> Vec<AigLit> {
        let started = Instant::now();
        self.call_budget_exceeded = None;
        // Budgets bound this call, not the manager's lifetime: a solver that
        // lowers thousands of independent expressions must not spend them down.
        self.dag_base = self.expr_dag.len();
        self.aig_base = self.nodes.len();
        self.note_log.clear();

        let mut select_exprs: HashMap<DagNodeId, Vec<&SymExpr>> = HashMap::new();
        let root_id = match self.intern_expr_iterative(expr, &mut select_exprs) {
            Ok(id) => id,
            Err(kind) => {
                self.record_budget_exceeded(kind);
                self.stats.lowering_time_ns = self
                    .stats
                    .lowering_time_ns
                    .saturating_add(started.elapsed().as_nanos() as u64);
                let safe_width = match expr {
                    SymExpr::Const { size, .. } => (*size).clamp(1, 64) as usize,
                    SymExpr::Var { sort, .. } => sort_bit_width(sort).clamp(1, 64) as usize,
                    _ => 1,
                };
                return vec![AigLit::FALSE; safe_width];
            }
        };

        let result = self.lower_dag_iterative(root_id, &select_exprs);
        self.stats.lowering_time_ns = self
            .stats
            .lowering_time_ns
            .saturating_add(started.elapsed().as_nanos() as u64);
        result
    }

    /// Intern a top-level expression into this manager's persistent canonical
    /// DAG without allocating AIG bits. Used by the public word simplifier.
    pub(crate) fn intern_simplified_root(
        &mut self,
        expr: &SymExpr,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        self.call_budget_exceeded = None;
        self.dag_base = self.expr_dag.len();
        self.aig_base = self.nodes.len();
        self.note_log.clear();
        let mut select_exprs: HashMap<DagNodeId, Vec<&SymExpr>> = HashMap::new();
        self.intern_expr_iterative(expr, &mut select_exprs)
    }

    /// Rebuild an expression tree from the canonical DAG, iteratively so a
    /// deep chain stays within a small stack. The occurrence count is bounded
    /// by the manager's visit budget; `None` leaves the caller to keep its
    /// original tree.
    pub(crate) fn materialize_dag_root(&self, root: DagNodeId) -> Option<SymExpr> {
        struct MatFrame {
            op: DagOp,
            next_child: u8,
            children: [Option<Box<SymExpr>>; 4],
        }

        let mut visits = 1usize;
        if visits > self.budget.max_expr_visits {
            return None;
        }
        let mut stack = vec![MatFrame {
            op: self.expr_dag.node(root).op.clone(),
            next_child: 0,
            children: [None, None, None, None],
        }];

        loop {
            let child = {
                let frame = stack.last()?;
                dag_child_at(&frame.op, frame.next_child)
            };
            if let Some(child) = child {
                stack.last_mut()?.next_child += 1;
                visits += 1;
                if visits > self.budget.max_expr_visits {
                    return None;
                }
                stack.push(MatFrame {
                    op: self.expr_dag.node(child).op.clone(),
                    next_child: 0,
                    children: [None, None, None, None],
                });
                continue;
            }
            let done = stack.pop()?;
            let expr = build_sym_from_dag(done.op, done.children)?;
            if let Some(parent) = stack.last_mut() {
                let slot = usize::from(parent.next_child.checked_sub(1)?);
                parent.children[slot] = Some(Box::new(expr));
            } else {
                return Some(expr);
            }
        }
    }

    fn compute_known_bits(&self, op: &DagOp) -> Option<crate::known_bits::KnownBits> {
        if self.expr_dag.known_bits_enabled() {
            crate::known_bits::analyze_op(&self.expr_dag, op)
        } else {
            None
        }
    }

    fn compute_range(
        &self,
        op: &DagOp,
        known: Option<&crate::known_bits::KnownBits>,
    ) -> Option<crate::range::RangeValue> {
        if self.expr_dag.range_enabled() {
            crate::range::analyze_op(&self.expr_dag, op, known)
        } else {
            None
        }
    }

    /// Insert a canonical (already simplified) node without re-running rules.
    fn push_new_canonical_node(
        &mut self,
        op: DagOp,
        sort: Sort,
        is_pure_bv: bool,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        let known = self.compute_known_bits(&op);
        let range = self.compute_range(&op, known.as_ref());
        let (known, range) = crate::range::refine_pair(known, range);
        self.push_new_canonical_node_with_analysis(op, sort, is_pure_bv, known, range)
    }

    fn push_new_canonical_node_with_analysis(
        &mut self,
        op: DagOp,
        sort: Sort,
        is_pure_bv: bool,
        known: Option<crate::known_bits::KnownBits>,
        range: Option<crate::range::RangeValue>,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        debug_assert!(
            !is_pure_bv || matches!(sort, Sort::BitVector(w) if (1..=64).contains(&w)),
            "a pure DAG node is a 1-to-64-bit bitvector: {op:?} {sort:?}"
        );
        if self.expr_dag.len().saturating_sub(self.dag_base) >= self.budget.max_unique_nodes {
            return Err(LoweringBudgetKind::UniqueNodes {
                limit: self.budget.max_unique_nodes,
            });
        }
        // An id past `u32` would alias the last node's: refuse, do not wrap.
        let id = self
            .expr_dag
            .insert_with_analysis(op, sort, is_pure_bv, known, range)
            .ok_or(LoweringBudgetKind::UniqueNodes {
                limit: u32::MAX as usize,
            })?;
        self.stats.unique_subexpressions += 1;
        self.stats.width_inference_visits += 1;
        Ok(id)
    }

    /// Apply the local rewrites while interning `op`. A rewritten raw op is
    /// recorded as an alias to its canonical result, so a repeated lowering of
    /// the same tree shape does not run the rule again.
    fn push_simplified_dag_node(
        &mut self,
        op: DagOp,
        sort: Sort,
        is_pure_bv: bool,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        match self.expr_dag.lookup_with_alias(&op) {
            Some((id, is_alias)) => {
                self.stats.dag_cache_hits += 1;
                if is_alias {
                    self.stats.rewrite_cache_hits += 1;
                }
                return Ok(id);
            }
            None => {}
        }
        if let Some(rewrite) = crate::simplify::rewrite_dag_op_existing(&self.expr_dag, &op) {
            self.stats.word_rewrite_hits += 1;
            let id = self.apply_dag_rewrite(rewrite)?;
            self.expr_dag.alias(op, id);
            return Ok(id);
        }
        let known = self.compute_known_bits(&op);
        if let Some(rewrite) =
            crate::simplify::rewrite_with_known_bits(&self.expr_dag, &op, known.as_ref())
        {
            self.stats.word_rewrite_hits += 1;
            let id = self.apply_dag_rewrite(rewrite)?;
            self.expr_dag.alias(op, id);
            return Ok(id);
        }
        let range = self.compute_range(&op, known.as_ref());
        if let Some(rewrite) =
            crate::simplify::rewrite_with_ranges(&self.expr_dag, &op, range.as_ref())
        {
            self.stats.range_rewrite_hits += 1;
            let id = self.apply_dag_rewrite(rewrite)?;
            self.expr_dag.alias(op, id);
            return Ok(id);
        }
        let (known, range) = crate::range::refine_pair(known, range);
        self.push_new_canonical_node_with_analysis(op, sort, is_pure_bv, known, range)
    }

    /// Intern a canonical rewrite result. Recipe outputs are normal forms, but
    /// they may already be present as a canonical key or raw alias.
    fn intern_rewrite_result(
        &mut self,
        op: DagOp,
        sort: Sort,
        is_pure_bv: bool,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        if let Some(id) = self.expr_dag.lookup(&op) {
            return Ok(id);
        }
        self.push_new_canonical_node(op, sort, is_pure_bv)
    }

    fn push_interned_dag_node(
        &mut self,
        op: DagOp,
        sort: Sort,
        is_pure_bv: bool,
        simplify: bool,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        if simplify {
            self.push_simplified_dag_node(op, sort, is_pure_bv)
        } else {
            if let Some(id) = self.expr_dag.lookup(&op) {
                self.stats.dag_cache_hits += 1;
                return Ok(id);
            }
            self.push_new_canonical_node(op, sort, is_pure_bv)
        }
    }

    fn apply_dag_rewrite(
        &mut self,
        rewrite: crate::simplify::Rewrite,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        use crate::simplify::{BinaryConstOp, Rewrite};
        match rewrite {
            Rewrite::Existing(id) => Ok(id),
            Rewrite::Const { val, size } => {
                let val = val & bitvector_mask(size);
                let pure = (1..=64).contains(&size);
                self.intern_rewrite_result(DagOp::Const { val, size }, Sort::BitVector(size), pure)
            }
            Rewrite::BinaryConst {
                op,
                var,
                value,
                width,
            } => {
                let value = value & bitvector_mask(width);
                let const_id = self.intern_rewrite_result(
                    DagOp::Const {
                        val: value,
                        size: width,
                    },
                    Sort::BitVector(width),
                    true,
                )?;
                let op = match op {
                    BinaryConstOp::Add => DagOp::Add(var, const_id),
                    BinaryConstOp::Sub => DagOp::Sub(var, const_id),
                    BinaryConstOp::Xor => DagOp::Xor(var, const_id),
                };
                self.intern_rewrite_result(op, Sort::BitVector(width), true)
            }
            Rewrite::Extract { expr, lsb, size } => self.intern_rewrite_result(
                DagOp::Extract { expr, lsb, size },
                Sort::BitVector(size),
                true,
            ),
        }
    }

    fn intern_expr_iterative<'a>(
        &mut self,
        root: &'a SymExpr,
        select_exprs: &mut HashMap<DagNodeId, Vec<&'a SymExpr>>,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        self.intern_expr_iterative_mode(root, select_exprs, true)
    }

    fn intern_expr_iterative_mode<'a>(
        &mut self,
        root: &'a SymExpr,
        select_exprs: &mut HashMap<DagNodeId, Vec<&'a SymExpr>>,
        simplify: bool,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        struct Frame<'a> {
            expr: &'a SymExpr,
            depth: usize,
            next_child: u8,
            children: [Option<DagNodeId>; 4],
            /// For a constant-condition `Ite`: selected branch slot (1 = t,
            /// 2 = f), or 4 while replaying both branches after a non-BV
            /// live branch declined selection.
            ite_selected: Option<u8>,
            /// Completed live branch used as the node result, skipping the
            /// dead branch entirely.
            ite_result: Option<DagNodeId>,
        }

        let mut visits = 0usize;
        // No per-call cache keyed by address: every `SymExpr` child is its
        // own `Box`, so one traversal never meets the same address twice.
        // Equal subterms are shared by the canonical DAG's interning instead.
        let mut local_var_sorts: HashMap<u32, Sort> = HashMap::new();
        let mut stack = vec![Frame {
            expr: root,
            depth: 0,
            next_child: 0,
            children: [None, None, None, None],
            ite_selected: None,
            ite_result: None,
        }];

        while let Some(frame) = stack.last_mut() {
            let cur = frame.expr;
            let depth = frame.depth;

            if frame.next_child == 0 {
                if depth > self.budget.max_depth {
                    return Err(LoweringBudgetKind::Depth {
                        limit: self.budget.max_depth,
                    });
                }
                visits += 1;
                self.stats.tree_occurrences += 1;
                if visits > self.budget.max_expr_visits {
                    return Err(LoweringBudgetKind::ExprVisits {
                        limit: self.budget.max_expr_visits,
                    });
                }

                match cur {
                    SymExpr::Const { val, size } => {
                        let pure = (1..=64).contains(size);
                        let id = self.push_interned_dag_node(
                            DagOp::Const {
                                val: *val,
                                size: *size,
                            },
                            Sort::BitVector(*size),
                            pure,
                            simplify,
                        )?;
                        stack.pop();
                        if let Some(parent) = stack.last_mut() {
                            let slot = (parent.next_child - 1) as usize;
                            parent.children[slot] = Some(id);
                        } else {
                            return Ok(id);
                        }
                        continue;
                    }
                    SymExpr::Var {
                        id: var_id,
                        name,
                        sort,
                    } => {
                        let conflicts_global = self
                            .var_sorts
                            .get(var_id)
                            .is_some_and(|existing| existing != sort);
                        let conflicts_local = local_var_sorts
                            .get(var_id)
                            .is_some_and(|existing| existing != sort);
                        if !conflicts_local {
                            local_var_sorts
                                .entry(*var_id)
                                .or_insert_with(|| sort.clone());
                        }
                        let pure = !conflicts_global
                            && !conflicts_local
                            && matches!(sort, Sort::BitVector(bits) if (1..=64).contains(bits));
                        let node_id = self.push_interned_dag_node(
                            DagOp::Var {
                                id: *var_id,
                                name: name.clone(),
                                sort: sort.clone(),
                            },
                            sort.clone(),
                            pure,
                            simplify,
                        )?;
                        stack.pop();
                        if let Some(parent) = stack.last_mut() {
                            let slot = (parent.next_child - 1) as usize;
                            parent.children[slot] = Some(node_id);
                        } else {
                            return Ok(node_id);
                        }
                        continue;
                    }
                    _ => {}
                }
            }

            // A constant-condition `Ite` selects one branch. Wait for the
            // live branch node, then skip the dead branch before interning it
            // only when the bounded width check proves the selected branch
            // preserves the original Ite result width. If the live branch is
            // not a pure 1..=64-bit BV, is narrower than the dead branch, or
            // the dead branch's width is unknown, replay both branches so the
            // original Ite lowers with the correct zero-extension.
            if simplify && matches!(cur, SymExpr::Ite { .. }) {
                let live_bv_width = |id: DagNodeId| {
                    let node = self.expr_dag.node(id);
                    if !node.is_pure_bv {
                        return None;
                    }
                    match node.sort {
                        Sort::BitVector(width) if (1..=64).contains(&width) => Some(width),
                        _ => None,
                    }
                };
                let branch_fits_ite_width = |live: DagNodeId, dead: &SymExpr| {
                    let Some(live_width) = live_bv_width(live) else {
                        return false;
                    };
                    sym_expr_bv_width(dead).is_some_and(|dead_width| dead_width <= live_width)
                };
                match frame.ite_selected {
                    Some(1) if frame.next_child == 2 => {
                        if let Some(live) = frame.children[1] {
                            let dead = match cur {
                                SymExpr::Ite { f, .. } => f.as_ref(),
                                _ => unreachable!("Ite frame has Ite expr"),
                            };
                            if branch_fits_ite_width(live, dead) {
                                frame.ite_selected = None;
                                frame.ite_result = Some(live);
                                frame.next_child = u8::MAX;
                            } else {
                                frame.ite_selected = None;
                            }
                        }
                    }
                    Some(2) if frame.next_child == 3 => {
                        if let Some(live) = frame.children[2] {
                            let dead = match cur {
                                SymExpr::Ite { t, .. } => t.as_ref(),
                                _ => unreachable!("Ite frame has Ite expr"),
                            };
                            if branch_fits_ite_width(live, dead) {
                                frame.ite_selected = None;
                                frame.ite_result = Some(live);
                                frame.next_child = u8::MAX;
                            } else {
                                // f is already in children[2]; traverse t now
                                // and then complete the original Ite.
                                frame.ite_selected = Some(4);
                                frame.next_child = 1;
                            }
                        }
                    }
                    Some(4) if frame.children[1].is_some() && frame.children[2].is_some() => {
                        frame.ite_selected = None;
                        frame.next_child = u8::MAX;
                    }
                    None if frame.next_child == 1 => {
                        if let Some(cond_id) = frame.children[0] {
                            if let DagOp::Const { val, size: 1 } = self.expr_dag.node(cond_id).op {
                                let selected = if val & 1 == 1 { 1 } else { 2 };
                                frame.ite_selected = Some(selected);
                                if selected == 2 {
                                    frame.next_child = 2;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }

            let next_child_expr = sym_child_at(cur, frame.next_child);

            if let Some(child_expr) = next_child_expr {
                frame.next_child += 1;
                stack.push(Frame {
                    expr: child_expr,
                    depth: depth + 1,
                    next_child: 0,
                    children: [None, None, None, None],
                    ite_selected: None,
                    ite_result: None,
                });
                continue;
            }

            let done = stack.pop().expect("active frame");
            let node_id = if let Some(live) = done.ite_result {
                self.stats.ite_branch_elisions += 1;
                live
            } else {
                let c0 = done.children[0];
                let c1 = done.children[1];
                let c2 = done.children[2];
                let c3 = done.children[3];
                let (op, sort, pure) = self.build_dag_node_fields(done.expr, c0, c1, c2, c3);
                self.push_interned_dag_node(op, sort, pure, simplify)?
            };
            if matches!(done.expr, SymExpr::ArraySelect { .. }) {
                select_exprs.entry(node_id).or_default().push(done.expr);
            }
            if let Some(parent) = stack.last_mut() {
                let slot = (parent.next_child - 1) as usize;
                parent.children[slot] = Some(node_id);
            } else {
                return Ok(node_id);
            }
        }

        unreachable!("intern loop returns on root completion")
    }

    fn build_dag_node_fields(
        &self,
        expr: &SymExpr,
        c0: Option<DagNodeId>,
        c1: Option<DagNodeId>,
        c2: Option<DagNodeId>,
        c3: Option<DagNodeId>,
    ) -> (DagOp, Sort, bool) {
        // A pure node is a 1-to-64-bit bitvector built only from pure nodes
        // (`push_new_canonical_node` asserts the sort half), so "both operands pure"
        // already says both are well-sorted scalars: only the conditions
        // purity of the operands cannot imply are checked here.
        let req0 = || c0.expect("operand 0 interned before parent");
        let req1 = || c1.expect("operand 1 interned before parent");
        let req2 = || c2.expect("operand 2 interned before parent");
        match expr {
            SymExpr::Add(..)
            | SymExpr::Sub(..)
            | SymExpr::Mul(..)
            | SymExpr::Udiv(..)
            | SymExpr::Urem(..)
            | SymExpr::And(..)
            | SymExpr::Or(..)
            | SymExpr::Xor(..) => {
                let (a, b) = (req0(), req1());
                let na = &self.expr_dag.node(a);
                let nb = &self.expr_dag.node(b);
                let w = sort_bit_width(&na.sort).max(sort_bit_width(&nb.sort));
                let pure = na.is_pure_bv && nb.is_pure_bv;
                (dag_bin_op(expr, a, b), Sort::BitVector(w), pure)
            }
            SymExpr::Sdiv(..)
            | SymExpr::Srem(..)
            | SymExpr::Smod(..)
            | SymExpr::Shl(..)
            | SymExpr::Lshr(..)
            | SymExpr::Ashr(..) => {
                let (a, b) = (req0(), req1());
                let na = &self.expr_dag.node(a);
                let nb = &self.expr_dag.node(b);
                let pure = na.is_pure_bv && nb.is_pure_bv && na.sort == nb.sort;
                (dag_bin_op(expr, a, b), na.sort.clone(), pure)
            }
            SymExpr::Eq(..) | SymExpr::Neq(..) | SymExpr::Ult(..) | SymExpr::Ule(..) => {
                let (a, b) = (req0(), req1());
                let na = &self.expr_dag.node(a);
                let nb = &self.expr_dag.node(b);
                let pure = na.is_pure_bv && nb.is_pure_bv;
                (dag_bin_op(expr, a, b), Sort::BitVector(1), pure)
            }
            SymExpr::Slt(..) | SymExpr::Sle(..) | SymExpr::Sgt(..) => {
                let (a, b) = (req0(), req1());
                let na = &self.expr_dag.node(a);
                let nb = &self.expr_dag.node(b);
                let pure = na.is_pure_bv && nb.is_pure_bv && na.sort == nb.sort;
                (dag_bin_op(expr, a, b), Sort::BitVector(1), pure)
            }
            SymExpr::FAdd(..) | SymExpr::FSub(..) | SymExpr::FMul(..) | SymExpr::FDiv(..) => {
                let (a, b) = (req0(), req1());
                let na = &self.expr_dag.node(a);
                let sort = match &na.sort {
                    Sort::Float(w) | Sort::BitVector(w) => Sort::Float(*w),
                    Sort::Array { .. } => Sort::Float(0),
                };
                (dag_bin_op(expr, a, b), sort, false)
            }
            SymExpr::FEq(..) | SymExpr::FNeq(..) | SymExpr::FLt(..) | SymExpr::FLe(..) => {
                let (a, b) = (req0(), req1());
                (dag_bin_op(expr, a, b), Sort::BitVector(1), false)
            }
            SymExpr::FNeg(..) | SymExpr::FAbs(..) | SymExpr::FSqrt(..) => {
                let a = req0();
                let na = &self.expr_dag.node(a);
                let sort = match &na.sort {
                    Sort::Float(w) | Sort::BitVector(w) => Sort::Float(*w),
                    Sort::Array { .. } => Sort::Float(0),
                };
                let op = match expr {
                    SymExpr::FNeg(..) => DagOp::FNeg(a),
                    SymExpr::FAbs(..) => DagOp::FAbs(a),
                    _ => DagOp::FSqrt(a),
                };
                (op, sort, false)
            }
            SymExpr::FpEval { op, flags, .. } => {
                let (mode, a, b, c) = (req0(), req1(), c2, c3);
                let sort = if *flags {
                    Sort::BitVector(5)
                } else {
                    op.result_sort(&self.expr_dag.node(a).sort)
                };
                (
                    DagOp::FpEval {
                        op: *op,
                        mode,
                        a,
                        b,
                        c,
                        flags: *flags,
                    },
                    sort,
                    false,
                )
            }
            SymExpr::FpBitcast { to_float, .. } => {
                let a = req0();
                let w = sort_bit_width(&self.expr_dag.node(a).sort);
                (
                    DagOp::FpBitcast(a, *to_float),
                    if *to_float {
                        Sort::Float(w)
                    } else {
                        Sort::BitVector(w)
                    },
                    false,
                )
            }
            SymExpr::FConvert { conversion, .. } => {
                let a = req0();
                (
                    DagOp::FConvert(a, *conversion),
                    conversion.result_sort(),
                    false,
                )
            }
            SymExpr::FIsNan(..) => {
                let a = req0();
                (DagOp::FIsNan(a), Sort::BitVector(1), false)
            }
            SymExpr::Ite { .. } => {
                let (cond, t, f) = (req0(), req1(), req2());
                let nc = &self.expr_dag.node(cond);
                let nt = &self.expr_dag.node(t);
                let nf = &self.expr_dag.node(f);
                // Lowering reads only a scalar's width, so a float branch
                // next to a bit pattern needs no float label here.
                let sort = if nt.sort == nf.sort {
                    nt.sort.clone()
                } else {
                    Sort::BitVector(sort_bit_width(&nt.sort).max(sort_bit_width(&nf.sort)))
                };
                let pure = nc.is_pure_bv
                    && nt.is_pure_bv
                    && nf.is_pure_bv
                    && nc.sort == Sort::BitVector(1);
                (DagOp::Ite { cond, t, f }, sort, pure)
            }
            SymExpr::Extract { lsb, size, .. } => {
                let a = req0();
                let na = &self.expr_dag.node(a);
                let pure = na.is_pure_bv
                    && (1..=64).contains(size)
                    && lsb
                        .checked_add(*size)
                        .is_some_and(|end| end <= sort_bit_width(&na.sort));
                (
                    DagOp::Extract {
                        expr: a,
                        lsb: *lsb,
                        size: *size,
                    },
                    Sort::BitVector(*size),
                    pure,
                )
            }
            SymExpr::Concat(..) => {
                let (a, b) = (req0(), req1());
                let na = &self.expr_dag.node(a);
                let nb = &self.expr_dag.node(b);
                let sum = sort_bit_width(&na.sort).saturating_add(sort_bit_width(&nb.sort));
                let pure = na.is_pure_bv && nb.is_pure_bv && (1..=64).contains(&sum);
                (DagOp::Concat(a, b), Sort::BitVector(sum), pure)
            }
            SymExpr::ArraySelect { .. } => {
                let (array, index) = (req0(), req1());
                let na = &self.expr_dag.node(array);
                let sort = match &na.sort {
                    Sort::Array { range, .. } => range.as_ref().clone(),
                    _ => Sort::BitVector(0),
                };
                (DagOp::ArraySelect { array, index }, sort, false)
            }
            SymExpr::ArrayStore { .. } => {
                let (array, index, value) = (req0(), req1(), req2());
                let na = &self.expr_dag.node(array);
                (
                    DagOp::ArrayStore {
                        array,
                        index,
                        value,
                    },
                    na.sort.clone(),
                    false,
                )
            }
            SymExpr::Const { .. } | SymExpr::Var { .. } => {
                unreachable!("leaves handled directly during interning")
            }
        }
    }

    fn record_dag_entry(&mut self, id: DagNodeId, bits: Vec<AigLit>, prior_unsupported: usize) {
        if self.call_budget_exceeded.is_none() {
            // Cut from the undeduplicated log: every note raised while this
            // node lowered, including ones the global list already held.
            let mut unsupported: Vec<String> = Vec::new();
            for note in &self.note_log[prior_unsupported.min(self.note_log.len())..] {
                if !unsupported.contains(note) {
                    unsupported.push(note.clone());
                }
            }
            self.dag_partial.remove(&id);
            self.dag_lowered
                .insert(id, LoweredDagEntry { bits, unsupported });
        }
    }

    fn lower_dag_iterative<'a>(
        &mut self,
        root_id: DagNodeId,
        select_exprs: &HashMap<DagNodeId, Vec<&'a SymExpr>>,
    ) -> Vec<AigLit> {
        enum Phase<'a> {
            Enter {
                id: DagNodeId,
            },
            Finish {
                id: DagNodeId,
                prior_unsupported: usize,
            },
            FinishAffine {
                id: DagNodeId,
                prior_unsupported: usize,
                form: ModularAffineForm,
                select_exprs_unused: std::marker::PhantomData<&'a SymExpr>,
            },
        }

        if self.adaptive_lowering_enabled
            && self.expr_dag.node(root_id).is_pure_bv
            && self.expr_dag.node(root_id).has_partial_demand_source
            && !self.dag_lowered.contains_key(&root_id)
        {
            if let Some(bits) = self.lower_dag_demand_iterative(root_id, select_exprs) {
                return bits;
            }
        }

        let mut stack = vec![Phase::Enter { id: root_id }];
        let max_phase2_steps = self.budget.max_unique_nodes.saturating_mul(8).max(4096);
        let mut phase2_steps = 0usize;

        while let Some(frame) = stack.pop() {
            self.charge_walk_step(&mut phase2_steps, max_phase2_steps);
            if self.call_budget_exceeded.is_some() {
                let width = sort_bit_width(&self.expr_dag.node(root_id).sort).clamp(1, 64) as usize;
                return vec![AigLit::FALSE; width];
            }

            match frame {
                Phase::Enter { id } => {
                    if let Some(entry) = self.dag_lowered.get(&id).cloned() {
                        for msg in entry.unsupported {
                            self.note_unsupported(msg);
                        }
                        self.stats.lowered_cache_hits += 1;
                        continue;
                    }

                    let prior_unsupported = self.note_log.len();
                    let node_sort = self.expr_dag.node(id).sort.clone();
                    let is_pure_bv = self.expr_dag.node(id).is_pure_bv;

                    // Top-of-node scalar/width guards matching prior recursive contract.
                    match &node_sort {
                        Sort::Array { range, .. } => {
                            self.note_unsupported("array expression used as a scalar".to_string());
                            let w = match range.as_ref() {
                                Sort::BitVector(width) | Sort::Float(width) => {
                                    (*width).clamp(1, 64)
                                }
                                Sort::Array { .. } => 1,
                            };
                            let bits = self.fresh_bits(w as usize);
                            self.record_dag_entry(id, bits, prior_unsupported);
                            continue;
                        }
                        sort @ (Sort::BitVector(width) | Sort::Float(width))
                            if *width == 0
                                || *width
                                    > match sort {
                                        Sort::BitVector(_) => crate::ast::MAX_BITVECTOR_WIDTH,
                                        Sort::Float(80 | 128) => *width,
                                        _ => 64,
                                    } =>
                        {
                            self.note_unsupported(format!(
                                "scalar width {width} is outside the supported range for {node_sort:?}"
                            ));
                            let bits = self.fresh_bits((*width).clamp(1, 64) as usize);
                            self.record_dag_entry(id, bits, prior_unsupported);
                            continue;
                        }
                        _ => {}
                    }

                    // Width-preserving modular affine normalization pilot (only after validation).
                    let op = self.expr_dag.node(id).op.clone();
                    if self.modular_affine_enabled
                        && is_pure_bv
                        && matches!(op, DagOp::Add(..) | DagOp::Sub(..) | DagOp::Mul(..))
                    {
                        if let Some(extracted) = self.try_extract_modular_affine(id) {
                            match extracted {
                                ExtractedAffine::Constant(val) => {
                                    let w = sort_bit_width(&node_sort);
                                    let bits = const_to_bits(val, w);
                                    self.stats.modular_affine_rewrites += 1;
                                    self.record_dag_entry(id, bits, prior_unsupported);
                                    continue;
                                }
                                ExtractedAffine::Term {
                                    form,
                                    cancelled_vars,
                                    simplified,
                                } => {
                                    if simplified {
                                        let mut conflict = false;
                                        for (vid, vsort) in &cancelled_vars {
                                            if let Some(existing) = self.var_sorts.get(vid) {
                                                if existing != vsort {
                                                    conflict = true;
                                                    break;
                                                }
                                            }
                                        }
                                        if !conflict {
                                            for (vid, vsort) in cancelled_vars {
                                                self.var_sorts.entry(vid).or_insert(vsort);
                                            }
                                            let terms: Vec<DagNodeId> =
                                                form.terms.keys().copied().collect();
                                            stack.push(Phase::FinishAffine {
                                                id,
                                                prior_unsupported,
                                                form,
                                                select_exprs_unused: std::marker::PhantomData,
                                            });
                                            for tid in terms.into_iter().rev() {
                                                stack.push(Phase::Enter { id: tid });
                                            }
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    match op {
                        DagOp::Const { val, size } => {
                            let bits = const_to_bits(val, size);
                            self.record_dag_entry(id, bits, prior_unsupported);
                        }
                        DagOp::Var {
                            id: var_id, sort, ..
                        } => {
                            let bits = self.lower_var_node(var_id, &sort);
                            self.record_dag_entry(id, bits, prior_unsupported);
                        }
                        DagOp::ArraySelect { index, .. } => {
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            stack.push(Phase::Enter { id: index });
                        }
                        DagOp::Shl(a, b) | DagOp::Lshr(a, b) | DagOp::Ashr(a, b) => {
                            // The amount is lowered even when `finish_dag_node`
                            // will not read its bits (a constant, or a width
                            // it refuses): lowering it costs little and
                            // changes nothing.
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            stack.push(Phase::Enter { id: b });
                            stack.push(Phase::Enter { id: a });
                        }
                        DagOp::FNeg(a)
                        | DagOp::FAbs(a)
                        | DagOp::FSqrt(a)
                        | DagOp::FIsNan(a)
                        | DagOp::FConvert(a, _)
                        | DagOp::FpBitcast(a, _)
                        | DagOp::Extract { expr: a, .. } => {
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            stack.push(Phase::Enter { id: a });
                        }
                        DagOp::Ule(a, b) | DagOp::Sle(a, b) | DagOp::Sgt(a, b) => {
                            // Matches lowering in reversed order `b <_ a` without cloning SymExpr.
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            stack.push(Phase::Enter { id: a });
                            stack.push(Phase::Enter { id: b });
                        }
                        DagOp::Concat(a, b) => {
                            // Concat lowers low bits (b) first, then high bits (a).
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            stack.push(Phase::Enter { id: a });
                            stack.push(Phase::Enter { id: b });
                        }
                        DagOp::And(a, b)
                        | DagOp::Or(a, b)
                        | DagOp::Xor(a, b)
                        | DagOp::Add(a, b)
                        | DagOp::Sub(a, b)
                        | DagOp::Mul(a, b)
                        | DagOp::Udiv(a, b)
                        | DagOp::Urem(a, b)
                        | DagOp::Sdiv(a, b)
                        | DagOp::Srem(a, b)
                        | DagOp::Smod(a, b)
                        | DagOp::Eq(a, b)
                        | DagOp::Neq(a, b)
                        | DagOp::Ult(a, b)
                        | DagOp::Slt(a, b)
                        | DagOp::FAdd(a, b)
                        | DagOp::FSub(a, b)
                        | DagOp::FMul(a, b)
                        | DagOp::FDiv(a, b)
                        | DagOp::FEq(a, b)
                        | DagOp::FNeq(a, b)
                        | DagOp::FLt(a, b)
                        | DagOp::FLe(a, b) => {
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            stack.push(Phase::Enter { id: b });
                            stack.push(Phase::Enter { id: a });
                        }
                        DagOp::FpEval { mode, a, b, c, .. } => {
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            if let Some(c) = c {
                                stack.push(Phase::Enter { id: c });
                            }
                            if let Some(b) = b {
                                stack.push(Phase::Enter { id: b });
                            }
                            stack.push(Phase::Enter { id: a });
                            stack.push(Phase::Enter { id: mode });
                        }
                        DagOp::Ite { cond, t, f } => {
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            stack.push(Phase::Enter { id: f });
                            stack.push(Phase::Enter { id: t });
                            stack.push(Phase::Enter { id: cond });
                        }
                        DagOp::ArrayStore { .. } => {
                            unreachable!("ArrayStore handled by Array sort guard above")
                        }
                    }
                }
                Phase::FinishAffine {
                    id,
                    prior_unsupported,
                    form,
                    ..
                } => {
                    let mut bits = self.lower_modular_affine_form(&form);
                    self.stats.modular_affine_rewrites += 1;
                    self.apply_adaptive_known_bits(id, &mut bits);
                    self.record_dag_entry(id, bits, prior_unsupported);
                }
                Phase::Finish {
                    id,
                    prior_unsupported,
                } => {
                    if let Some(entry) = self.dag_lowered.get(&id).cloned() {
                        for msg in entry.unsupported {
                            self.note_unsupported(msg);
                        }
                        continue;
                    }
                    let mut bits = self.finish_dag_node(id, select_exprs);
                    self.apply_adaptive_known_bits(id, &mut bits);
                    self.record_dag_entry(id, bits, prior_unsupported);
                }
            }
        }

        // Every finished node is recorded, the root last; only a call that ran
        // out of budget records nothing, and that answer is `Unknown` anyway.
        if let Some(entry) = self.dag_lowered.get(&root_id) {
            return entry.bits.clone();
        }
        let width = sort_bit_width(&self.expr_dag.node(root_id).sort).clamp(1, 64) as usize;
        vec![AigLit::FALSE; width]
    }

    fn demand_node_width(&self, id: DagNodeId) -> usize {
        sort_bit_width(&self.expr_dag.node(id).sort) as usize
    }

    fn demand_add(
        &self,
        child: DagNodeId,
        mask: u64,
        masks: &mut HashMap<DagNodeId, u64>,
        work: &mut Vec<DagNodeId>,
    ) {
        let width = self.demand_node_width(child);
        let clipped = mask & full_bits_mask(width);
        if clipped == 0 {
            return;
        }
        let slot = masks.entry(child).or_insert(0);
        let before = *slot;
        *slot |= clipped;
        if *slot != before {
            work.push(child);
        }
    }

    fn constant_shift_amount_for(&self, amount_node: DagNodeId) -> Option<u64> {
        let DagOp::Const { val, size } = self.expr_dag.node(amount_node).op else {
            return None;
        };
        Some(if size >= 64 {
            val
        } else {
            val & ((1u64 << size) - 1)
        })
    }

    fn demand_bits(&self, id: DagNodeId) -> Vec<Option<AigLit>> {
        let width = self.demand_node_width(id);
        if let Some(full) = self.dag_lowered.get(&id) {
            let mut out: Vec<Option<AigLit>> = full.bits.iter().copied().map(Some).collect();
            out.resize(width, None);
            return out;
        }
        if let Some(partial) = self.dag_partial.get(&id) {
            let mut out = partial.bits.clone();
            out.resize(width, None);
            return out;
        }
        vec![None; width]
    }

    fn apply_adaptive_known_bits_partial(&mut self, id: DagNodeId, bits: &mut [Option<AigLit>]) {
        if !self.adaptive_lowering_enabled || !self.expr_dag.node(id).is_pure_bv {
            return;
        }
        let Some(known) = self.expr_dag.known_bits(id) else {
            return;
        };
        if known.width() as usize != bits.len() {
            return;
        }
        let mut changed = 0u64;
        for (index, slot) in bits.iter_mut().enumerate() {
            let Some(current) = *slot else {
                continue;
            };
            if let Some(fixed) = Self::adaptive_known_bit(&known, index) {
                if current != fixed {
                    *slot = Some(fixed);
                    changed += 1;
                }
            }
        }
        if changed > 0 {
            self.stats.known_bit_substitutions += changed;
            self.stats.adaptive_lowering_hits += 1;
        }
    }

    /// Read a materialized demand bit. A missing bit is an internal invariant
    /// violation: record an unsupported note so the answer becomes Unknown
    /// instead of silently treating the bit as FALSE in release builds.
    fn demanded_bit(&mut self, bits: &[Option<AigLit>], index: usize) -> AigLit {
        if index >= bits.len() {
            AigLit::FALSE
        } else {
            match bits[index] {
                Some(lit) => lit,
                None => {
                    self.note_unsupported(format!(
                        "partial lowering read an unmaterialized bit at index {index}"
                    ));
                    AigLit::FALSE
                }
            }
        }
    }

    fn finish_demand_node(
        &mut self,
        id: DagNodeId,
        mask: u64,
        select_exprs: &HashMap<DagNodeId, Vec<&SymExpr>>,
    ) -> Vec<Option<AigLit>> {
        let op = self.expr_dag.node(id).op.clone();
        let width = self.demand_node_width(id);
        let full = full_bits_mask(width);
        let mask = mask & full;
        let known = if self.adaptive_lowering_enabled && self.expr_dag.node(id).is_pure_bv {
            let w = sort_bit_width(&self.expr_dag.node(id).sort);
            self.expr_dag
                .known_bits(id)
                .filter(|known| known.width() == w)
        } else {
            None
        };
        let is_const_shift = match &op {
            DagOp::Shl(a, b) | DagOp::Lshr(a, b) | DagOp::Ashr(a, b) => {
                let _ = a;
                self.constant_shift_amount_for(*b).is_some()
            }
            _ => false,
        };
        let use_full_finish =
            mask == full && !matches!(op, DagOp::Extract { .. }) && !is_const_shift;
        if use_full_finish {
            let bits = self.finish_dag_node(id, select_exprs);
            return bits.into_iter().map(Some).collect();
        }
        let mut out = vec![None; width];
        match op {
            DagOp::And(a, b) | DagOp::Or(a, b) | DagOp::Xor(a, b) => {
                let a_bits = self.demand_bits(a);
                let b_bits = self.demand_bits(b);
                let is_and = matches!(op, DagOp::And(..));
                let is_or = matches!(op, DagOp::Or(..));
                let mut remaining = mask;
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    let x = self.demanded_bit(&a_bits, index);
                    let y = self.demanded_bit(&b_bits, index);
                    let value = if is_and {
                        self.add_and(x, y)
                    } else if is_or {
                        self.add_or(x, y)
                    } else {
                        self.add_xor(x, y)
                    };
                    out[index] = Some(value);
                }
            }
            DagOp::Extract { expr, lsb, size } => {
                let inner = self.demand_bits(expr);
                let mut remaining = mask & full_bits_mask(size as usize);
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    let source = lsb as usize + index;
                    out[index] = Some(self.demanded_bit(&inner, source));
                }
            }
            DagOp::Concat(a, b) => {
                let a_bits = self.demand_bits(a);
                let b_bits = self.demand_bits(b);
                let low_width = b_bits.len();
                let mut remaining = mask;
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    let value = if index < low_width {
                        self.demanded_bit(&b_bits, index)
                    } else {
                        self.demanded_bit(&a_bits, index - low_width)
                    };
                    out[index] = Some(value);
                }
            }
            DagOp::Ite { cond, t, f } => {
                let cond_bits = self.demand_bits(cond);
                let t_bits = self.demand_bits(t);
                let f_bits = self.demand_bits(f);
                let c = self.demanded_bit(&cond_bits, 0);
                let mut remaining = mask;
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    let t_bit = self.demanded_bit(&t_bits, index);
                    let f_bit = self.demanded_bit(&f_bits, index);
                    out[index] = Some(self.add_ite(c, t_bit, f_bit));
                }
            }
            DagOp::Add(a, b) => {
                let a_bits = self.demand_bits(a);
                let b_bits = self.demand_bits(b);
                let span = 64 - mask.leading_zeros() as usize;
                let a_span: Vec<AigLit> =
                    (0..span).map(|i| self.demanded_bit(&a_bits, i)).collect();
                let b_span: Vec<AigLit> =
                    (0..span).map(|i| self.demanded_bit(&b_bits, i)).collect();
                let (sum, _) = self.add_ripple_carry_adder_adaptive_masked(
                    &a_span,
                    &b_span,
                    AigLit::FALSE,
                    span,
                    known.as_ref(),
                    mask,
                );
                let mut remaining = mask;
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    out[index] = Some(sum[index]);
                }
            }
            DagOp::Sub(a, b) => {
                let a_bits = self.demand_bits(a);
                let b_bits = self.demand_bits(b);
                let span = 64 - mask.leading_zeros() as usize;
                let a_span: Vec<AigLit> =
                    (0..span).map(|i| self.demanded_bit(&a_bits, i)).collect();
                let b_inv: Vec<AigLit> = (0..span)
                    .map(|i| self.demanded_bit(&b_bits, i).not())
                    .collect();
                let (difference, _) = self.add_ripple_carry_adder_adaptive_masked(
                    &a_span,
                    &b_inv,
                    AigLit::TRUE,
                    span,
                    known.as_ref(),
                    mask,
                );
                let mut remaining = mask;
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    out[index] = Some(difference[index]);
                }
            }
            DagOp::Mul(a, b) => {
                let a_bits = self.demand_bits(a);
                let b_bits = self.demand_bits(b);
                let span = 64 - mask.leading_zeros() as usize;
                let a_span: Vec<AigLit> =
                    (0..span).map(|i| self.demanded_bit(&a_bits, i)).collect();
                let b_span: Vec<AigLit> =
                    (0..span).map(|i| self.demanded_bit(&b_bits, i)).collect();
                let product = self.mul_adaptive(&a_span, &b_span);
                let mut remaining = mask;
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    out[index] = Some(product[index]);
                }
            }
            DagOp::Shl(a, b) | DagOp::Lshr(a, b) | DagOp::Ashr(a, b) => {
                let amount = self.constant_shift_amount_for(b);
                let Some(amount) = amount else {
                    let bits = self.finish_dag_node(id, select_exprs);
                    return bits.into_iter().map(Some).collect();
                };
                let source = self.demand_bits(a);
                let source_width = self.demand_node_width(a);
                let mut remaining = mask;
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    let lit = if amount >= source_width as u64 {
                        match op {
                            DagOp::Ashr(..) => self.demanded_bit(&source, source_width - 1),
                            _ => AigLit::FALSE,
                        }
                    } else {
                        let shift = amount as usize;
                        match op {
                            DagOp::Shl(..) => {
                                if index >= shift {
                                    self.demanded_bit(&source, index - shift)
                                } else {
                                    AigLit::FALSE
                                }
                            }
                            DagOp::Lshr(..) => {
                                let from = index.checked_add(shift).unwrap_or(usize::MAX);
                                if from < source_width {
                                    self.demanded_bit(&source, from)
                                } else {
                                    AigLit::FALSE
                                }
                            }
                            _ => {
                                let from = index.checked_add(shift).unwrap_or(usize::MAX);
                                if from < source_width {
                                    self.demanded_bit(&source, from)
                                } else {
                                    self.demanded_bit(&source, source_width - 1)
                                }
                            }
                        }
                    };
                    out[index] = Some(lit);
                }
            }
            _ => {
                let bits = self.finish_dag_node(id, select_exprs);
                return bits.into_iter().map(Some).collect();
            }
        }
        out
    }

    fn lower_dag_demand_iterative<'a>(
        &mut self,
        root_id: DagNodeId,
        select_exprs: &HashMap<DagNodeId, Vec<&'a SymExpr>>,
    ) -> Option<Vec<AigLit>> {
        let root_width = self.demand_node_width(root_id);
        let mut masks: HashMap<DagNodeId, u64> = HashMap::new();
        masks.insert(root_id, full_bits_mask(root_width));
        let mut work = vec![root_id];
        let max_steps = self.budget.max_unique_nodes.saturating_mul(8).max(4096);
        let mut steps = 0usize;
        while let Some(id) = work.pop() {
            self.charge_walk_step(&mut steps, max_steps);
            if self.call_budget_exceeded.is_some() {
                return Some(vec![AigLit::FALSE; root_width]);
            }
            let mask = masks.get(&id).copied().unwrap_or(0);
            if mask == 0 || self.dag_lowered.contains_key(&id) {
                continue;
            }
            let op = self.expr_dag.node(id).op.clone();
            let width = self.demand_node_width(id);
            let mask = mask & full_bits_mask(width);
            match op {
                DagOp::Const { .. } | DagOp::Var { .. } => {}
                DagOp::And(a, b) | DagOp::Or(a, b) | DagOp::Xor(a, b) => {
                    self.demand_add(a, mask, &mut masks, &mut work);
                    self.demand_add(b, mask, &mut masks, &mut work);
                }
                DagOp::Add(a, b) | DagOp::Sub(a, b) | DagOp::Mul(a, b) => {
                    let prefix = prefix_bits_mask(mask);
                    self.demand_add(a, prefix, &mut masks, &mut work);
                    self.demand_add(b, prefix, &mut masks, &mut work);
                }
                DagOp::Udiv(a, b)
                | DagOp::Urem(a, b)
                | DagOp::Sdiv(a, b)
                | DagOp::Srem(a, b)
                | DagOp::Smod(a, b) => {
                    if mask != 0 {
                        self.demand_add(a, u64::MAX, &mut masks, &mut work);
                        self.demand_add(b, u64::MAX, &mut masks, &mut work);
                    }
                }
                DagOp::Eq(a, b)
                | DagOp::Neq(a, b)
                | DagOp::Ult(a, b)
                | DagOp::Ule(a, b)
                | DagOp::Slt(a, b)
                | DagOp::Sle(a, b)
                | DagOp::Sgt(a, b) => {
                    if mask & 1 != 0 {
                        self.demand_add(a, u64::MAX, &mut masks, &mut work);
                        self.demand_add(b, u64::MAX, &mut masks, &mut work);
                    }
                }
                DagOp::Extract { expr, lsb, size } => {
                    let mut child_mask = 0u64;
                    let mut remaining = mask & full_bits_mask(size as usize);
                    while remaining != 0 {
                        let index = remaining.trailing_zeros() as usize;
                        remaining &= remaining - 1;
                        if let Some(position) = (lsb as usize).checked_add(index) {
                            if position < 64 {
                                child_mask |= 1u64 << position;
                            }
                        }
                    }
                    self.demand_add(expr, child_mask, &mut masks, &mut work);
                }
                DagOp::Concat(a, b) => {
                    let low_width = self.demand_node_width(b);
                    let low_mask = full_bits_mask(low_width);
                    self.demand_add(b, mask & low_mask, &mut masks, &mut work);
                    self.demand_add(a, mask >> low_width.min(63), &mut masks, &mut work);
                }
                DagOp::Ite { cond, t, f } => {
                    if mask != 0 {
                        self.demand_add(cond, 1, &mut masks, &mut work);
                        self.demand_add(t, mask, &mut masks, &mut work);
                        self.demand_add(f, mask, &mut masks, &mut work);
                    }
                }
                DagOp::Shl(a, b) | DagOp::Lshr(a, b) | DagOp::Ashr(a, b) => {
                    if mask == 0 {
                        continue;
                    }
                    if let Some(amount) = self.constant_shift_amount_for(b) {
                        let source_width = self.demand_node_width(a);
                        let mut source_mask = 0u64;
                        if amount >= source_width as u64 {
                            if matches!(op, DagOp::Ashr(..)) && source_width > 0 {
                                source_mask |= 1u64 << (source_width - 1);
                            }
                        } else {
                            let shift = amount as usize;
                            let mut remaining = mask;
                            while remaining != 0 {
                                let index = remaining.trailing_zeros() as usize;
                                remaining &= remaining - 1;
                                if index >= source_width {
                                    continue;
                                }
                                let source = match op {
                                    DagOp::Shl(..) => index.checked_sub(shift),
                                    DagOp::Lshr(..) => index
                                        .checked_add(shift)
                                        .filter(|&source| source < source_width),
                                    _ => Some(
                                        index
                                            .checked_add(shift)
                                            .filter(|&source| source < source_width)
                                            .unwrap_or(source_width - 1),
                                    ),
                                };
                                if let Some(source) = source.filter(|&source| source < source_width)
                                {
                                    source_mask |= 1u64 << source;
                                }
                            }
                        }
                        self.demand_add(a, source_mask, &mut masks, &mut work);
                    } else {
                        self.demand_add(a, u64::MAX, &mut masks, &mut work);
                        self.demand_add(b, u64::MAX, &mut masks, &mut work);
                    }
                }
                _ => {
                    for child_index in 0..4u8 {
                        if let Some(child) = dag_child_at(&op, child_index) {
                            self.demand_add(child, u64::MAX, &mut masks, &mut work);
                        }
                    }
                }
            }
        }

        let mut has_partial = false;
        for (&id, &mask) in &masks {
            let node = self.expr_dag.node(id);
            if !node.is_pure_bv {
                return None;
            }
            let width = self.demand_node_width(id);
            let full = full_bits_mask(width);
            if (mask & full) != full
                && !matches!(node.op, DagOp::Const { .. } | DagOp::Var { .. })
                && !self.dag_lowered.contains_key(&id)
            {
                has_partial = true;
                break;
            }
        }
        if !has_partial {
            return None;
        }

        let mut ordered: Vec<DagNodeId> = masks.keys().copied().collect();
        ordered.sort_unstable_by_key(|id| id.0);
        for id in ordered {
            if self.call_budget_exceeded.is_some() {
                return Some(vec![AigLit::FALSE; root_width]);
            }
            let width = self.demand_node_width(id);
            let requested = masks.get(&id).copied().unwrap_or(0) & full_bits_mask(width);
            if let Some(entry) = self.dag_lowered.get(&id).cloned() {
                for msg in entry.unsupported {
                    self.note_unsupported(msg);
                }
                self.stats.lowered_cache_hits += 1;
                continue;
            }
            let existing = self.dag_partial.get(&id).cloned();
            if let Some(old) = &existing {
                let mut available = 0u64;
                for (index, bit) in old.bits.iter().enumerate().take(64) {
                    if bit.is_some() {
                        available |= 1u64 << index;
                    }
                }
                if requested & !available == 0 {
                    for msg in &old.unsupported {
                        self.note_unsupported(msg.clone());
                    }
                    self.stats.lowered_cache_hits += 1;
                    continue;
                }
            }
            let prior_unsupported = self.note_log.len();
            let op = self.expr_dag.node(id).op.clone();
            let mut bits_options = match op {
                DagOp::Const { val, size } => {
                    const_to_bits(val, size).into_iter().map(Some).collect()
                }
                DagOp::Var {
                    id: var_id, sort, ..
                } => {
                    let bits = self.lower_var_node(var_id, &sort);
                    bits.into_iter().map(Some).collect()
                }
                _ => self.finish_demand_node(id, requested, select_exprs),
            };
            if self.call_budget_exceeded.is_some() {
                continue;
            }
            self.apply_adaptive_known_bits_partial(id, &mut bits_options);
            let mut merged = vec![None; width];
            if let Some(old) = existing {
                let copy_len = width.min(old.bits.len());
                merged[..copy_len].copy_from_slice(&old.bits[..copy_len]);
            }
            for index in 0..width.min(bits_options.len()) {
                if let Some(lit) = bits_options[index] {
                    merged[index] = Some(lit);
                }
            }
            let mut unsupported: Vec<String> = self
                .dag_partial
                .get(&id)
                .map(|entry| entry.unsupported.clone())
                .unwrap_or_default();
            for note in &self.note_log[prior_unsupported.min(self.note_log.len())..] {
                if !unsupported.contains(note) {
                    unsupported.push(note.clone());
                }
            }
            let mut remaining_mask = requested;
            debug_assert!({
                let mut complete = true;
                while remaining_mask != 0 {
                    let index = remaining_mask.trailing_zeros() as usize;
                    remaining_mask &= remaining_mask - 1;
                    if merged.get(index).and_then(|bit| *bit).is_none() {
                        complete = false;
                        break;
                    }
                }
                complete
            });
            if merged.iter().all(Option::is_some) {
                let bits: Vec<AigLit> = merged.into_iter().map(Option::unwrap).collect();
                self.dag_partial.remove(&id);
                self.dag_lowered
                    .insert(id, LoweredDagEntry { bits, unsupported });
            } else {
                let omitted = merged.iter().filter(|bit| bit.is_none()).count() as u64;
                self.stats.partial_lowerings += 1;
                self.stats.omitted_output_bits += omitted;
                self.stats.adaptive_lowering_hits += 1;
                self.dag_partial.insert(
                    id,
                    PartialLoweredEntry {
                        bits: merged,
                        unsupported,
                    },
                );
            }
        }
        self.dag_lowered
            .get(&root_id)
            .map(|entry| entry.bits.clone())
    }

    /// Counts one step of the lowering walk against `limit`. The walk finishes
    /// each node once and enters it once per parent edge or affine term; the
    /// bound is a backstop against a walk that does not end, and no test DAG
    /// comes near it.
    fn charge_walk_step(&mut self, steps: &mut usize, limit: usize) {
        *steps += 1;
        if *steps > limit {
            self.record_budget_exceeded(LoweringBudgetKind::ExprVisits { limit });
        }
    }

    fn lower_var_node(&mut self, var_id: u32, sort: &Sort) -> Vec<AigLit> {
        if let Some(existing) = self.var_sorts.get(&var_id) {
            if existing != sort {
                let existing = existing.clone();
                self.note_unsupported(format!(
                    "variable id {var_id} aliases conflicting sorts: {existing:?} vs {sort:?}"
                ));
                let safe_w = sort_bit_width(sort).clamp(1, 64) as usize;
                return self.fresh_bits(safe_w);
            }
        }
        if let Some(bits) = self.var_map.get(&var_id) {
            bits.clone()
        } else {
            let bits = match sort {
                Sort::BitVector(sz) | Sort::Float(sz) => (*sz).max(1),
                Sort::Array { .. } => {
                    self.note_unsupported(format!(
                        "array variable id {var_id} lowered without scalar projection"
                    ));
                    return self.fresh_bits(1);
                }
            };
            self.var_sorts.insert(var_id, sort.clone());
            self.add_var(var_id, bits)
        }
    }

    fn finish_dag_node(
        &mut self,
        id: DagNodeId,
        select_exprs: &HashMap<DagNodeId, Vec<&SymExpr>>,
    ) -> Vec<AigLit> {
        let op = self.expr_dag.node(id).op.clone();
        let bits_of =
            |dag_lowered: &HashMap<DagNodeId, LoweredDagEntry>, child: DagNodeId| -> Vec<AigLit> {
                dag_lowered
                    .get(&child)
                    .map(|entry| entry.bits.clone())
                    .unwrap_or_default()
            };
        let adaptive_enabled = self.adaptive_lowering_enabled && self.expr_dag.node(id).is_pure_bv;
        let adaptive_known = if adaptive_enabled {
            let width = sort_bit_width(&self.expr_dag.node(id).sort);
            self.expr_dag
                .known_bits(id)
                .filter(|known| known.width() == width)
        } else {
            None
        };

        match op {
            DagOp::ArraySelect { array, index } => {
                let select_expr = select_exprs
                    .get(&id)
                    .and_then(|exprs| exprs.first().copied());
                if let Some(sel) = select_expr {
                    let SymExpr::ArraySelect {
                        array: arr_expr,
                        index: idx_expr,
                    } = sel
                    else {
                        unreachable!("select_exprs only holds ArraySelect nodes");
                    };
                    let err: Option<ValidationError> = validate_expr(arr_expr)
                        .err()
                        .or_else(|| validate_expr(idx_expr).err());
                    if let Some(err) = err {
                        self.note_unsupported(err.to_string());
                        return self.fresh_bits(1);
                    }
                }
                let arr_sort = self.expr_dag.node(array).sort.clone();
                let idx_sort = self.expr_dag.node(index).sort.clone();
                match (&arr_sort, &idx_sort) {
                    (Sort::Array { domain, range }, idx_sort) => {
                        if !matches!(domain.as_ref(), Sort::BitVector(w) | Sort::Float(w) if (1..=64).contains(w))
                            || !matches!(range.as_ref(), Sort::BitVector(w) | Sort::Float(w) if (1..=64).contains(w))
                        {
                            self.note_unsupported(
                                format!("ArraySelect over an array of sort {arr_sort:?}; requires 1..=64-bit index and element"),
                            );
                            return self.fresh_bits(1);
                        }

                        if idx_sort != domain.as_ref() {
                            self.note_unsupported(format!(
                                "ArraySelect index sort mismatch: expected {domain:?}, got {idx_sort:?}"
                            ));
                            let w = match range.as_ref() {
                                Sort::BitVector(b) | Sort::Float(b) => (*b).clamp(1, 64),
                                Sort::Array { .. } => 1,
                            };
                            return self.fresh_bits(w as usize);
                        }
                    }
                    (other, _) => {
                        self.note_unsupported(format!(
                            "ArraySelect target is not an array: {other:?}"
                        ));
                        return self.fresh_bits(1);
                    }
                }
                let oracle_backed = matches!(
                    &self.expr_dag.node(array).op,
                    DagOp::Var { name, .. } if name.starts_with("space_")
                );
                if !oracle_backed {
                    let gap = if self.array_axioms_enabled {
                        self.array_axiom_gap_dag(array)
                    } else {
                        Some("ArraySelect over a term without array axioms".to_string())
                    };
                    if let Some(gap) = gap {
                        self.note_unsupported(gap);
                    }
                }
                if let Some(bits) = self.array_select_map.get(&id) {
                    return bits.clone();
                }
                let size = sort_bit_width(&self.expr_dag.node(id).sort).clamp(1, 64);
                let bits = self.fresh_bits(size as usize);
                if self.call_budget_exceeded.is_none() {
                    self.array_select_map.insert(id, bits.clone());
                }
                bits
            }
            DagOp::And(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                let len = std::cmp::max(a_bits.len(), b_bits.len());
                let mut out = Vec::with_capacity(len);
                for i in 0..len {
                    if self.call_budget_exceeded.is_some() {
                        out.resize(len, AigLit::FALSE);
                        return out;
                    }
                    let ax = a_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                    let bx = b_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                    out.push(self.add_and(ax, bx));
                }
                out
            }
            DagOp::Or(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                let len = std::cmp::max(a_bits.len(), b_bits.len());
                let mut out = Vec::with_capacity(len);
                for i in 0..len {
                    if self.call_budget_exceeded.is_some() {
                        out.resize(len, AigLit::FALSE);
                        return out;
                    }
                    let ax = a_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                    let bx = b_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                    out.push(self.add_or(ax, bx));
                }
                out
            }
            DagOp::Xor(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                let len = std::cmp::max(a_bits.len(), b_bits.len());
                let mut out = Vec::with_capacity(len);
                for i in 0..len {
                    if self.call_budget_exceeded.is_some() {
                        out.resize(len, AigLit::FALSE);
                        return out;
                    }
                    let ax = a_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                    let bx = b_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                    out.push(self.add_xor(ax, bx));
                }
                out
            }
            DagOp::Add(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                if adaptive_enabled {
                    self.add_adaptive(&a_bits, &b_bits, adaptive_known.as_ref())
                } else {
                    self.add_ripple_carry_adder(&a_bits, &b_bits, AigLit::FALSE)
                }
            }
            DagOp::Sub(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                if adaptive_enabled {
                    self.sub_adaptive(&a_bits, &b_bits, adaptive_known.as_ref())
                } else {
                    // Extend B before complementing it: zero-extending !B would
                    // turn the implicit high one bits of two's complement into zero.
                    let width = a_bits.len().max(b_bits.len());
                    let b_inv: Vec<AigLit> = (0..width)
                        .map(|i| b_bits.get(i).copied().unwrap_or(AigLit::FALSE).not())
                        .collect();
                    // A - B = A + (!B) + 1
                    self.add_ripple_carry_adder(&a_bits, &b_inv, AigLit::TRUE)
                }
            }
            DagOp::Eq(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                vec![self.add_eq(&a_bits, &b_bits)]
            }
            DagOp::Neq(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                vec![self.add_neq(&a_bits, &b_bits)]
            }
            DagOp::Ult(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                let lit = if adaptive_enabled {
                    self.add_ult_adaptive(&a_bits, &b_bits)
                } else {
                    self.add_ult(&a_bits, &b_bits)
                };
                vec![lit]
            }
            DagOp::Ule(a, b) => {
                // a <= b  ≡  !(b < a)
                let b_bits = bits_of(&self.dag_lowered, b);
                let a_bits = bits_of(&self.dag_lowered, a);
                let lit = if adaptive_enabled {
                    self.add_ult_adaptive(&b_bits, &a_bits)
                } else {
                    self.add_ult(&b_bits, &a_bits)
                };
                vec![lit.not()]
            }
            DagOp::Slt(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                if a_bits.len() != b_bits.len() {
                    self.note_unsupported(format!(
                        "Slt operands have different widths: {} and {} bits",
                        a_bits.len(),
                        b_bits.len()
                    ));
                    self.fresh_bits(1)
                } else {
                    let lit = if adaptive_enabled {
                        self.add_slt_adaptive(&a_bits, &b_bits)
                    } else {
                        self.add_slt(&a_bits, &b_bits)
                    };
                    vec![lit]
                }
            }
            DagOp::Sle(a, b) => {
                // a <=_s b  ≡  !(b <_s a)
                let b_bits = bits_of(&self.dag_lowered, b);
                let a_bits = bits_of(&self.dag_lowered, a);
                if b_bits.len() != a_bits.len() {
                    self.note_unsupported(format!(
                        "Slt operands have different widths: {} and {} bits",
                        b_bits.len(),
                        a_bits.len()
                    ));
                    let fresh = self.fresh_bits(1);
                    vec![fresh[0].not()]
                } else {
                    let lit = if adaptive_enabled {
                        self.add_slt_adaptive(&b_bits, &a_bits)
                    } else {
                        self.add_slt(&b_bits, &a_bits)
                    };
                    vec![lit.not()]
                }
            }
            DagOp::Sgt(a, b) => {
                // a >_s b  ≡  b <_s a
                let b_bits = bits_of(&self.dag_lowered, b);
                let a_bits = bits_of(&self.dag_lowered, a);
                if b_bits.len() != a_bits.len() {
                    self.note_unsupported(format!(
                        "Slt operands have different widths: {} and {} bits",
                        b_bits.len(),
                        a_bits.len()
                    ));
                    self.fresh_bits(1)
                } else {
                    let lit = if adaptive_enabled {
                        self.add_slt_adaptive(&b_bits, &a_bits)
                    } else {
                        self.add_slt(&b_bits, &a_bits)
                    };
                    vec![lit]
                }
            }
            DagOp::Shl(a, b) | DagOp::Lshr(a, b) | DagOp::Ashr(a, b) => {
                let kind = match op {
                    DagOp::Shl(..) => ShiftKind::Left,
                    DagOp::Lshr(..) => ShiftKind::LogicalRight,
                    _ => ShiftKind::ArithmeticRight,
                };
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_width = sort_bit_width(&self.expr_dag.node(b).sort);
                if a_bits.len() != b_width as usize {
                    self.note_unsupported(format!(
                        "shift amount width {b_width} differs from value width {}",
                        a_bits.len()
                    ));
                    self.fresh_bits(a_bits.len().max(1))
                } else if let DagOp::Const { val, size } = self.expr_dag.node(b).op {
                    let amount = if size >= 64 {
                        val
                    } else {
                        val & ((1u64 << size) - 1)
                    };
                    Self::shift_by_constant(&a_bits, amount, kind)
                } else {
                    let amount = bits_of(&self.dag_lowered, b);
                    self.add_shift(&a_bits, &amount, kind)
                }
            }
            DagOp::Extract {
                expr: inner,
                lsb,
                size,
            } => {
                let bits = bits_of(&self.dag_lowered, inner);
                let Some(end) = lsb.checked_add(size) else {
                    self.note_unsupported("Extract width overflow".to_string());
                    return self.fresh_bits(size.max(1) as usize);
                };
                if size == 0 || end as usize > bits.len() {
                    self.note_unsupported("Extract outside source bit width".to_string());
                    return self.fresh_bits(size.max(1) as usize);
                }
                bits[lsb as usize..end as usize].to_vec()
            }
            DagOp::Concat(a, b) => {
                // Concat(a, b): b is the low bits, a is the high bits
                let mut out = bits_of(&self.dag_lowered, b);
                out.extend(bits_of(&self.dag_lowered, a));
                out
            }
            DagOp::FNeg(a) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let mut out = self.float_operand_bits(a_bits);
                if let Some(sign) = out.last_mut() {
                    *sign = sign.not();
                }
                out
            }
            DagOp::FAbs(a) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let mut out = self.float_operand_bits(a_bits);
                if let Some(sign) = out.last_mut() {
                    *sign = AigLit::FALSE;
                }
                out
            }
            DagOp::FIsNan(a) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let bits = self.float_operand_bits(a_bits);
                vec![self.add_float_is_nan(&bits)]
            }
            DagOp::FEq(a, b) | DagOp::FNeq(a, b) | DagOp::FLt(a, b) | DagOp::FLe(a, b) => {
                let a = self.float_operand_bits(bits_of(&self.dag_lowered, a));
                let b = self.float_operand_bits(bits_of(&self.dag_lowered, b));
                if a.len() != b.len() || FloatLayout::from_width(a.len() as u32).is_none() {
                    self.note_unsupported(
                        "float predicate operand formats differ or are unsupported".into(),
                    );
                    return self.fresh_bits(1);
                }
                let (equal, less) = self.float_compare(&a, &b);
                let result = match op {
                    DagOp::FEq(..) => equal,
                    DagOp::FNeq(..) => equal.not(),
                    DagOp::FLe(..) => self.add_or(less, equal),
                    _ => less,
                };
                vec![result]
            }
            DagOp::FAdd(a, b) | DagOp::FSub(a, b) | DagOp::FMul(a, b) | DagOp::FDiv(a, b) => {
                let a = self.float_operand_bits(bits_of(&self.dag_lowered, a));
                let b = self.float_operand_bits(bits_of(&self.dag_lowered, b));
                let Some(layout) =
                    FloatLayout::from_width(a.len() as u32).filter(|_| a.len() == b.len())
                else {
                    self.note_unsupported("unsupported/mismatched FP arithmetic operands".into());
                    return self.fresh_bits(a.len().max(b.len()).max(1));
                };
                let op = match op {
                    DagOp::FAdd(..) => fp::BinaryOp::Add,
                    DagOp::FSub(..) => fp::BinaryOp::Sub,
                    DagOp::FMul(..) => fp::BinaryOp::Mul,
                    _ => fp::BinaryOp::Div,
                };
                self.fp_binary(layout, &a, &b, op)
            }
            DagOp::FpEval {
                op,
                mode,
                a,
                b,
                c,
                flags,
            } => {
                let mode = bits_of(&self.dag_lowered, mode);
                let aa = bits_of(&self.dag_lowered, a);
                let out_width = if flags {
                    5
                } else {
                    sort_bit_width(&self.expr_dag.node(id).sort).clamp(1, 128) as usize
                };
                if mode.len() != 3
                    || op.operands() != 1 + usize::from(b.is_some()) + usize::from(c.is_some())
                {
                    self.note_unsupported("invalid FpEval mode or arity".into());
                    return self.fresh_bits(out_width);
                }
                let result = match op {
                    FpOperation::Convert(c) => self.fp_convert_mode(&aa, c, &mode),
                    _ => {
                        let Some(layout) = FloatLayout::from_width(aa.len() as u32) else {
                            self.note_unsupported("invalid FpEval width".into());
                            return self.fresh_bits(out_width);
                        };
                        if let (Some(b), Some(c)) = (b, c) {
                            let bb = bits_of(&self.dag_lowered, b);
                            let cc = bits_of(&self.dag_lowered, c);
                            if bb.len() != aa.len() || cc.len() != aa.len() {
                                self.note_unsupported("mismatched FpEval widths".into());
                                return self.fresh_bits(out_width);
                            }
                            self.fp_fma(layout, &aa, &bb, &cc, &mode)
                        } else if let Some(b) = b {
                            let bb = bits_of(&self.dag_lowered, b);
                            if bb.len() != aa.len() {
                                self.note_unsupported("mismatched FpEval widths".into());
                                return self.fresh_bits(out_width);
                            }
                            match op {
                                FpOperation::Rem => self.fp_rem(layout, &aa, &bb),
                                FpOperation::Min | FpOperation::Max => {
                                    self.fp_minmax(layout, &aa, &bb, matches!(op, FpOperation::Max))
                                }
                                _ => {
                                    let binary = match op {
                                        FpOperation::Add => fp::BinaryOp::Add,
                                        FpOperation::Sub => fp::BinaryOp::Sub,
                                        FpOperation::Mul => fp::BinaryOp::Mul,
                                        _ => fp::BinaryOp::Div,
                                    };
                                    self.fp_binary_mode(layout, &aa, &bb, binary, &mode)
                                }
                            }
                        } else if matches!(op, FpOperation::RoundToIntegral) {
                            self.fp_round_to_integral(layout, &aa, &mode)
                        } else {
                            self.fp_sqrt_mode(layout, &aa, &mode)
                        }
                    }
                };
                if flags {
                    result.flags.to_vec()
                } else {
                    result.value
                }
            }
            DagOp::FpBitcast(a, to_float) => {
                let bits = bits_of(&self.dag_lowered, a);
                let valid = match (&self.expr_dag.node(a).sort, to_float) {
                    (Sort::BitVector(w), true) | (Sort::Float(w), false) => {
                        FloatLayout::from_width(*w).is_some()
                    }
                    _ => false,
                };
                if !valid {
                    self.note_unsupported("invalid FP bitcast sort".into());
                    return self.fresh_bits(bits.len().max(1));
                }
                bits
            }
            DagOp::FConvert(a, conversion) => {
                let bits = bits_of(&self.dag_lowered, a);
                self.fp_convert(&bits, conversion)
            }
            DagOp::FSqrt(a) => {
                let bits = self.float_operand_bits(bits_of(&self.dag_lowered, a));
                let Some(layout) = FloatLayout::from_width(bits.len() as u32) else {
                    return self.fresh_bits(bits.len().max(1));
                };
                self.fp_sqrt(layout, &bits)
            }
            DagOp::Mul(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                if adaptive_enabled {
                    self.mul_adaptive(&a_bits, &b_bits)
                } else {
                    self.add_multiplier(&a_bits, &b_bits)
                }
            }
            DagOp::Udiv(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                self.add_udiv_urem(&a_bits, &b_bits).0
            }
            DagOp::Urem(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                self.add_udiv_urem(&a_bits, &b_bits).1
            }
            DagOp::Sdiv(a, b) | DagOp::Srem(a, b) | DagOp::Smod(a, b) => {
                let kind = match op {
                    DagOp::Sdiv(..) => SignedDivision::Quotient,
                    DagOp::Srem(..) => SignedDivision::Remainder,
                    _ => SignedDivision::Modulus,
                };
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                if a_bits.len() != b_bits.len() {
                    self.note_unsupported(format!(
                        "signed division operands have different widths: {} and {} bits",
                        a_bits.len(),
                        b_bits.len()
                    ));
                    self.fresh_bits(a_bits.len().max(b_bits.len()).max(1))
                } else {
                    self.add_signed_division(&a_bits, &b_bits, kind)
                }
            }
            DagOp::Ite { cond, t, f } => {
                let c_bits = bits_of(&self.dag_lowered, cond);
                let t_bits = bits_of(&self.dag_lowered, t);
                let f_bits = bits_of(&self.dag_lowered, f);
                if c_bits.len() != 1 {
                    self.note_unsupported(format!("Ite with a {}-bit condition", c_bits.len()));
                }
                let c = c_bits.first().copied().unwrap_or(AigLit::FALSE);
                let width = t_bits.len().max(f_bits.len());
                (0..width)
                    .map(|i| {
                        let then_bit = t_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                        let else_bit = f_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                        self.add_ite(c, then_bit, else_bit)
                    })
                    .collect()
            }
            DagOp::Const { .. } | DagOp::Var { .. } | DagOp::ArrayStore { .. } => {
                unreachable!("leaf/short-circuit nodes finish directly in Phase::Enter")
            }
        }
    }

    /// Bit pattern of a supported symbolic float operand. Unsupported widths
    /// taint the query; callers must never treat the placeholder as a verdict.
    fn float_operand_bits(&mut self, bits: Vec<AigLit>) -> Vec<AigLit> {
        let width = bits.len();
        if FloatLayout::from_width(width as u32).is_none() {
            self.note_unsupported(format!("unsupported float bit-pattern width {width}"));
        }
        bits
    }

    /// Attempt to extract a width-preserving [`ModularAffineForm`] from a
    /// validated `1..=64`-bit `Add`/`Sub`/`Mul` node.
    ///
    /// Returns `None` if the subtree exceeds term/op caps, or contains an
    /// unmodeled shape; never crosses a mixed-width zero-extension boundary.
    fn try_extract_modular_affine(&self, root_id: DagNodeId) -> Option<ExtractedAffine> {
        let root_node = &self.expr_dag.node(root_id);
        if !root_node.is_pure_bv {
            return None;
        }
        // Pure means a 1-to-64-bit bitvector (`push_new_canonical_node` asserts it), and
        // every node below a pure node is pure: the walk never meets a sort it
        // has to check again.
        let Sort::BitVector(width) = root_node.sort else {
            return None;
        };
        let mask = bitvector_mask(width);

        let mut work = vec![(root_id, 1u64)];
        let mut constant = 0u64;
        let mut terms: BTreeMap<DagNodeId, u64> = BTreeMap::new();
        let mut dropped_roots: Vec<DagNodeId> = Vec::new();
        let mut ops = 0usize;
        let mut const_hits = 0usize;
        let mut term_hits = 0usize;
        let mut unfolded_mul_const = false;

        while let Some((id, coeff)) = work.pop() {
            ops += 1;
            if ops > MAX_AFFINE_OPS {
                return None;
            }
            let coeff = coeff & mask;
            if coeff == 0 {
                // Only a constant factor scales by zero, so
                // `unfolded_mul_const` already marks the form simplified.
                dropped_roots.push(id);
                continue;
            }

            let node = &self.expr_dag.node(id);
            let node_width = sort_bit_width(&node.sort);
            match &node.op {
                DagOp::Const { val, size } => {
                    let k = (*val & bitvector_mask(*size)) & mask;
                    constant = constant.wrapping_add(k.wrapping_mul(coeff)) & mask;
                    const_hits += 1;
                    continue;
                }
                DagOp::Add(a, b) if node_width == width => {
                    work.push((*b, coeff));
                    work.push((*a, coeff));
                    continue;
                }
                DagOp::Sub(a, b) if node_width == width => {
                    let neg_coeff = (0u64.wrapping_sub(coeff)) & mask;
                    work.push((*b, neg_coeff));
                    work.push((*a, coeff));
                    continue;
                }
                DagOp::Mul(a, b) if node_width == width => {
                    let na = &self.expr_dag.node(*a);
                    let nb = &self.expr_dag.node(*b);
                    match (&na.op, &nb.op) {
                        (DagOp::Const { val, size }, _) => {
                            let k = (*val & bitvector_mask(*size)) & mask;
                            let next_coeff = coeff.wrapping_mul(k) & mask;
                            unfolded_mul_const = true;
                            work.push((*b, next_coeff));
                            continue;
                        }
                        (_, DagOp::Const { val, size }) => {
                            let k = (*val & bitvector_mask(*size)) & mask;
                            let next_coeff = coeff.wrapping_mul(k) & mask;
                            unfolded_mul_const = true;
                            work.push((*a, next_coeff));
                            continue;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }

            if id == root_id {
                return None;
            }
            debug_assert!(id.0 < root_id.0, "affine child must strictly precede root");

            term_hits += 1;
            let prev = terms.get(&id).copied().unwrap_or(0);
            let next = prev.wrapping_add(coeff) & mask;
            if next == 0 {
                terms.remove(&id);
                dropped_roots.push(id);
            } else {
                terms.insert(id, next);
                if terms.len() > MAX_AFFINE_TERMS {
                    return None;
                }
            }
        }

        // Collect every variable in cancelled/zeroed subexpressions so we never
        // drop a variable declaration's sort binding when simplifying to 0.
        let mut cancelled_vars = Vec::new();
        let mut seen = HashSet::new();
        while let Some(drop_id) = dropped_roots.pop() {
            if !seen.insert(drop_id) {
                continue;
            }
            if seen.len() > MAX_AFFINE_OPS {
                return None;
            }
            match &self.expr_dag.node(drop_id).op {
                DagOp::Var {
                    id: var_id, sort, ..
                } => cancelled_vars.push((*var_id, sort.clone())),
                DagOp::Add(a, b) | DagOp::Sub(a, b) | DagOp::Mul(a, b) => {
                    dropped_roots.push(*a);
                    dropped_roots.push(*b);
                }
                _ => {}
            }
        }

        // Every way a form can be smaller than its expression leaves one of
        // these marks: no term (everything cancelled -- a term hit with no
        // term left -- or was scaled by zero, which only a constant factor
        // does), a folded constant, a constant factor, or a repeated term. A
        // lone term with coefficient one is not listed: an `Add`/`Sub` root
        // reaches at least two leaves, and a `Mul` root that did not unfold is
        // itself the term and was declined above.
        let simplified = unfolded_mul_const
            || const_hits >= 2
            || (const_hits == 1 && constant == 0)
            || term_hits > terms.len();

        if terms.is_empty() && cancelled_vars.is_empty() {
            return Some(ExtractedAffine::Constant(constant));
        }

        Some(ExtractedAffine::Term {
            form: ModularAffineForm {
                width,
                constant,
                terms,
            },
            cancelled_vars,
            simplified,
        })
    }

    fn scale_bits_by_const(&mut self, bits: &[AigLit], coeff: u64, width: u32) -> Vec<AigLit> {
        let w = width as usize;
        let mask = bitvector_mask(width);
        let coeff = coeff & mask;
        if self.adaptive_lowering_enabled {
            if coeff > 1 {
                self.stats.constant_multiplications += 1;
                self.stats.adaptive_lowering_hits += 1;
            }
            return self.add_multiplier_by_constant(bits, coeff, w);
        }
        let padded: Vec<AigLit> = (0..w)
            .map(|i| bits.get(i).copied().unwrap_or(AigLit::FALSE))
            .collect();
        if coeff == 0 {
            return vec![AigLit::FALSE; w];
        }
        if coeff == 1 {
            return padded;
        }
        if coeff == mask {
            return self.add_neg(&padded);
        }
        if coeff.is_power_of_two() {
            return Self::shift_by_constant(
                &padded,
                u64::from(coeff.trailing_zeros()),
                ShiftKind::Left,
            );
        }

        let mut acc: Option<Vec<AigLit>> = None;
        for shift in 0..width {
            if self.call_budget_exceeded.is_some() {
                return vec![AigLit::FALSE; w];
            }
            if (coeff & (1u64 << shift)) != 0 {
                let shifted = Self::shift_by_constant(&padded, u64::from(shift), ShiftKind::Left);
                acc = Some(match acc {
                    None => shifted,
                    Some(prev) => self.add_ripple_carry_adder(&prev, &shifted, AigLit::FALSE),
                });
            }
        }
        acc.unwrap_or_else(|| vec![AigLit::FALSE; w])
    }

    fn lower_modular_affine_form(&mut self, form: &ModularAffineForm) -> Vec<AigLit> {
        let w = form.width as usize;
        let mask = bitvector_mask(form.width);
        let constant = form.constant & mask;

        if form.terms.is_empty() {
            return const_to_bits(constant, form.width);
        }

        let mut acc: Option<Vec<AigLit>> = if constant != 0 {
            Some(const_to_bits(constant, form.width))
        } else {
            None
        };

        for (&term_id, &coeff) in &form.terms {
            if self.call_budget_exceeded.is_some() {
                return vec![AigLit::FALSE; w];
            }
            let raw_bits = self
                .dag_lowered
                .get(&term_id)
                .map(|entry| entry.bits.clone())
                .unwrap_or_default();
            let scaled = self.scale_bits_by_const(&raw_bits, coeff, form.width);
            acc = Some(match acc {
                None => scaled,
                Some(prev) if self.adaptive_lowering_enabled => {
                    self.add_adaptive(&prev, &scaled, None)
                }
                Some(prev) => self.add_ripple_carry_adder(&prev, &scaled, AigLit::FALSE),
            });
        }

        acc.unwrap_or_else(|| vec![AigLit::FALSE; w])
    }

    /// Numeric `(equal, less)` of two same-layout floats: NaNs and invalid
    /// x87 encodings are unordered (both false), zeros of either sign are
    /// equal, everything else follows IEEE order.
    fn float_compare(&mut self, a: &[AigLit], b: &[AigLit]) -> (AigLit, AigLit) {
        let a_nan = self.add_float_is_nan(a);
        let b_nan = self.add_float_is_nan(b);
        let a_invalid = self.add_float_invalid(a);
        let b_invalid = self.add_float_invalid(b);
        let nan = self.add_or(a_nan, b_nan);
        let invalid = self.add_or(a_invalid, b_invalid);
        let ordered = self.add_or(nan, invalid).not();
        let a = self.float_numeric_payload(a);
        let b = self.float_numeric_payload(b);
        let a_zero = self.add_eq(&a[..a.len() - 1], &[]);
        let b_zero = self.add_eq(&b[..b.len() - 1], &[]);
        let both_zero = self.add_and(a_zero, b_zero);
        let raw_equal = self.add_eq(&a, &b);
        let equal_or_zero = self.add_or(raw_equal, both_zero);
        let equal = self.add_and(ordered, equal_or_zero);
        let a_key = self.float_order_key(&a);
        let b_key = self.float_order_key(&b);
        let key_lt = self.add_ult(&a_key, &b_key);
        let nonzero_lt = self.add_and(key_lt, both_zero.not());
        let less = self.add_and(ordered, nonzero_lt);
        (equal, less)
    }

    fn add_float_is_nan(&mut self, bits: &[AigLit]) -> AigLit {
        let Some(layout) = FloatLayout::from_width(bits.len() as u32) else {
            return AigLit::FALSE; // unsupported was recorded by float_operand_bits
        };
        let exponent = &bits[layout.exponent_lsb() as usize..bits.len() - 1];
        let fraction = &bits[..layout.fraction_bits as usize];
        let exp_all1 = exponent
            .iter()
            .copied()
            .fold(AigLit::TRUE, |acc, bit| self.add_and(acc, bit));
        let mant_nz = fraction
            .iter()
            .copied()
            .fold(AigLit::FALSE, |acc, bit| self.add_or(acc, bit));
        let nan = self.add_and(exp_all1, mant_nz);
        if layout.explicit_integer_bit {
            self.add_and(nan, bits[layout.fraction_bits as usize])
        } else {
            nan
        }
    }

    /// x87 encodings with nonzero exponent and J=0 are unsupported. They
    /// produce an unordered result in the masked-invalid value abstraction,
    /// not a genuine NaN classification. Actual traps/flags are not modeled.
    fn add_float_invalid(&mut self, bits: &[AigLit]) -> AigLit {
        if bits.len() != 80 {
            return AigLit::FALSE;
        }
        let exponent_nonzero = bits[64..79]
            .iter()
            .copied()
            .fold(AigLit::FALSE, |acc, bit| self.add_or(acc, bit));
        self.add_and(exponent_nonzero, bits[63].not())
    }

    /// Canonical numerical payload: x87 pseudo-denormals (E=0,J=1)
    /// have the same value as E=1,J=1. Drop the explicit integer bit after
    /// canonicalization; the remaining 79 bits order like an implicit format.
    fn float_numeric_payload(&mut self, bits: &[AigLit]) -> Vec<AigLit> {
        if bits.len() != 80 {
            return bits.to_vec();
        }
        let exponent_zero = self.add_eq(&bits[64..79], &[]);
        let pseudo = self.add_and(exponent_zero, bits[63]);
        let mut normalized = bits[..63].to_vec();
        normalized.push(self.add_or(bits[64], pseudo));
        normalized.extend_from_slice(&bits[65..80]);
        normalized
    }

    /// For non-NaNs, complement negative encodings and flip the sign bit
    /// of nonnegative encodings. Unsigned ordering then matches IEEE
    /// numerical order, except -0/+0 which the predicate handles separately.
    fn float_order_key(&mut self, bits: &[AigLit]) -> Vec<AigLit> {
        let (&sign, magnitude) = bits.split_last().expect("validated float width");
        let mut key: Vec<_> = magnitude
            .iter()
            .map(|&bit| self.add_xor(bit, sign))
            .collect();
        key.push(sign.not());
        key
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

fn full_bits_mask(width: usize) -> u64 {
    if width == 0 {
        0
    } else if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn prefix_bits_mask(mask: u64) -> u64 {
    if mask == 0 {
        0
    } else {
        full_bits_mask(64 - mask.leading_zeros() as usize)
    }
}

/// Zero-extend the u64 payload to the supported scalar width.
fn const_to_bits(val: u64, size: u32) -> Vec<AigLit> {
    debug_assert!(size <= crate::ast::MAX_BITVECTOR_WIDTH);
    (0..size)
        .map(|i| {
            if i < 64 && (val >> i) & 1 == 1 {
                AigLit::TRUE
            } else {
                AigLit::FALSE
            }
        })
        .collect()
}

/// Clone an arbitrary expression tree iteratively. Used as the bounded public
/// simplifier fallback so a deep tree never recurses through `SymExpr::clone`.
pub(crate) fn clone_sym_expr_iterative(root: &SymExpr) -> SymExpr {
    struct Frame<'a> {
        expr: &'a SymExpr,
        next_child: u8,
        children: [Option<Box<SymExpr>>; 4],
    }
    let mut stack = vec![Frame {
        expr: root,
        next_child: 0,
        children: [None, None, None, None],
    }];
    loop {
        let frame = stack.last_mut().expect("clone stack has a frame");
        if let Some(child) = sym_child_at(frame.expr, frame.next_child) {
            frame.next_child += 1;
            stack.push(Frame {
                expr: child,
                next_child: 0,
                children: [None, None, None, None],
            });
            continue;
        }
        let done = stack.pop().expect("clone stack has a frame");
        let cloned = clone_sym_from_children(done.expr, done.children);
        if let Some(parent) = stack.last_mut() {
            let slot = usize::from(parent.next_child.checked_sub(1).expect("child pushed"));
            parent.children[slot] = Some(Box::new(cloned));
        } else {
            return cloned;
        }
    }
}

fn clone_sym_from_children(expr: &SymExpr, mut kids: [Option<Box<SymExpr>>; 4]) -> SymExpr {
    let take = |kids: &mut [Option<Box<SymExpr>>; 4], index: usize| {
        kids[index].take().expect("child cloned before parent")
    };
    match expr {
        SymExpr::Const { val, size } => SymExpr::Const {
            val: *val,
            size: *size,
        },
        SymExpr::Var { id, name, sort } => SymExpr::Var {
            id: *id,
            name: name.clone(),
            sort: sort.clone(),
        },
        SymExpr::Add(..) => SymExpr::Add(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Sub(..) => SymExpr::Sub(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Mul(..) => SymExpr::Mul(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Udiv(..) => SymExpr::Udiv(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Urem(..) => SymExpr::Urem(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Sdiv(..) => SymExpr::Sdiv(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Srem(..) => SymExpr::Srem(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Smod(..) => SymExpr::Smod(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::And(..) => SymExpr::And(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Or(..) => SymExpr::Or(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Xor(..) => SymExpr::Xor(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Shl(..) => SymExpr::Shl(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Lshr(..) => SymExpr::Lshr(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Ashr(..) => SymExpr::Ashr(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Eq(..) => SymExpr::Eq(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Neq(..) => SymExpr::Neq(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Ult(..) => SymExpr::Ult(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Ule(..) => SymExpr::Ule(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Slt(..) => SymExpr::Slt(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Sle(..) => SymExpr::Sle(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Sgt(..) => SymExpr::Sgt(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FAdd(..) => SymExpr::FAdd(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FSub(..) => SymExpr::FSub(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FMul(..) => SymExpr::FMul(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FDiv(..) => SymExpr::FDiv(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FNeg(..) => SymExpr::FNeg(take(&mut kids, 0)),
        SymExpr::FAbs(..) => SymExpr::FAbs(take(&mut kids, 0)),
        SymExpr::FSqrt(..) => SymExpr::FSqrt(take(&mut kids, 0)),
        SymExpr::FEq(..) => SymExpr::FEq(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FNeq(..) => SymExpr::FNeq(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FLt(..) => SymExpr::FLt(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FLe(..) => SymExpr::FLe(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FIsNan(..) => SymExpr::FIsNan(take(&mut kids, 0)),
        SymExpr::FConvert { conversion, .. } => SymExpr::FConvert {
            expr: take(&mut kids, 0),
            conversion: *conversion,
        },
        SymExpr::FpEval { op, flags, .. } => SymExpr::FpEval {
            op: *op,
            mode: take(&mut kids, 0),
            a: take(&mut kids, 1),
            b: kids[2].take(),
            c: kids[3].take(),
            flags: *flags,
        },
        SymExpr::FpBitcast { to_float, .. } => SymExpr::FpBitcast {
            expr: take(&mut kids, 0),
            to_float: *to_float,
        },
        SymExpr::Ite { .. } => SymExpr::Ite {
            cond: take(&mut kids, 0),
            t: take(&mut kids, 1),
            f: take(&mut kids, 2),
        },
        SymExpr::Extract { lsb, size, .. } => SymExpr::Extract {
            expr: take(&mut kids, 0),
            lsb: *lsb,
            size: *size,
        },
        SymExpr::Concat(..) => SymExpr::Concat(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::ArraySelect { .. } => SymExpr::ArraySelect {
            array: take(&mut kids, 0),
            index: take(&mut kids, 1),
        },
        SymExpr::ArrayStore { .. } => SymExpr::ArrayStore {
            array: take(&mut kids, 0),
            index: take(&mut kids, 1),
            value: take(&mut kids, 2),
        },
    }
}

pub(crate) fn sym_child_at<'a>(expr: &'a SymExpr, index: u8) -> Option<&'a SymExpr> {
    match (expr, index) {
        (SymExpr::FpEval { mode, .. }, 0) => Some(mode.as_ref()),
        (SymExpr::FpEval { a, .. }, 1) => Some(a.as_ref()),
        (SymExpr::FpEval { b: Some(b), .. }, 2) => Some(b.as_ref()),
        (SymExpr::FpEval { c: Some(c), .. }, 3) => Some(c.as_ref()),
        (
            SymExpr::FNeg(a)
            | SymExpr::FAbs(a)
            | SymExpr::FSqrt(a)
            | SymExpr::FIsNan(a)
            | SymExpr::FConvert { expr: a, .. }
            | SymExpr::FpBitcast { expr: a, .. }
            | SymExpr::Extract { expr: a, .. },
            0,
        ) => Some(a.as_ref()),
        (
            SymExpr::Add(a, _)
            | SymExpr::Sub(a, _)
            | SymExpr::Mul(a, _)
            | SymExpr::Udiv(a, _)
            | SymExpr::Urem(a, _)
            | SymExpr::Sdiv(a, _)
            | SymExpr::Srem(a, _)
            | SymExpr::Smod(a, _)
            | SymExpr::And(a, _)
            | SymExpr::Or(a, _)
            | SymExpr::Xor(a, _)
            | SymExpr::Shl(a, _)
            | SymExpr::Lshr(a, _)
            | SymExpr::Ashr(a, _)
            | SymExpr::Eq(a, _)
            | SymExpr::Neq(a, _)
            | SymExpr::Ult(a, _)
            | SymExpr::Ule(a, _)
            | SymExpr::Slt(a, _)
            | SymExpr::Sle(a, _)
            | SymExpr::Sgt(a, _)
            | SymExpr::FAdd(a, _)
            | SymExpr::FSub(a, _)
            | SymExpr::FMul(a, _)
            | SymExpr::FDiv(a, _)
            | SymExpr::FEq(a, _)
            | SymExpr::FNeq(a, _)
            | SymExpr::FLt(a, _)
            | SymExpr::FLe(a, _)
            | SymExpr::Concat(a, _),
            0,
        )
        | (SymExpr::Ite { cond: a, .. }, 0)
        | (SymExpr::ArraySelect { array: a, .. }, 0)
        | (SymExpr::ArrayStore { array: a, .. }, 0) => Some(a.as_ref()),
        (
            SymExpr::Add(_, b)
            | SymExpr::Sub(_, b)
            | SymExpr::Mul(_, b)
            | SymExpr::Udiv(_, b)
            | SymExpr::Urem(_, b)
            | SymExpr::Sdiv(_, b)
            | SymExpr::Srem(_, b)
            | SymExpr::Smod(_, b)
            | SymExpr::And(_, b)
            | SymExpr::Or(_, b)
            | SymExpr::Xor(_, b)
            | SymExpr::Shl(_, b)
            | SymExpr::Lshr(_, b)
            | SymExpr::Ashr(_, b)
            | SymExpr::Eq(_, b)
            | SymExpr::Neq(_, b)
            | SymExpr::Ult(_, b)
            | SymExpr::Ule(_, b)
            | SymExpr::Slt(_, b)
            | SymExpr::Sle(_, b)
            | SymExpr::Sgt(_, b)
            | SymExpr::FAdd(_, b)
            | SymExpr::FSub(_, b)
            | SymExpr::FMul(_, b)
            | SymExpr::FDiv(_, b)
            | SymExpr::FEq(_, b)
            | SymExpr::FNeq(_, b)
            | SymExpr::FLt(_, b)
            | SymExpr::FLe(_, b)
            | SymExpr::Concat(_, b),
            1,
        )
        | (SymExpr::Ite { t: b, .. }, 1)
        | (SymExpr::ArraySelect { index: b, .. }, 1)
        | (SymExpr::ArrayStore { index: b, .. }, 1) => Some(b.as_ref()),
        (SymExpr::Ite { f: c, .. }, 2) | (SymExpr::ArrayStore { value: c, .. }, 2) => {
            Some(c.as_ref())
        }
        _ => None,
    }
}

/// Iterative width estimate for a native `SymExpr` branch, used only to
/// decide whether selecting a constant `Ite`'s live branch preserves the
/// original result width without traversing a dead branch recursively.
/// Returns `None` for shapes whose width cannot be established quickly.
fn sym_expr_bv_width(root: &SymExpr) -> Option<u32> {
    const MAX_SCAN_VISITS: usize = 4096;
    enum Task<'a> {
        Visit(&'a SymExpr),
        Max,
        Sum,
        IteMax,
    }
    let mut tasks = vec![Task::Visit(root)];
    let mut values: Vec<u32> = Vec::new();
    let mut visits = 0usize;
    while let Some(task) = tasks.pop() {
        match task {
            Task::Visit(cur) => {
                visits += 1;
                if visits > MAX_SCAN_VISITS {
                    return None;
                }
                match cur {
                    SymExpr::Const { size, .. } => values.push(*size),
                    SymExpr::Var {
                        sort: Sort::BitVector(width),
                        ..
                    } => values.push(*width),
                    SymExpr::Extract { size, .. } => values.push(*size),
                    SymExpr::Eq(..)
                    | SymExpr::Neq(..)
                    | SymExpr::Ult(..)
                    | SymExpr::Ule(..)
                    | SymExpr::Slt(..)
                    | SymExpr::Sle(..)
                    | SymExpr::Sgt(..)
                    | SymExpr::FEq(..)
                    | SymExpr::FNeq(..)
                    | SymExpr::FLt(..)
                    | SymExpr::FLe(..)
                    | SymExpr::FIsNan(..) => values.push(1),
                    SymExpr::Add(a, b)
                    | SymExpr::Sub(a, b)
                    | SymExpr::Mul(a, b)
                    | SymExpr::Udiv(a, b)
                    | SymExpr::Urem(a, b)
                    | SymExpr::And(a, b)
                    | SymExpr::Or(a, b)
                    | SymExpr::Xor(a, b) => {
                        tasks.push(Task::Max);
                        tasks.push(Task::Visit(b.as_ref()));
                        tasks.push(Task::Visit(a.as_ref()));
                    }
                    SymExpr::Sdiv(a, _)
                    | SymExpr::Srem(a, _)
                    | SymExpr::Smod(a, _)
                    | SymExpr::Shl(a, _)
                    | SymExpr::Lshr(a, _)
                    | SymExpr::Ashr(a, _) => {
                        tasks.push(Task::Visit(a.as_ref()));
                    }
                    SymExpr::Concat(a, b) => {
                        tasks.push(Task::Sum);
                        tasks.push(Task::Visit(b.as_ref()));
                        tasks.push(Task::Visit(a.as_ref()));
                    }
                    SymExpr::Ite { t, f, .. } => {
                        tasks.push(Task::IteMax);
                        tasks.push(Task::Visit(f.as_ref()));
                        tasks.push(Task::Visit(t.as_ref()));
                    }
                    _ => return None,
                }
            }
            Task::Max => {
                let b = values.pop()?;
                let a = values.pop()?;
                values.push(a.max(b));
            }
            Task::Sum => {
                let b = values.pop()?;
                let a = values.pop()?;
                values.push(a.checked_add(b)?);
            }
            Task::IteMax => {
                let f = values.pop()?;
                let t = values.pop()?;
                values.push(t.max(f));
            }
        }
    }
    values.pop()
}

pub(crate) fn dag_child_at(op: &DagOp, index: u8) -> Option<DagNodeId> {
    match op {
        DagOp::Const { .. } | DagOp::Var { .. } => None,
        DagOp::Add(a, b)
        | DagOp::Sub(a, b)
        | DagOp::Mul(a, b)
        | DagOp::Udiv(a, b)
        | DagOp::Urem(a, b)
        | DagOp::Sdiv(a, b)
        | DagOp::Srem(a, b)
        | DagOp::Smod(a, b)
        | DagOp::And(a, b)
        | DagOp::Or(a, b)
        | DagOp::Xor(a, b)
        | DagOp::Shl(a, b)
        | DagOp::Lshr(a, b)
        | DagOp::Ashr(a, b)
        | DagOp::Eq(a, b)
        | DagOp::Neq(a, b)
        | DagOp::Ult(a, b)
        | DagOp::Ule(a, b)
        | DagOp::Slt(a, b)
        | DagOp::Sle(a, b)
        | DagOp::Sgt(a, b)
        | DagOp::FAdd(a, b)
        | DagOp::FSub(a, b)
        | DagOp::FMul(a, b)
        | DagOp::FDiv(a, b)
        | DagOp::FEq(a, b)
        | DagOp::FNeq(a, b)
        | DagOp::FLt(a, b)
        | DagOp::FLe(a, b)
        | DagOp::Concat(a, b)
        | DagOp::ArraySelect { array: a, index: b } => match index {
            0 => Some(*a),
            1 => Some(*b),
            _ => None,
        },
        DagOp::FNeg(a)
        | DagOp::FAbs(a)
        | DagOp::FSqrt(a)
        | DagOp::FIsNan(a)
        | DagOp::FConvert(a, _)
        | DagOp::FpBitcast(a, _)
        | DagOp::Extract { expr: a, .. } => (index == 0).then_some(*a),
        DagOp::FpEval { mode, a, b, c, .. } => match index {
            0 => Some(*mode),
            1 => Some(*a),
            2 => b.as_ref().copied(),
            3 => c.as_ref().copied(),
            _ => None,
        },
        DagOp::Ite { cond, t, f } => match index {
            0 => Some(*cond),
            1 => Some(*t),
            2 => Some(*f),
            _ => None,
        },
        DagOp::ArrayStore {
            array,
            index: idx,
            value,
        } => match index {
            0 => Some(*array),
            1 => Some(*idx),
            2 => Some(*value),
            _ => None,
        },
    }
}

fn build_sym_from_dag(op: DagOp, mut kids: [Option<Box<SymExpr>>; 4]) -> Option<SymExpr> {
    let take = |kids: &mut [Option<Box<SymExpr>>; 4], index: usize| kids[index].take();
    Some(match op {
        DagOp::Const { val, size } => SymExpr::Const { val, size },
        DagOp::Var { id, name, sort } => SymExpr::Var { id, name, sort },
        DagOp::Add(..) => SymExpr::Add(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Sub(..) => SymExpr::Sub(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Mul(..) => SymExpr::Mul(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Udiv(..) => SymExpr::Udiv(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Urem(..) => SymExpr::Urem(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Sdiv(..) => SymExpr::Sdiv(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Srem(..) => SymExpr::Srem(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Smod(..) => SymExpr::Smod(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::And(..) => SymExpr::And(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Or(..) => SymExpr::Or(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Xor(..) => SymExpr::Xor(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Shl(..) => SymExpr::Shl(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Lshr(..) => SymExpr::Lshr(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Ashr(..) => SymExpr::Ashr(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Eq(..) => SymExpr::Eq(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Neq(..) => SymExpr::Neq(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Ult(..) => SymExpr::Ult(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Ule(..) => SymExpr::Ule(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Slt(..) => SymExpr::Slt(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Sle(..) => SymExpr::Sle(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Sgt(..) => SymExpr::Sgt(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FAdd(..) => SymExpr::FAdd(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FSub(..) => SymExpr::FSub(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FMul(..) => SymExpr::FMul(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FDiv(..) => SymExpr::FDiv(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FNeg(..) => SymExpr::FNeg(take(&mut kids, 0)?),
        DagOp::FAbs(..) => SymExpr::FAbs(take(&mut kids, 0)?),
        DagOp::FSqrt(..) => SymExpr::FSqrt(take(&mut kids, 0)?),
        DagOp::FEq(..) => SymExpr::FEq(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FNeq(..) => SymExpr::FNeq(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FLt(..) => SymExpr::FLt(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FLe(..) => SymExpr::FLe(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FIsNan(..) => SymExpr::FIsNan(take(&mut kids, 0)?),
        DagOp::FConvert(_, conversion) => SymExpr::FConvert {
            expr: take(&mut kids, 0)?,
            conversion,
        },
        DagOp::FpBitcast(_, to_float) => SymExpr::FpBitcast {
            expr: take(&mut kids, 0)?,
            to_float,
        },
        DagOp::FpEval {
            op,
            mode: _,
            a: _,
            b: _,
            c: _,
            flags,
        } => SymExpr::FpEval {
            op,
            mode: take(&mut kids, 0)?,
            a: take(&mut kids, 1)?,
            b: take(&mut kids, 2),
            c: take(&mut kids, 3),
            flags,
        },
        DagOp::Ite { .. } => SymExpr::Ite {
            cond: take(&mut kids, 0)?,
            t: take(&mut kids, 1)?,
            f: take(&mut kids, 2)?,
        },
        DagOp::Extract { lsb, size, .. } => SymExpr::Extract {
            expr: take(&mut kids, 0)?,
            lsb,
            size,
        },
        DagOp::Concat(..) => SymExpr::Concat(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::ArraySelect { .. } => SymExpr::ArraySelect {
            array: take(&mut kids, 0)?,
            index: take(&mut kids, 1)?,
        },
        DagOp::ArrayStore { .. } => SymExpr::ArrayStore {
            array: take(&mut kids, 0)?,
            index: take(&mut kids, 1)?,
            value: take(&mut kids, 2)?,
        },
    })
}

fn dag_bin_op(expr: &SymExpr, a: DagNodeId, b: DagNodeId) -> DagOp {
    match expr {
        SymExpr::Add(..) => DagOp::Add(a, b),
        SymExpr::Sub(..) => DagOp::Sub(a, b),
        SymExpr::Mul(..) => DagOp::Mul(a, b),
        SymExpr::Udiv(..) => DagOp::Udiv(a, b),
        SymExpr::Urem(..) => DagOp::Urem(a, b),
        SymExpr::Sdiv(..) => DagOp::Sdiv(a, b),
        SymExpr::Srem(..) => DagOp::Srem(a, b),
        SymExpr::Smod(..) => DagOp::Smod(a, b),
        SymExpr::And(..) => DagOp::And(a, b),
        SymExpr::Or(..) => DagOp::Or(a, b),
        SymExpr::Xor(..) => DagOp::Xor(a, b),
        SymExpr::Shl(..) => DagOp::Shl(a, b),
        SymExpr::Lshr(..) => DagOp::Lshr(a, b),
        SymExpr::Ashr(..) => DagOp::Ashr(a, b),
        SymExpr::Eq(..) => DagOp::Eq(a, b),
        SymExpr::Neq(..) => DagOp::Neq(a, b),
        SymExpr::Ult(..) => DagOp::Ult(a, b),
        SymExpr::Ule(..) => DagOp::Ule(a, b),
        SymExpr::Slt(..) => DagOp::Slt(a, b),
        SymExpr::Sle(..) => DagOp::Sle(a, b),
        SymExpr::Sgt(..) => DagOp::Sgt(a, b),
        SymExpr::FAdd(..) => DagOp::FAdd(a, b),
        SymExpr::FSub(..) => DagOp::FSub(a, b),
        SymExpr::FMul(..) => DagOp::FMul(a, b),
        SymExpr::FDiv(..) => DagOp::FDiv(a, b),
        SymExpr::FEq(..) => DagOp::FEq(a, b),
        SymExpr::FNeq(..) => DagOp::FNeq(a, b),
        SymExpr::FLt(..) => DagOp::FLt(a, b),
        SymExpr::FLe(..) => DagOp::FLe(a, b),
        _ => unreachable!("only called for binary SymExpr variants"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::SymExpr;
    use crate::cnf::{CnfBuilder, Lit};
    use crate::sat::SatSolver;
    use crate::solver::{SatResult, Solver};

    /// Lower a boolean SymExpr (must yield 1 bit) into SAT and check satisfiability.
    fn check_sat(expr: SymExpr) -> bool {
        let mut aig = AigManager::new();
        let bits = aig.lower_expr(&expr);
        assert_eq!(bits.len(), 1, "Expected a 1-bit boolean expression");
        let out_lit = bits[0];

        let mut cnf = CnfBuilder::new();
        aig.to_cnf(&mut cnf);

        // Assert the output literal is TRUE
        cnf.assert_lit(out_lit);

        let mut sat = SatSolver::new();
        for clause in &cnf.clauses {
            // add_clause returns false when adding an empty (trivially UNSAT) clause
            if !sat.add_clause(clause.0.clone()) {
                return false;
            }
        }
        sat.solve()
    }

    #[test]
    fn test_const_eq_sat() {
        // 5 == 5  => should fold to Const{val:1} => trivially SAT
        let five_a = SymExpr::new_const(5, 8);
        let five_b = SymExpr::new_const(5, 8);
        let eq = SymExpr::new_eq(five_a, five_b);
        // Constant fold should yield Const { val: 1, size: 1 }
        assert_eq!(eq, SymExpr::Const { val: 1, size: 1 });
        assert!(check_sat(eq));
    }

    #[test]
    fn test_const_eq_unsat() {
        // 5 == 6  => should fold to Const{val:0} => trivially UNSAT
        let five = SymExpr::new_const(5, 8);
        let six = SymExpr::new_const(6, 8);
        let eq = SymExpr::new_eq(five, six);
        assert_eq!(eq, SymExpr::Const { val: 0, size: 1 });
        assert!(!check_sat(eq));
    }

    #[test]
    fn test_var_eq_sat() {
        // x == y  =>  SAT (assign x = y = 0)
        let x = SymExpr::new_var("x", 8);
        let y = SymExpr::new_var("y", 8);
        assert!(check_sat(SymExpr::new_eq(x, y)));
    }

    #[test]
    fn test_add_eq_sat() {
        // x + 5 == 10  =>  SAT (x = 5)
        let x = SymExpr::new_var("x", 8);
        let five = SymExpr::new_const(5, 8);
        let ten = SymExpr::new_const(10, 8);
        let eq = SymExpr::new_eq(SymExpr::new_add(x, five), ten);
        assert!(check_sat(eq));
    }

    #[test]
    fn test_sub_eq_sat() {
        // x - 3 == 7  =>  SAT (x = 10)
        let x = SymExpr::new_var("x", 8);
        let three = SymExpr::new_const(3, 8);
        let seven = SymExpr::new_const(7, 8);
        let eq = SymExpr::new_eq(SymExpr::new_sub(x, three), seven);
        assert!(check_sat(eq));
    }

    #[test]
    fn test_add_const_unsat() {
        // 5 + 5 == 6  =>  constant-folds to 10 == 6 => Const{val:0} => UNSAT
        let five_a = SymExpr::new_const(5, 8);
        let five_b = SymExpr::new_const(5, 8);
        let six = SymExpr::new_const(6, 8);
        let sum = SymExpr::new_add(five_a, five_b);
        let eq = SymExpr::new_eq(sum, six);
        assert!(!check_sat(eq));
    }

    #[test]
    fn test_neq_sat() {
        // x != y  =>  SAT (assign x=0, y=1)
        let x = SymExpr::new_var("x", 8);
        let y = SymExpr::new_var("y", 8);
        assert!(check_sat(SymExpr::new_neq(x, y)));
    }

    #[test]
    fn test_ult_sat() {
        // x < 10 (unsigned)  => SAT (x = 0..9)
        let x = SymExpr::new_var("x", 8);
        let ten = SymExpr::new_const(10, 8);
        assert!(check_sat(SymExpr::Ult(Box::new(x), Box::new(ten))));
    }

    #[test]
    fn test_ult_unsat() {
        // 10 < 10 => UNSAT (constant fold: false)
        let ten_a = SymExpr::new_const(10, 8);
        let ten_b = SymExpr::new_const(10, 8);
        let ult = SymExpr::new_ult(ten_a, ten_b);
        assert_eq!(ult, SymExpr::Const { val: 0, size: 1 });
        assert!(!check_sat(ult));
    }

    #[test]
    fn test_float_fneg_bitblast_width() {
        // FNeg of f32-sorted var → 32 IEEE bits (sign flip is structural).
        let x = SymExpr::new_float_var("fx", 32);
        let neg = SymExpr::FNeg(Box::new(x));
        let mut aig = AigManager::new();
        let bits = aig.lower_expr(&neg);
        assert_eq!(bits.len(), 32, "f32 FNeg must bit-blast to 32 bits");
    }

    #[test]
    fn test_float_fisnan_concrete_unsat() {
        // 1.0 is not NaN → FIsNan folds or bit-blasts to false → UNSAT when asserted.
        let one = SymExpr::Const {
            val: 1.0f32.to_bits() as u64,
            size: 32,
        };
        // Avoid constant-folder path by going through Var + free FIsNan on concrete via fold:
        let folded = SymExpr::new_fisnan(one.clone());
        // new_fisnan on concrete folds: 1.0 is not nan → Const 0
        assert_eq!(folded, SymExpr::Const { val: 0, size: 1 });
        assert!(!check_sat(folded));
    }

    #[test]
    fn symbolic_float_equality_is_satisfiable() {
        let x = SymExpr::new_float_var("a", 32);
        let y = SymExpr::new_float_var("b", 32);
        let eq = SymExpr::FEq(Box::new(x), Box::new(y));
        let mut solver = Solver::new();
        solver.assert(eq);
        assert_eq!(solver.check_sat().expect("check_sat"), SatResult::Sat);
    }

    #[test]
    fn test_float_flt_bitblast_is_bool() {
        // Symbolic float comparisons have a one-bit result.
        let x = SymExpr::new_float_var("p", 32);
        let y = SymExpr::new_float_var("q", 32);
        let lt = SymExpr::FLt(Box::new(x), Box::new(y));
        let mut aig = AigManager::new();
        let bits = aig.lower_expr(&lt);
        assert_eq!(bits.len(), 1);
        // Concrete fold path: 1.0 < 2.0
        let one = SymExpr::Const {
            val: 1.0f32.to_bits() as u64,
            size: 32,
        };
        let two = SymExpr::Const {
            val: 2.0f32.to_bits() as u64,
            size: 32,
        };
        let folded = SymExpr::new_flt(one, two);
        assert_eq!(folded, SymExpr::Const { val: 1, size: 1 });
        assert!(check_sat(folded));
    }

    #[test]
    fn unsupported_float_arithmetic_width_is_unknown() {
        let a = SymExpr::new_float_var("fa", 24);
        let b = SymExpr::new_float_var("fb", 24);
        let sum = SymExpr::FAdd(Box::new(a), Box::new(b));
        let differs_from_zero = SymExpr::Neq(Box::new(sum), Box::new(SymExpr::new_const(0, 24)));
        let mut solver = Solver::new();
        solver.assert(differs_from_zero);
        assert_eq!(solver.check_sat().expect("check_sat"), SatResult::Unknown);
    }

    #[test]
    fn test_eq_var_const_sat() {
        let x = SymExpr::new_var("cx", 8);
        let five = SymExpr::new_const(5, 8);
        assert!(check_sat(SymExpr::new_eq(x, five)), "x==5 must be SAT");
    }

    #[test]
    fn test_eq_and_neq_same_const_unsat() {
        // Structural: And(eq, eq.not()) collapses to FALSE in AIG.
        let x = SymExpr::new_var("cx2", 8);
        let five = SymExpr::new_const(5, 8);
        let eq = SymExpr::new_eq(x.clone(), five.clone());
        let ne = SymExpr::new_neq(x, five);
        let both = SymExpr::And(Box::new(eq), Box::new(ne));
        assert!(!check_sat(both), "Eq ∧ Neq same const must be UNSAT");
    }

    #[test]
    fn test_eq_var_two_consts_contradiction() {
        // Watch-list BCP (MiniSat polarity) must force bit conflicts across eqs.
        let x = SymExpr::new_var("cx3", 8);
        let five = SymExpr::new_const(5, 8);
        let six = SymExpr::new_const(6, 8);
        let both = SymExpr::And(
            Box::new(SymExpr::new_eq(x.clone(), five)),
            Box::new(SymExpr::new_eq(x, six)),
        );
        assert!(!check_sat(both), "x==5 ∧ x==6 must be UNSAT");
    }

    #[test]
    fn test_slt_signed_wrap() {
        // -1 <_s 0: i8(-1) = 0xFF, i8(0) = 0x00 => -1 < 0 signed => SAT
        let neg_one = SymExpr::new_const(0xFF, 8);
        let zero = SymExpr::new_const(0, 8);
        assert!(check_sat(SymExpr::new_slt(neg_one, zero)));
    }

    #[test]
    fn test_extract_sat() {
        // Extract bits [7:4] of x, assert they equal 0xA
        let x = SymExpr::new_var("x", 8);
        let hi_nibble = SymExpr::Extract {
            expr: Box::new(x),
            lsb: 4,
            size: 4,
        };
        let target = SymExpr::new_const(0xA, 4);
        assert!(check_sat(SymExpr::new_eq(hi_nibble, target)));
    }

    #[test]
    fn test_lshr_sat() {
        // (x >> 1) == 5  => x must be 10 or 11 => SAT
        let x = SymExpr::new_var("x", 8);
        let shift = SymExpr::new_const(1, 8);
        let five = SymExpr::new_const(5, 8);
        let shifted = SymExpr::Lshr(Box::new(x), Box::new(shift));
        assert!(check_sat(SymExpr::new_eq(shifted, five)));
    }

    fn bx(e: SymExpr) -> Box<SymExpr> {
        Box::new(e)
    }

    fn var_id(e: &SymExpr) -> SymNodeId {
        match e {
            SymExpr::Var { id, .. } => *id,
            other => panic!("not a variable: {other:?}"),
        }
    }

    /// What the affine pilot extracts at the root of `expr`, read before any
    /// lowering: the raw constructors, not `SymExpr::new_*`, which would fold.
    fn extract(expr: &SymExpr) -> Option<ExtractedAffine> {
        let mut aig = AigManager::new();
        let root = aig
            .intern_expr_iterative_mode(expr, &mut HashMap::new(), false)
            .expect("within the default budget");
        aig.try_extract_modular_affine(root)
    }

    /// `(x_1 + x_2 + ... + x_n)` over `n` variables, or over one if `same`.
    fn chain(width: u32, n: usize, same: bool) -> SymExpr {
        let x = SymExpr::new_var("x", width);
        let mut sum = x.clone();
        for _ in 1..n {
            let next = if same {
                x.clone()
            } else {
                SymExpr::new_var("x", width)
            };
            sum = SymExpr::Add(bx(sum), bx(next));
        }
        sum
    }

    /// The cap is the largest node count whose literals all fit: the last
    /// node's index (one past the count, index 0 is the constant) shifted
    /// left with its sign bit set stays below `u32::MAX`, and a cap two nodes
    /// higher would not. Lowering never gets near it in a test, so the
    /// arithmetic is checked here.
    #[test]
    fn the_aig_node_cap_is_the_largest_addressable_count() {
        let literal = |count: usize| ((count as u64 + 1) << 1) | 1;
        assert!(literal(MAX_ADDRESSABLE_AIG_NODES) < u64::from(u32::MAX));
        assert!(literal(MAX_ADDRESSABLE_AIG_NODES + 2) > u64::from(u32::MAX));
    }

    #[test]
    fn local_and_rewrites_reuse_existing_literals() {
        let mut aig = AigManager::new();
        let x = aig.add_var(1, 1)[0];
        let y = aig.add_var(2, 1)[0];
        for a in [x, x.not()] {
            for b in [y, y.not()] {
                let inner = aig.add_and(a, b);
                let other = aig.add_and(a, b.not());
                let before = aig.node_count();
                assert_eq!(aig.add_and(a, inner), inner);
                assert_eq!(aig.add_and(inner, a), inner);
                assert_eq!(aig.add_and(a.not(), inner), AigLit::FALSE);
                assert_eq!(aig.add_and(a, inner.not()), other);
                assert_eq!(aig.add_and(a.not(), inner.not()), a.not());
                assert_eq!(aig.node_count(), before);
            }
        }
    }

    #[test]
    fn local_and_rewrites_preserve_published_cnf_and_models() {
        let mut aig = AigManager::new();
        let x = aig.add_var(1, 1)[0];
        let y = aig.add_var(2, 1)[0];
        let inner = aig.add_and(x, y);
        let mut cnf = CnfBuilder::new();
        aig.to_cnf(&mut cnf);
        let x_cnf = cnf.get_cnf_lit(x);
        let y_cnf = cnf.get_cnf_lit(y);
        let mut sat = SatSolver::new();
        for clause in cnf.clauses.drain(..) {
            assert!(sat.add_clause(clause.0));
        }
        assert!(sat.solve_with_assumptions(None, &[x_cnf, y_cnf.not()]));

        let old_nodes = aig.nodes.clone();
        let restricted = aig.add_and(x, inner.not());
        assert_eq!(&aig.nodes[..old_nodes.len()], old_nodes.as_slice());
        assert_eq!(aig.node_count(), old_nodes.len() + 1);
        assert_eq!(aig.lowering_stats().aig_local_rewrites, 1);
        aig.to_cnf(&mut cnf);
        let restricted_cnf = cnf.get_cnf_lit(restricted);
        assert_eq!(cnf.clauses.len(), 3);
        for clause in cnf.clauses.drain(..) {
            assert!(sat.add_clause(clause.0));
        }
        for xv in [false, true] {
            for yv in [false, true] {
                let x_assumption = if xv { x_cnf } else { x_cnf.not() };
                let y_assumption = if yv { y_cnf } else { y_cnf.not() };
                let expected = xv && !yv;
                let result = if expected {
                    restricted_cnf
                } else {
                    restricted_cnf.not()
                };
                assert!(sat.solve_with_assumptions(None, &[x_assumption, y_assumption, result]));
                assert!(
                    !sat.solve_with_assumptions(None, &[x_assumption, y_assumption, result.not()])
                );
            }
        }
    }

    fn with_sign(lit: AigLit, inverted: bool) -> AigLit {
        if inverted {
            lit.not()
        } else {
            lit
        }
    }

    /// `x ^ y` and `x ? y : z` over fresh variables, already encoded to CNF.
    fn encoded_xor_and_mux() -> (AigManager, CnfBuilder, [AigLit; 3], [AigLit; 2]) {
        let mut aig = AigManager::new();
        let [x, y, z] = [1, 2, 3].map(|id| aig.add_var(id, 1)[0]);
        let outputs = [aig.add_xor(x, y), aig.add_ite(x, y, z)];
        let mut cnf = CnfBuilder::new();
        aig.to_cnf(&mut cnf);
        (aig, cnf, [x, y, z], outputs)
    }

    #[test]
    fn phase_strash_reuses_complemented_xor_and_mux_after_cnf() {
        let (mut aig, mut cnf, [x, y, z], [xor, mux]) = encoded_xor_and_mux();
        let old_nodes = aig.nodes.clone();
        let old_clauses = cnf.clauses.len();
        for (a_inverted, b_inverted) in [(false, false), (false, true), (true, false), (true, true)]
        {
            let (a, b) = (with_sign(x, a_inverted), with_sign(y, b_inverted));
            let expected = with_sign(xor, a_inverted ^ b_inverted);
            assert_eq!(aig.add_xor(a, b), expected);
            assert_eq!(aig.add_xor(b, a), expected);
        }
        for (condition, t, e) in [(x, y, z), (x.not(), z, y)] {
            assert_eq!(aig.add_ite(condition, t, e), mux);
            assert_eq!(aig.add_ite(condition, t.not(), e.not()), mux.not());
        }
        assert_eq!(aig.nodes, old_nodes);
        aig.to_cnf(&mut cnf);
        assert_eq!(cnf.clauses.len(), old_clauses);
    }

    /// Node numbers become SAT variable numbers, and the search breaks ties
    /// by them, so normalization may share gates but must not renumber them.
    #[test]
    fn a_mux_creates_its_arms_in_the_callers_order() {
        for case in 0u8..8 {
            let [c_inverted, t_inverted, e_inverted] = [0, 1, 2].map(|bit| case & (1 << bit) != 0);
            let mut aig = AigManager::new();
            let [c, t, e] = [1, 2, 3].map(|id| aig.add_var(id, 1)[0]);
            let c = with_sign(c, c_inverted);
            aig.add_ite(c, with_sign(t, t_inverted), with_sign(e, e_inverted));
            let guards: Vec<_> = aig.nodes[3..5]
                .iter()
                .map(|node| match *node {
                    AigNode::And(guard, arm) => (guard, arm.index()),
                    AigNode::Var(_) => panic!("{case}: an arm is not a gate"),
                })
                .collect();
            assert_eq!(guards, [(c, t.index()), (c.not(), e.index())], "{case}");
        }
    }

    #[test]
    fn phase_strash_shares_every_spelling_of_a_mux() {
        for case in 0u8..4 {
            let [t_inverted, e_inverted] = [0, 1].map(|bit| case & (1 << bit) != 0);
            let mut aig = AigManager::new();
            let [c, t, e] = [1, 2, 3].map(|id| aig.add_var(id, 1)[0]);
            let (t, e) = (with_sign(t, t_inverted), with_sign(e, e_inverted));
            let mux = aig.add_ite(c, t, e);
            let nodes = aig.node_count();
            assert_eq!(aig.add_ite(c.not(), e, t), mux, "{case}");
            assert_eq!(aig.add_ite(c, t.not(), e.not()), mux.not(), "{case}");
            assert_eq!(aig.add_ite(c.not(), e.not(), t.not()), mux.not(), "{case}");
            assert_eq!(aig.node_count(), nodes, "{case}");
        }
    }

    #[test]
    fn phase_strash_cnf_matches_the_xor_and_mux_truth_tables() {
        let (_, mut cnf, inputs, outputs) = encoded_xor_and_mux();
        let inputs = inputs.map(|lit| cnf.get_cnf_lit(lit));
        let [xor, mux] = outputs.map(|lit| cnf.get_cnf_lit(lit));
        let mut sat = SatSolver::new();
        for clause in cnf.clauses.drain(..) {
            assert!(sat.add_clause(clause.0));
        }
        for assignment in 0u8..8 {
            let values = [0, 1, 2].map(|bit| assignment & (1 << bit) != 0);
            let [a, b, c] = values;
            let mut fixes = |output: Lit, value: bool| {
                let correct = if value { output } else { output.not() };
                let mut probe: Vec<_> = inputs
                    .into_iter()
                    .zip(values)
                    .map(|(lit, value)| if value { lit } else { lit.not() })
                    .collect();
                probe.push(correct);
                let possible = sat.solve_with_assumptions(None, &probe);
                probe[inputs.len()] = correct.not();
                possible && !sat.solve_with_assumptions(None, &probe)
            };
            assert!(fixes(xor, a ^ b), "xor {values:?}");
            assert!(fixes(mux, if a { b } else { c }), "mux {values:?}");
        }
    }

    #[test]
    fn phase_strash_handles_constants_and_identical_inputs() {
        let mut aig = AigManager::new();
        let x = aig.add_var(1, 1)[0];
        let y = aig.add_var(2, 1)[0];
        let before = aig.node_count();
        for a in [x, x.not(), AigLit::FALSE, AigLit::TRUE] {
            assert_eq!(aig.add_xor(a, AigLit::FALSE), a);
            assert_eq!(aig.add_xor(a, AigLit::TRUE), a.not());
            assert_eq!(aig.add_xor(a, a), AigLit::FALSE);
            assert_eq!(aig.add_xor(a, a.not()), AigLit::TRUE);
            assert_eq!(aig.add_ite(AigLit::TRUE, a, y), a);
            assert_eq!(aig.add_ite(AigLit::FALSE, y, a), a);
            assert_eq!(aig.add_ite(y, a, a), a);
        }
        assert_eq!(aig.node_count(), before);
    }

    #[test]
    fn phase_strash_constant_mux_arms_need_at_most_one_gate() {
        // Each bit of `case` picks one of the four independent choices.
        for case in 0u8..16 {
            let [data_inverted, select_inverted, constant_true, constant_then] =
                [0, 1, 2, 3].map(|bit| case & (1 << bit) != 0);
            let mut aig = AigManager::new();
            let c = with_sign(aig.add_var(1, 1)[0], select_inverted);
            let d = with_sign(aig.add_var(2, 1)[0], data_inverted);
            let constant = with_sign(AigLit::FALSE, constant_true);
            let (t, e) = if constant_then {
                (constant, d)
            } else {
                (d, constant)
            };
            let before = aig.node_count();
            let out = aig.add_ite(c, t, e);
            assert_eq!(aig.node_count(), before + 1);
            assert_eq!(aig.add_ite(c, t.not(), e.not()), out.not());
            assert_eq!(aig.add_ite(c.not(), e, t), out);
            assert_eq!(aig.node_count(), before + 1);
        }
    }

    #[test]
    fn the_affine_pilot_keeps_at_most_max_affine_terms_terms() {
        for (n, fits) in [(MAX_AFFINE_TERMS, true), (MAX_AFFINE_TERMS + 1, false)] {
            // `+ 0` makes the sum simplified, so only the cap can decline it.
            let expr = SymExpr::Add(bx(chain(8, n, false)), bx(SymExpr::new_const(0, 8)));
            match extract(&expr) {
                Some(ExtractedAffine::Term { form, .. }) if fits => assert_eq!(form.terms.len(), n),
                None if !fits => {}
                other => panic!("{n} terms: {other:?}"),
            }
        }
    }

    #[test]
    fn the_affine_pilot_inspects_at_most_max_affine_ops_nodes() {
        // `chain * 1` pops the product and the chain's `2n - 1` nodes: `2n`.
        for (n, fits) in [(MAX_AFFINE_OPS / 2, true), (MAX_AFFINE_OPS / 2 + 1, false)] {
            let expr = SymExpr::Mul(bx(chain(8, n, true)), bx(SymExpr::new_const(1, 8)));
            match extract(&expr) {
                Some(ExtractedAffine::Term { form, .. }) if fits => {
                    assert_eq!(form.terms.values().copied().collect::<Vec<_>>(), [n as u64]);
                }
                None if !fits => {}
                other => panic!("{} operations: {other:?}", 2 * n),
            }
        }
    }

    #[test]
    fn the_affine_pilot_walks_at_most_max_affine_ops_cancelled_nodes() {
        // `chain * 0 + y` cancels the whole chain, whose distinct nodes the
        // pilot walks for variables: `2n - 1` of them, or `2n - 2` when the
        // last summand repeats the first.
        let y = SymExpr::new_var("y", 8);
        let cancelled = |sum: SymExpr| {
            SymExpr::Add(
                bx(SymExpr::Mul(bx(sum), bx(SymExpr::new_const(0, 8)))),
                bx(y.clone()),
            )
        };
        let n = MAX_AFFINE_OPS / 2 + 1;
        let x = SymExpr::new_var("x", 8);
        let mut at_cap = x.clone();
        for _ in 1..n - 1 {
            at_cap = SymExpr::Add(bx(at_cap), bx(SymExpr::new_var("x", 8)));
        }
        at_cap = SymExpr::Add(bx(at_cap), bx(x));
        match extract(&cancelled(at_cap)) {
            Some(ExtractedAffine::Term { cancelled_vars, .. }) => {
                assert_eq!(cancelled_vars.len(), n - 1, "each distinct summand once");
            }
            other => panic!("{} cancelled nodes: {other:?}", MAX_AFFINE_OPS),
        }
        assert!(
            extract(&cancelled(chain(8, n, false))).is_none(),
            "{} cancelled nodes",
            MAX_AFFINE_OPS + 1
        );
    }

    #[test]
    fn the_affine_pilot_keeps_the_sorts_of_the_variables_it_cancels() {
        let (x, y, z) = (
            SymExpr::new_var("x", 8),
            SymExpr::new_var("y", 8),
            SymExpr::new_var("z", 8),
        );
        let ids = |vars: Vec<(SymNodeId, Sort)>| {
            let mut ids: Vec<_> = vars
                .into_iter()
                .map(|(id, sort)| {
                    assert_eq!(sort, Sort::BitVector(8));
                    id
                })
                .collect();
            ids.sort_unstable();
            ids
        };
        let cases = [
            // `x - x + y`: a term whose coefficients sum to zero.
            (
                SymExpr::Add(
                    bx(SymExpr::Sub(bx(x.clone()), bx(x.clone()))),
                    bx(y.clone()),
                ),
                vec![var_id(&x)],
            ),
            // `(x - y) * 0 + z`: a subtree scaled by zero, walked through.
            (
                SymExpr::Add(
                    bx(SymExpr::Mul(
                        bx(SymExpr::Sub(bx(x.clone()), bx(y.clone()))),
                        bx(SymExpr::new_const(0, 8)),
                    )),
                    bx(z.clone()),
                ),
                vec![var_id(&x), var_id(&y)],
            ),
            // `(x * 3 + 5) * 0 + z`: products and constants hold no variable.
            (
                SymExpr::Add(
                    bx(SymExpr::Mul(
                        bx(SymExpr::Add(
                            bx(SymExpr::Mul(bx(x.clone()), bx(SymExpr::new_const(3, 8)))),
                            bx(SymExpr::new_const(5, 8)),
                        )),
                        bx(SymExpr::new_const(0, 8)),
                    )),
                    bx(z.clone()),
                ),
                vec![var_id(&x)],
            ),
        ];
        for (expr, mut want) in cases {
            want.sort_unstable();
            match extract(&expr) {
                Some(ExtractedAffine::Term { cancelled_vars, .. }) => {
                    assert_eq!(ids(cancelled_vars), want, "{expr:?}");
                }
                other => panic!("{expr:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn known_bit_substitution_forces_cached_constant_bits() {
        let x = SymExpr::new_var("kb_sub_x", 8);
        let expr = SymExpr::And(Box::new(x), Box::new(SymExpr::new_const(0x0f, 8)));
        let mut aig = AigManager::new();
        let root = aig.intern_simplified_root(&expr).unwrap();
        let known = aig.expr_dag.known_bits(root).unwrap();
        assert!(known.known_zero().bit(4) && known.known_zero().bit(7));
        let unknown = aig.allocate_raw_var().unwrap();
        let mut bits = vec![unknown; 8];
        let before = aig.node_count();
        aig.apply_adaptive_known_bits(root, &mut bits);
        for (index, &bit) in bits.iter().enumerate().take(4) {
            assert_eq!(bit, unknown, "unknown low bit {index} changed");
        }
        for &bit in &bits[4..] {
            assert_eq!(bit, AigLit::FALSE);
        }
        assert_eq!(aig.lowering_stats().known_bit_substitutions, 4);
        assert_eq!(aig.node_count(), before);

        aig.adaptive_lowering_enabled = false;
        let mut untouched = vec![unknown; 8];
        aig.apply_adaptive_known_bits(root, &mut untouched);
        assert!(untouched.iter().all(|&bit| bit == unknown));
    }

    #[test]
    fn missing_demanded_bit_records_unsupported_instead_of_failing_open() {
        let mut aig = AigManager::new();
        let bit = aig.demanded_bit(&[None], 0);
        assert_eq!(bit, AigLit::FALSE);
        assert!(
            aig.unsupported()
                .iter()
                .any(|message| message.contains("unmaterialized bit")),
            "missing demanded bit must become an unsupported note: {:?}",
            aig.unsupported()
        );
    }

    #[test]
    fn partial_cache_is_distinct_from_full_and_completes_on_later_demand() {
        let x = SymExpr::new_var("dpc_x", 8);
        let y = SymExpr::new_var("dpc_y", 8);
        let sum = SymExpr::Add(bx(x.clone()), bx(y.clone()));
        let low = SymExpr::Extract {
            expr: bx(sum.clone()),
            lsb: 0,
            size: 4,
        };
        let high = SymExpr::Extract {
            expr: bx(sum.clone()),
            lsb: 4,
            size: 4,
        };
        let mut aig = AigManager::new();
        let sum_id = aig.intern_simplified_root(&sum).unwrap();
        assert_eq!(aig.lower_expr(&low).len(), 4);
        let partial = aig.dag_partial.get(&sum_id).expect("partial Add entry");
        assert_eq!(partial.bits.len(), 8);
        assert!(partial.bits[..4].iter().all(Option::is_some));
        assert!(partial.bits[4..].iter().all(Option::is_none));
        assert!(!aig.dag_lowered.contains_key(&sum_id));
        assert!(aig.lowering_stats().partial_lowerings > 0);
        assert!(aig.lowering_stats().omitted_output_bits > 0);

        assert_eq!(aig.lower_expr(&high).len(), 4);
        assert!(!aig.dag_partial.contains_key(&sum_id));
        let full = aig.dag_lowered.get(&sum_id).expect("completed Add entry");
        assert_eq!(full.bits.len(), 8);
    }

    /// The pilot replaces a circuit only when the form is smaller than the
    /// expression: something cancelled, folded or was scaled by a constant.
    #[test]
    fn the_affine_pilot_marks_exactly_the_forms_it_simplified() {
        let (x, y) = (SymExpr::new_var("x", 8), SymExpr::new_var("y", 8));
        let c = |v: u64| SymExpr::new_const(v, 8);
        let add = |a: SymExpr, b: SymExpr| SymExpr::Add(bx(a), bx(b));
        let cases = [
            ("x + y", add(x.clone(), y.clone()), false),
            ("x + 1", add(x.clone(), c(1)), false),
            ("x - y", SymExpr::Sub(bx(x.clone()), bx(y.clone())), false),
            ("(x + 1) + y", add(add(x.clone(), c(1)), y.clone()), false),
            ("x + 0", add(x.clone(), c(0)), true),
            ("(x + 1) + 2", add(add(x.clone(), c(1)), c(2)), true),
            ("x * 3", SymExpr::Mul(bx(x.clone()), bx(c(3))), true),
            ("3 * x", SymExpr::Mul(bx(c(3)), bx(x.clone())), true),
            ("x + x", add(x.clone(), x.clone()), true),
            (
                "(x + y) - y",
                SymExpr::Sub(bx(add(x.clone(), y.clone())), bx(y.clone())),
                true,
            ),
            ("x - x", SymExpr::Sub(bx(x.clone()), bx(x.clone())), true),
        ];
        for (what, expr, want) in cases {
            match extract(&expr) {
                Some(ExtractedAffine::Term { simplified, .. }) => {
                    assert_eq!(simplified, want, "{what}")
                }
                other => panic!("{what}: {other:?}"),
            }
        }
        // No term and no variable: a constant, whatever the flags say.
        assert!(matches!(
            extract(&add(c(1), c(2))),
            Some(ExtractedAffine::Constant(3))
        ));
        // A product of two terms is not affine.
        assert!(extract(&SymExpr::Mul(bx(x.clone()), bx(y))).is_none());
    }
}
