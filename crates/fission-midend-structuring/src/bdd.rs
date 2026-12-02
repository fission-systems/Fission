//! Reduced ordered binary decision diagrams for guards and reaching
//! conditions (research prototype, #1438).
//!
//! # What this is
//!
//! [`crate::boolean`] decides what a guard means by tabulating it over every
//! assignment of its atoms: `2^n` bits, capped at twelve atoms, "don't know"
//! beyond. [`crate::reaching_conditions`] builds each node's condition as an
//! unshared expression tree, which doubles at every join the syntactic fold
//! does not recognise.
//!
//! A reduced ordered BDD is one canonical graph per boolean function for a
//! fixed variable order. Equal functions are the same node, so tautology,
//! contradiction, equivalence and complement are comparisons of two integers,
//! and the size is that of the function's diagram rather than of the formula
//! that produced it.
//!
//! This module is that representation and nothing more:
//!
//! * [`Bdd`]: the node store, with `ite` and the connectives built on it;
//! * [`GuardBdds`]: guards as `PreHirExpr` in, the queries of
//!   [`crate::boolean`] out, with the same notion of atom;
//! * [`compute_reaching_bdds`]: the reaching-condition recurrence over BDDs.
//!
//! It **emits nothing**. No structuring path calls it, and it does not turn a
//! diagram back into a guard expression.
//!
//! # What it deliberately does not do
//!
//! Turning a simplified function back into an emitted guard is where the
//! hazard is: a guard variable is only assigned on the paths that reach its
//! decision, so a formula that is equivalent on paper can read one that was
//! never set. The issue's region factoring (RPST) and its initialization-safe
//! don't-care simplification are about exactly that, and neither is here.
//! The queries below answer questions about functions; they do not license a
//! rewrite.
//!
//! # Bounded, and fail-closed
//!
//! A BDD can still be exponential for an unlucky order. The store has a node
//! limit; every operation that would exceed it returns
//! [`BddError::NodeLimit`], and a caller must treat that as "don't know",
//! never as an answer.
//!
//! # Order
//!
//! Variables are ordered by index, lowest nearest the root. [`GuardBdds`]
//! numbers atoms in first-seen order, and [`compute_reaching_bdds`] visits
//! nodes topologically, so a decision's guard is numbered before the guards
//! of anything it dominates.

use crate::HashMap;
use crate::reaching_conditions::{NodeId, ReachingError, topological_order};
use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirUnaryOp};

#[cfg(test)]
mod tests;

/// A boolean function in a [`Bdd`] store. Two references from the same store
/// are equal exactly when the functions are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BddRef(u32);

impl BddRef {
    /// The constant false function.
    pub const FALSE: Self = Self(0);
    /// The constant true function.
    pub const TRUE: Self = Self(1);

    pub fn is_true(self) -> bool {
        self == Self::TRUE
    }

    pub fn is_false(self) -> bool {
        self == Self::FALSE
    }
}

/// Why a BDD operation did not produce a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BddError {
    /// The store, or its table of remembered results, reached its limit.
    /// Not an answer about the function.
    NodeLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Node {
    var: u32,
    low: BddRef,
    high: BddRef,
}

/// A store of reduced ordered BDD nodes over variables `0, 1, 2, ...`.
#[derive(Debug, Clone)]
pub struct Bdd {
    /// Index 0 and 1 are the terminals; their fields are never read.
    nodes: Vec<Node>,
    unique: HashMap<Node, BddRef>,
    ite_cache: HashMap<(BddRef, BddRef, BddRef), BddRef>,
    node_limit: usize,
}

const TERMINAL_VAR: u32 = u32::MAX;

impl Bdd {
    /// Remembered `ite` results allowed per node of the limit.
    const MEMO_PER_NODE: usize = 16;

    /// An empty store that refuses to grow beyond `node_limit` nodes.
    pub fn new(node_limit: usize) -> Self {
        let terminal = Node {
            var: TERMINAL_VAR,
            low: BddRef::FALSE,
            high: BddRef::FALSE,
        };
        Self {
            nodes: vec![terminal, terminal],
            unique: HashMap::default(),
            ite_cache: HashMap::default(),
            node_limit: node_limit.max(2),
        }
    }

    /// Nodes allocated so far, terminals included.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    fn var_of(&self, f: BddRef) -> u32 {
        self.nodes[f.0 as usize].var
    }

    /// The node for `if var then high else low`, reduced and shared.
    fn make(&mut self, var: u32, low: BddRef, high: BddRef) -> Result<BddRef, BddError> {
        if low == high {
            return Ok(low);
        }
        let node = Node { var, low, high };
        if let Some(&existing) = self.unique.get(&node) {
            return Ok(existing);
        }
        if self.nodes.len() >= self.node_limit {
            return Err(BddError::NodeLimit);
        }
        let id = BddRef(self.nodes.len() as u32);
        self.nodes.push(node);
        self.unique.insert(node, id);
        Ok(id)
    }

    /// The function that is true exactly when variable `index` is.
    pub fn var(&mut self, index: u32) -> Result<BddRef, BddError> {
        self.make(index, BddRef::FALSE, BddRef::TRUE)
    }

    /// `f` with its top variable fixed, if `var` is that variable.
    fn cofactors(&self, f: BddRef, var: u32) -> (BddRef, BddRef) {
        let node = self.nodes[f.0 as usize];
        if node.var == var {
            (node.low, node.high)
        } else {
            (f, f)
        }
    }

    /// `if f then g else h`. Every connective is this.
    pub fn ite(&mut self, f: BddRef, g: BddRef, h: BddRef) -> Result<BddRef, BddError> {
        if f.is_true() {
            return Ok(g);
        }
        if f.is_false() {
            return Ok(h);
        }
        if g == h {
            return Ok(g);
        }
        if g.is_true() && h.is_false() {
            return Ok(f);
        }
        if let Some(&cached) = self.ite_cache.get(&(f, g, h)) {
            return Ok(cached);
        }
        // Terminals carry the largest variable index, so the minimum is the
        // topmost variable among the three.
        let var = self.var_of(f).min(self.var_of(g)).min(self.var_of(h));
        let (f0, f1) = self.cofactors(f, var);
        let (g0, g1) = self.cofactors(g, var);
        let (h0, h1) = self.cofactors(h, var);
        let low = self.ite(f0, g0, h0)?;
        let high = self.ite(f1, g1, h1)?;
        let result = self.make(var, low, high)?;
        // The memo table is work done, and work is bounded like nodes are.
        if self.ite_cache.len() >= self.node_limit.saturating_mul(Self::MEMO_PER_NODE) {
            return Err(BddError::NodeLimit);
        }
        self.ite_cache.insert((f, g, h), result);
        Ok(result)
    }

    pub fn not(&mut self, f: BddRef) -> Result<BddRef, BddError> {
        self.ite(f, BddRef::FALSE, BddRef::TRUE)
    }

    pub fn and(&mut self, f: BddRef, g: BddRef) -> Result<BddRef, BddError> {
        self.ite(f, g, BddRef::FALSE)
    }

    pub fn or(&mut self, f: BddRef, g: BddRef) -> Result<BddRef, BddError> {
        self.ite(f, BddRef::TRUE, g)
    }

    /// Whether `f` holding forces `g` to hold.
    pub fn implies(&mut self, f: BddRef, g: BddRef) -> Result<bool, BddError> {
        let not_g = self.not(g)?;
        Ok(self.and(f, not_g)?.is_false())
    }

    /// The value of `f` when variable `i` has the value `assignment(i)`.
    pub fn eval(&self, mut f: BddRef, assignment: impl Fn(u32) -> bool) -> bool {
        loop {
            if f.is_true() {
                return true;
            }
            if f.is_false() {
                return false;
            }
            let node = self.nodes[f.0 as usize];
            f = if assignment(node.var) {
                node.high
            } else {
                node.low
            };
        }
    }

    /// Number of distinct nodes in the diagram of `f`, terminals excluded.
    pub fn size_of(&self, f: BddRef) -> usize {
        let mut seen = crate::HashSet::default();
        let mut stack = vec![f];
        while let Some(current) = stack.pop() {
            if current.0 < 2 || !seen.insert(current) {
                continue;
            }
            let node = self.nodes[current.0 as usize];
            stack.push(node.low);
            stack.push(node.high);
        }
        seen.len()
    }
}

/// Guards as BDDs, with the atom rules of [`crate::boolean`]: an atom is any
/// subexpression that is not `AND`, `OR`, `NOT` or a constant, two atoms are
/// the same when structurally equal, and a constant is true when non-zero.
#[derive(Debug, Clone)]
pub struct GuardBdds {
    bdd: Bdd,
    /// Atom `i` is variable `i`.
    atoms: Vec<PreHirExpr>,
}

impl GuardBdds {
    pub fn new(node_limit: usize) -> Self {
        Self {
            bdd: Bdd::new(node_limit),
            atoms: Vec::new(),
        }
    }

    pub fn bdd(&self) -> &Bdd {
        &self.bdd
    }

    pub fn bdd_mut(&mut self) -> &mut Bdd {
        &mut self.bdd
    }

    /// Atoms seen so far; atom `i` is variable `i`.
    pub fn atoms(&self) -> &[PreHirExpr] {
        &self.atoms
    }

    fn atom(&mut self, atom: &PreHirExpr) -> Result<BddRef, BddError> {
        let index = match self.atoms.iter().position(|known| known == atom) {
            Some(index) => index,
            None => {
                self.atoms.push(atom.clone());
                self.atoms.len() - 1
            }
        };
        self.bdd.var(index as u32)
    }

    /// The function `expr` denotes.
    pub fn build(&mut self, expr: &PreHirExpr) -> Result<BddRef, BddError> {
        match expr {
            PreHirExpr::Binary {
                op: op @ (PreHirBinaryOp::LogicalAnd | PreHirBinaryOp::LogicalOr),
                lhs,
                rhs,
                ..
            } => {
                let left = self.build(lhs)?;
                let right = self.build(rhs)?;
                if *op == PreHirBinaryOp::LogicalAnd {
                    self.bdd.and(left, right)
                } else {
                    self.bdd.or(left, right)
                }
            }
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr,
                ..
            } => {
                let inner = self.build(expr)?;
                self.bdd.not(inner)
            }
            PreHirExpr::Const(value, _) => Ok(if *value != 0 {
                BddRef::TRUE
            } else {
                BddRef::FALSE
            }),
            atom => self.atom(atom),
        }
    }

    /// Whether `expr` holds under every assignment of its atoms.
    pub fn is_tautology(&mut self, expr: &PreHirExpr) -> Result<bool, BddError> {
        Ok(self.build(expr)?.is_true())
    }

    /// Whether `expr` is false under every assignment.
    pub fn is_contradiction(&mut self, expr: &PreHirExpr) -> Result<bool, BddError> {
        Ok(self.build(expr)?.is_false())
    }

    /// Whether `a` and `b` mean the same thing, however they are written.
    pub fn are_equivalent(&mut self, a: &PreHirExpr, b: &PreHirExpr) -> Result<bool, BddError> {
        Ok(self.build(a)? == self.build(b)?)
    }

    /// Whether `a` holds exactly when `b` does not.
    pub fn are_complementary(&mut self, a: &PreHirExpr, b: &PreHirExpr) -> Result<bool, BddError> {
        let (fa, fb) = (self.build(a)?, self.build(b)?);
        Ok(self.bdd.not(fb)? == fa)
    }

    /// Whether `a` holding forces `b` to hold.
    pub fn implies(&mut self, a: &PreHirExpr, b: &PreHirExpr) -> Result<bool, BddError> {
        let (fa, fb) = (self.build(a)?, self.build(b)?);
        self.bdd.implies(fa, fb)
    }

    /// Whether `a` and `b` agree wherever `care` holds.
    pub fn agree_where(
        &mut self,
        a: &PreHirExpr,
        b: &PreHirExpr,
        care: &PreHirExpr,
    ) -> Result<bool, BddError> {
        let (fa, fb, fc) = (self.build(a)?, self.build(b)?, self.build(care)?);
        // They differ somewhere in the care set iff (a XOR b) AND care is
        // satisfiable.
        let not_b = self.bdd.not(fb)?;
        let differ = self.bdd.ite(fa, not_b, fb)?;
        Ok(self.bdd.and(differ, fc)?.is_false())
    }
}

/// Why reaching conditions could not be computed as BDDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReachingBddError {
    /// The graph or head was rejected for the same reason
    /// [`crate::reaching_conditions`] rejects it.
    Reaching(ReachingError),
    /// The node store filled up; no conditions are returned.
    NodeLimit,
}

impl From<BddError> for ReachingBddError {
    fn from(_: BddError) -> Self {
        Self::NodeLimit
    }
}

/// The condition under which each node executes, as a BDD in `guards`.
///
/// The same recurrence, inputs and conventions as
/// [`crate::reaching_conditions::compute_reaching_conditions`]:
/// `reaching(head) = true`, and for every other node the disjunction over
/// its predecessors `p` of `reaching(p) AND edge(p -> n)`, where a missing
/// edge condition means the edge is unconditional. Nodes the head cannot
/// reach are absent from the result.
pub fn compute_reaching_bdds(
    successors: &[Vec<NodeId>],
    head: NodeId,
    edge_condition: impl Fn(NodeId, NodeId) -> Option<PreHirExpr>,
    guards: &mut GuardBdds,
) -> Result<HashMap<NodeId, BddRef>, ReachingBddError> {
    if head >= successors.len() {
        return Err(ReachingBddError::Reaching(ReachingError::UnknownHead(head)));
    }
    let order =
        topological_order(successors).ok_or(ReachingBddError::Reaching(ReachingError::Cyclic))?;

    let mut predecessors: Vec<Vec<NodeId>> = vec![Vec::new(); successors.len()];
    for (from, outs) in successors.iter().enumerate() {
        for &to in outs {
            if to < successors.len() {
                predecessors[to].push(from);
            }
        }
    }

    let mut reaching: HashMap<NodeId, BddRef> = HashMap::default();
    reaching.insert(head, BddRef::TRUE);
    for &node in &order {
        if node == head {
            continue;
        }
        let mut condition: Option<BddRef> = None;
        for &pred in &predecessors[node] {
            // A predecessor that is itself unreachable contributes nothing.
            let Some(&pred_condition) = reaching.get(&pred) else {
                continue;
            };
            let edge = match edge_condition(pred, node) {
                Some(expr) => guards.build(&expr)?,
                None => BddRef::TRUE,
            };
            let term = guards.bdd.and(pred_condition, edge)?;
            condition = Some(match condition {
                None => term,
                Some(previous) => guards.bdd.or(previous, term)?,
            });
        }
        if let Some(condition) = condition {
            reaching.insert(node, condition);
        }
    }
    Ok(reaching)
}
