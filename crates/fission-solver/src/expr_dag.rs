//! Persistent hash-consed expression DAG shared by word-level simplification
//! and AIG lowering.
//!
//! The DAG stores canonical simplified nodes. Raw operand keys that were
//! rewritten are kept in a separately bounded alias table, so repeated
//! lowerings reuse the canonical result without re-running rewrite rules. Node
//! ids are local to one [`ExprDag`] and children always precede their parents.

use std::collections::hash_map::Entry;
use std::collections::HashMap;

use crate::ast::Sort;
use crate::known_bits::KnownBits;
use crate::validate::{DagNodeId, DagOp};

/// Default bound on cached raw-op rewrite aliases in one manager. Canonical
/// nodes remain valid if the bound is reached; new aliases are simply not
/// cached, so the memory cost stays bounded without changing semantics.
pub(crate) const DEFAULT_MAX_DAG_ALIASES: usize = 250_000;

#[derive(Debug, Clone)]
pub(crate) struct ExprDagNode {
    pub(crate) op: DagOp,
    pub(crate) sort: Sort,
    pub(crate) is_pure_bv: bool,
    /// Context-independent known bits cached when analysis was enabled at
    /// insertion. `None` for non-BV / unsupported shapes or when disabled.
    pub(crate) known_bits: Option<KnownBits>,
}

/// Query/manager-local, hash-consed expression DAG. It is never shared across
/// solvers; ids are only meaningful with the originating DAG.
#[derive(Debug, Clone)]
pub(crate) struct ExprDag {
    nodes: Vec<ExprDagNode>,
    /// Canonical node op keys (one per node).
    canonical: HashMap<DagOp, DagNodeId>,
    /// Raw ops that rewrote to a different canonical node, bounded by
    /// `alias_limit`. Stopping alias insertion only loses a cache entry.
    aliases: HashMap<DagOp, DagNodeId>,
    alias_limit: usize,
    /// Whether context-independent known-bits values are computed and stored
    /// as canonical nodes are inserted. Disabling clears cached values so the
    /// off path does no analysis work.
    known_bits_enabled: bool,
}

impl Default for ExprDag {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            canonical: HashMap::new(),
            aliases: HashMap::new(),
            alias_limit: DEFAULT_MAX_DAG_ALIASES,
            known_bits_enabled: true,
        }
    }
}

impl ExprDag {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn with_alias_limit(alias_limit: usize) -> Self {
        let mut dag = Self::default();
        dag.set_alias_limit(alias_limit);
        dag
    }

    /// Change the raw-alias cache bound. Existing aliases stay valid; new
    /// ones stop once the bound is reached. This never changes semantics.
    pub(crate) fn set_alias_limit(&mut self, alias_limit: usize) {
        self.alias_limit = alias_limit;
    }

    pub(crate) fn len(&self) -> usize {
        self.nodes.len()
    }

    pub(crate) fn known_bits_enabled(&self) -> bool {
        self.known_bits_enabled
    }

    /// Enable or disable known-bits analysis on this DAG. Enabling recomputes
    /// cached values for existing canonical nodes; disabling drops them and
    /// stops future analysis work. Semantics never depend on the setting.
    pub(crate) fn set_known_bits_enabled(&mut self, enabled: bool) {
        if self.known_bits_enabled == enabled {
            return;
        }
        self.known_bits_enabled = enabled;
        if enabled {
            for index in 0..self.nodes.len() {
                let computed = {
                    let node = &self.nodes[index];
                    crate::known_bits::analyze_op(self, &node.op)
                };
                self.nodes[index].known_bits = computed;
            }
        } else {
            for node in &mut self.nodes {
                node.known_bits = None;
            }
        }
    }

    pub(crate) fn known_bits(&self, id: DagNodeId) -> Option<KnownBits> {
        self.nodes[id.0 as usize].known_bits
    }

    pub(crate) fn known_bits_ref(&self, id: DagNodeId) -> Option<&KnownBits> {
        self.nodes[id.0 as usize].known_bits.as_ref()
    }

    pub(crate) fn alias_len(&self) -> usize {
        self.aliases.len()
    }

    pub(crate) fn node(&self, id: DagNodeId) -> &ExprDagNode {
        &self.nodes[id.0 as usize]
    }

    pub(crate) fn op(&self, id: DagNodeId) -> &DagOp {
        &self.nodes[id.0 as usize].op
    }

    pub(crate) fn lookup(&self, op: &DagOp) -> Option<DagNodeId> {
        self.canonical
            .get(op)
            .or_else(|| self.aliases.get(op))
            .copied()
    }

    /// Like [`Self::lookup`], also reporting whether the hit came from a raw
    /// rewrite alias rather than a canonical node key.
    pub(crate) fn lookup_with_alias(&self, op: &DagOp) -> Option<(DagNodeId, bool)> {
        if let Some(id) = self.canonical.get(op) {
            return Some((*id, false));
        }
        self.aliases.get(op).map(|id| (*id, true))
    }

    /// Insert a canonical node. Returns `None` if the id space would wrap past
    /// `u32`; the caller reports the structured unique-node budget error.
    #[cfg(test)]
    pub(crate) fn insert(&mut self, op: DagOp, sort: Sort, is_pure_bv: bool) -> Option<DagNodeId> {
        let known_bits = if self.known_bits_enabled {
            crate::known_bits::analyze_op(self, &op)
        } else {
            None
        };
        self.insert_with_known_bits(op, sort, is_pure_bv, known_bits)
    }

    /// Insert a canonical node whose known-bits value was already computed by
    /// the caller (avoiding a second transfer-function pass per node).
    pub(crate) fn insert_with_known_bits(
        &mut self,
        op: DagOp,
        sort: Sort,
        is_pure_bv: bool,
        known_bits: Option<KnownBits>,
    ) -> Option<DagNodeId> {
        let id = match u32::try_from(self.nodes.len()) {
            Ok(index) if index != u32::MAX => DagNodeId(index),
            _ => return None,
        };
        self.canonical.insert(op.clone(), id);
        self.nodes.push(ExprDagNode {
            op,
            sort,
            is_pure_bv,
            known_bits,
        });
        Some(id)
    }

    /// Record that `raw` is equivalent to the already-canonical `result`.
    /// Returns false when the alias is already present, the key is canonical,
    /// or the alias table is at its configured bound.
    pub(crate) fn alias(&mut self, raw: DagOp, result: DagNodeId) -> bool {
        if self.aliases.len() >= self.alias_limit || self.canonical.contains_key(&raw) {
            return false;
        }
        match self.aliases.entry(raw) {
            Entry::Vacant(slot) => {
                slot.insert(result);
                true
            }
            Entry::Occupied(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_are_bounded_and_do_not_hide_canonical_nodes() {
        let mut dag = ExprDag::with_alias_limit(2);
        let x = dag
            .insert(DagOp::Const { val: 1, size: 8 }, Sort::BitVector(8), true)
            .expect("fits");
        let raw = |n| DagOp::Const { val: n, size: 8 };
        assert!(dag.alias(raw(10), x));
        assert!(dag.alias(raw(11), x));
        assert!(!dag.alias(raw(12), x), "the alias table is full");
        assert_eq!(dag.alias_len(), 2);
        assert_eq!(dag.lookup_with_alias(&raw(10)), Some((x, true)));
        assert_eq!(
            dag.lookup_with_alias(&DagOp::Const { val: 1, size: 8 }),
            Some((x, false))
        );

        let y = dag
            .insert(DagOp::Const { val: 2, size: 8 }, Sort::BitVector(8), true)
            .expect("fits");
        assert_eq!(
            dag.lookup_with_alias(&DagOp::Const { val: 2, size: 8 }),
            Some((y, false))
        );
    }
}
