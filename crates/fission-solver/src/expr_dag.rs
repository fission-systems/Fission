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
use crate::range::RangeValue;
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
    /// Context-independent modular range cached when range analysis was
    /// enabled at insertion. `None` for non-BV / unsupported shapes or when
    /// disabled.
    pub(crate) range: Option<RangeValue>,
    /// Whether this subtree contains an Extract or shift that can induce a
    /// partial-bit demand from a pure-bitvector parent.
    pub(crate) has_partial_demand_source: bool,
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
    /// Whether context-independent modular ranges are computed and stored as
    /// canonical nodes are inserted. The mode is fixed once populated.
    range_enabled: bool,
}

impl Default for ExprDag {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            canonical: HashMap::new(),
            aliases: HashMap::new(),
            alias_limit: DEFAULT_MAX_DAG_ALIASES,
            known_bits_enabled: true,
            range_enabled: true,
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

    /// Enable or disable known-bits analysis on this DAG. The mode is fixed
    /// once any canonical node or alias exists: changing it on a populated DAG
    /// could make canonical lookup disagree with how nodes were interned.
    /// Returns true when the requested mode is in force (including no-op).
    pub(crate) fn set_known_bits_enabled(&mut self, enabled: bool) -> bool {
        if self.known_bits_enabled == enabled {
            return true;
        }
        if !self.nodes.is_empty() || !self.canonical.is_empty() || !self.aliases.is_empty() {
            return false;
        }
        self.known_bits_enabled = enabled;
        true
    }

    pub(crate) fn known_bits(&self, id: DagNodeId) -> Option<KnownBits> {
        self.nodes[id.0 as usize].known_bits
    }

    pub(crate) fn known_bits_ref(&self, id: DagNodeId) -> Option<&KnownBits> {
        self.nodes[id.0 as usize].known_bits.as_ref()
    }

    pub(crate) fn range_enabled(&self) -> bool {
        self.range_enabled
    }

    /// Enable or disable range analysis on this DAG. Like the known-bits mode,
    /// the setting is fixed once any canonical node or alias exists. Returns
    /// true when the requested mode is in force.
    pub(crate) fn set_range_enabled(&mut self, enabled: bool) -> bool {
        if self.range_enabled == enabled {
            return true;
        }
        if !self.nodes.is_empty() || !self.canonical.is_empty() || !self.aliases.is_empty() {
            return false;
        }
        self.range_enabled = enabled;
        true
    }

    pub(crate) fn range(&self, id: DagNodeId) -> Option<RangeValue> {
        self.nodes[id.0 as usize].range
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
        let range = if self.range_enabled {
            crate::range::analyze_op(self, &op, known_bits.as_ref())
        } else {
            None
        };
        let (known_bits, range) = crate::range::refine_pair(known_bits, range);
        self.insert_with_analysis(op, sort, is_pure_bv, known_bits, range)
    }

    /// Insert a canonical node whose abstract values were already computed by
    /// the caller (avoiding a second transfer-function pass per node).
    pub(crate) fn insert_with_analysis(
        &mut self,
        op: DagOp,
        sort: Sort,
        is_pure_bv: bool,
        known_bits: Option<KnownBits>,
        range: Option<RangeValue>,
    ) -> Option<DagNodeId> {
        let id = match u32::try_from(self.nodes.len()) {
            Ok(index) if index != u32::MAX => DagNodeId(index),
            _ => return None,
        };
        let mut has_partial_demand_source = matches!(
            op,
            DagOp::Extract { .. } | DagOp::Shl(..) | DagOp::Lshr(..) | DagOp::Ashr(..)
        );
        if !has_partial_demand_source {
            for index in 0..4u8 {
                if let Some(child) = crate::aig::dag_child_at(&op, index) {
                    if self.nodes[child.0 as usize].has_partial_demand_source {
                        has_partial_demand_source = true;
                        break;
                    }
                }
            }
        }
        self.canonical.insert(op.clone(), id);
        self.nodes.push(ExprDagNode {
            op,
            sort,
            is_pure_bv,
            known_bits,
            range,
            has_partial_demand_source,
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
