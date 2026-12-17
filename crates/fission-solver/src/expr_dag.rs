//! Persistent hash-consed expression DAG shared by word-level simplification
//! and AIG lowering.
//!
//! The DAG stores canonical simplified nodes; `canonical` also maps raw
//! operand keys that were rewritten to an existing node id, so repeated
//! lowerings do not re-run rewrite rules on the same tree shape. Node ids are
//! local to one [`ExprDag`] and children always precede their parents.

use std::collections::HashMap;

use crate::ast::Sort;
use crate::validate::{DagNodeId, DagOp};

#[derive(Debug, Clone)]
pub(crate) struct ExprDagNode {
    pub(crate) op: DagOp,
    pub(crate) sort: Sort,
    pub(crate) is_pure_bv: bool,
}

/// Query/manager-local, hash-consed expression DAG. It is never shared across
/// solvers; ids are only meaningful with the originating DAG.
#[derive(Debug, Clone, Default)]
pub(crate) struct ExprDag {
    nodes: Vec<ExprDagNode>,
    /// Canonical node op keys, plus aliases from raw ops that were rewritten
    /// to a different canonical node id.
    canonical: HashMap<DagOp, DagNodeId>,
}

impl ExprDag {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn len(&self) -> usize {
        self.nodes.len()
    }

    pub(crate) fn node(&self, id: DagNodeId) -> &ExprDagNode {
        &self.nodes[id.0 as usize]
    }

    pub(crate) fn op(&self, id: DagNodeId) -> &DagOp {
        &self.nodes[id.0 as usize].op
    }

    pub(crate) fn lookup(&self, op: &DagOp) -> Option<DagNodeId> {
        self.canonical.get(op).copied()
    }

    /// Insert a canonical node. Returns `None` if the id space would wrap past
    /// `u32`; the caller reports the structured unique-node budget error.
    pub(crate) fn insert(&mut self, op: DagOp, sort: Sort, is_pure_bv: bool) -> Option<DagNodeId> {
        let id = match u32::try_from(self.nodes.len()) {
            Ok(index) if index != u32::MAX => DagNodeId(index),
            _ => return None,
        };
        self.canonical.insert(op.clone(), id);
        self.nodes.push(ExprDagNode {
            op,
            sort,
            is_pure_bv,
        });
        Some(id)
    }

    /// Record that `raw` is equivalent to the already-canonical `result`.
    pub(crate) fn alias(&mut self, raw: DagOp, result: DagNodeId) {
        self.canonical.entry(raw).or_insert(result);
    }
}
