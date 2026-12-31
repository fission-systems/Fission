//! Which SLEIGH constructors one decode selected.
//!
//! The native differential and the template lints measure and check specs
//! per constructor, not per mnemonic: one mnemonic is many constructors (one
//! per operand form and operand size), and a spec bug lives in one of them.
//! This walks the bound `RuntimeConstructState` tree and names every
//! constructor in it by its table and its index in that table's
//! `constructors`.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use anyhow::Result;

use super::decode_instruction_raw_state;

use crate::compiler::{
    CompiledDecisionLeafEntry, CompiledDisjointPattern, CompiledExecutableConstructor,
    CompiledFrontend, CompiledSubtableDefinition,
};
use crate::runtime::spine::RuntimeConstructState;
use crate::runtime::ConstructorKey;

/// Constructor and leaf-pattern pointers -> constructor, built once per
/// frontend: a bound state carries `Arc`s into the compiled tables, and the
/// x86 root table alone has thousands of leaves to search otherwise.
pub(crate) struct ConstructorIndex {
    by_constructor: HashMap<usize, ConstructorKey>,
    by_pattern: HashMap<usize, ConstructorKey>,
}

impl ConstructorIndex {
    pub(crate) fn new(compiled: &CompiledFrontend) -> Self {
        let mut by_constructor = HashMap::new();
        let mut by_pattern = HashMap::new();
        for (name, table) in &compiled.subtables {
            for (index, c) in table.constructors.iter().enumerate() {
                let Ok(c) = c else { continue };
                let key = ConstructorKey {
                    table: name.clone(),
                    index,
                };
                by_constructor.insert(Arc::as_ptr(c) as usize, key);
            }
            for leaf in table
                .decision_tree
                .nodes
                .iter()
                .flat_map(|n| &n.leaf_entries)
            {
                if let Some(index) = leaf_constructor_index(table, leaf) {
                    let key = ConstructorKey {
                        table: name.clone(),
                        index,
                    };
                    by_pattern.insert(Arc::as_ptr(&leaf.pattern) as usize, key);
                }
            }
        }
        Self {
            by_constructor,
            by_pattern,
        }
    }

    /// The key of a constructor a decode bound.
    pub(super) fn key(
        &self,
        constructor: &Arc<CompiledExecutableConstructor>,
    ) -> Option<&ConstructorKey> {
        self.by_constructor
            .get(&(Arc::as_ptr(constructor) as usize))
    }
}

/// Every constructor of the decode of `bytes` at `address` under the
/// frontend's default context, each with the byte offset its pattern starts
/// at: the root constructor first, then the wrappers it replaced, then each
/// operand's subtable constructor, depth first.
///
/// A "replaces current" wrapper (an x86 legacy prefix's own constructor,
/// which matches the prefix byte and hands the rest of the instruction to
/// another constructor of the same table) is reported too: the bound tree
/// keeps only its matched pattern, which names the constructor through the
/// table's decision-tree leaves.
///
/// Also returns the decoded instruction's length.
pub(crate) fn constructor_trace(
    compiled: &CompiledFrontend,
    index: &ConstructorIndex,
    bytes: &[u8],
    address: u64,
) -> Result<(Vec<(ConstructorKey, usize)>, usize)> {
    let root = decode_instruction_raw_state(compiled, bytes, address)?;
    let mut out = Vec::new();
    collect(index, &root, &mut out);
    Ok((out, root.length))
}

fn collect(
    index: &ConstructorIndex,
    state: &RuntimeConstructState,
    out: &mut Vec<(ConstructorKey, usize)>,
) {
    if let Some(key) = index.key(&state.constructor) {
        out.push((key.clone(), state.absolute_offset));
    }
    for (offset, pattern) in &state.replaced_wrapper_patterns {
        if let Some(key) = index.by_pattern.get(&(Arc::as_ptr(pattern) as usize)) {
            out.push((key.clone(), *offset));
        }
    }
    for handle in &state.handles {
        if let Some(sub) = &handle.subtable_state {
            collect(index, sub, out);
        }
    }
}

/// Every constructor's decision-tree leaf patterns (one constructor can sit
/// in several leaves), by index in the table's `constructors`.
pub(crate) fn leaf_patterns(
    table: &CompiledSubtableDefinition,
) -> BTreeMap<usize, Vec<Arc<CompiledDisjointPattern>>> {
    let mut out: BTreeMap<usize, Vec<Arc<CompiledDisjointPattern>>> = BTreeMap::new();
    for leaf in table
        .decision_tree
        .nodes
        .iter()
        .flat_map(|n| &n.leaf_entries)
    {
        if let Some(index) = leaf_constructor_index(table, leaf) {
            let v = out.entry(index).or_default();
            if !v
                .iter()
                .any(|p| Arc::ptr_eq(p, &leaf.pattern) || **p == *leaf.pattern)
            {
                v.push(leaf.pattern.clone());
            }
        }
    }
    out
}

fn leaf_constructor_index(
    table: &CompiledSubtableDefinition,
    leaf: &CompiledDecisionLeafEntry,
) -> Option<usize> {
    if leaf.subtable_id != 0 || !table.constructors_by_sla_id.is_empty() {
        table
            .constructors_by_sla_id
            .get(&leaf.constructor_id)
            .copied()
            .or_else(|| {
                table
                    .constructors
                    .position_of_constructor_id(leaf.constructor_id)
            })
    } else {
        Some(leaf.constructor_index)
    }
}
