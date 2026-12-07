use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{bail, Result};

use super::*;
use crate::compiler::ir::*;

/// Decoded Ghidra `.sla` owner model.
///
/// This model is deliberately shaped after Ghidra's compiled artifact owners:
/// language -> subtable -> decision node/constructor -> operand symbols ->
/// ConstructTpl.  It is the migration boundary for replacing Fission-local
/// constructor overlays with `.sla` native identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaLanguage {
    pub path: PathBuf,
    pub version: u8,
    pub source_files: BTreeMap<u64, String>,
    pub spaces: BTreeMap<u64, CompiledSpaceRef>,
    /// Index of the unique (temporary) address space in the `.sla` space table.
    pub unique_space_index: u64,
    /// Index of the register address space in the `.sla` space table.
    pub register_space_index: u64,
    /// Base offset for unique temporary varnode allocation (`uniqbase` from `.sla`).
    pub uniqbase: u64,
    /// Context fields with their names, in `.sla` symbol order.
    ///
    /// The bit ranges live on `ELEM_CONTEXTFIELD`, which the pattern decoder
    /// already reads, but the *names* are on `ELEM_CONTEXT_SYM_HEAD` -- Ghidra
    /// writes its symbol table in two passes, id+name first and bodies after,
    /// and nothing here read the head pass. That name was the last thing the
    /// runtime could only get by compiling the `.slaspec`: `address_state`
    /// looks a field up by name for the ARM/Thumb low-bit mode fallback, and
    /// the `.pspec` default context is written in named fields.
    ///
    /// Measured across the 133 checked-in `.sla`: 1,021 context symbols, every
    /// one of them named.
    pub context_fields: Vec<SlaContextField>,
    pub subtables: BTreeMap<String, SlaSubtable>,
}

/// A named context field decoded from the `.sla` symbol table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaContextField {
    pub name: String,
    pub symbol_id: u32,
    /// Low bit of the field within the context word, from `ELEM_CONTEXTFIELD`
    /// on the symbol body. `None` when the body carries no context field --
    /// a context symbol can name a derived expression rather than a raw range.
    pub bit_start: Option<u32>,
    /// High bit, inclusive.
    pub bit_end: Option<u32>,
    /// Whether commits to this context field flow across instructions (`ATTR_FLOW`,
    /// true unless declared `noflow` in SLEIGH).
    pub flow: bool,
}

impl SlaContextField {
    /// `(bit_offset, bit_width)` in the form the `.pspec` default-context
    /// resolver wants, or `None` when this symbol has no raw bit range.
    #[must_use]
    pub fn bit_range(&self) -> Option<(u32, u32)> {
        let (start, end) = (self.bit_start?, self.bit_end?);
        Some((start, end.saturating_sub(start) + 1))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaSubtable {
    pub id: u32,
    pub name: String,
    pub constructors: Vec<SlaConstructor>,
    pub decision_tree: Option<SlaDecisionTree>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaConstructor {
    pub subtable_id: u32,
    pub subtable_name: String,
    pub constructor_id: u32,
    pub constructor_slot: usize,
    pub decode_status: CompiledSlaDecodeStatus,
    pub decode_error: Option<String>,
    pub operands: Vec<SlaOperandSymbol>,
    pub print: CompiledDisplayTemplate,
    pub construct_tpl: SlaConstructTpl,
    pub debug_source_file: String,
    pub debug_source_line: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaOperandSymbol {
    pub symbol_id: Option<u32>,
    pub hand_index: usize,
    pub spec: CompiledOperandSpec,
    pub display: CompiledDisplayOperand,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaDecisionTree {
    pub root_node_index: usize,
    pub nodes: Vec<SlaDecisionNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaDecisionNode {
    pub context_decision: bool,
    pub start_bit: u32,
    pub bit_size: u32,
    pub children: Vec<SlaDecisionEdge>,
    pub terminal_pairs: Vec<SlaDecisionPair>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaDecisionEdge {
    pub value: u32,
    pub next_node_index: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaDecisionPair {
    pub subtable_id: u32,
    pub constructor_id: u32,
    pub pattern: SlaDisjointPattern,
}

pub type SlaDisjointPattern = CompiledDisjointPattern;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaConstructTpl {
    pub num_labels: u32,
    pub result: Option<CompiledHandleTpl>,
    pub ops: Vec<CompiledOpTpl>,
}

impl SlaLanguage {
    pub(super) fn from_compiled_library(library: &CompiledSlaTemplateLibrary) -> Self {
        let subtables = library
            .subtables
            .iter()
            .map(|(name, subtable)| {
                (
                    name.clone(),
                    SlaSubtable {
                        id: subtable.id,
                        name: name.clone(),
                        constructors: subtable
                            .constructors
                            .iter()
                            .map(SlaConstructor::from_compiled_template)
                            .collect(),
                        decision_tree: subtable
                            .decision_tree
                            .as_ref()
                            .map(|tree| SlaDecisionTree::from_compiled_tree(subtable.id, tree)),
                    },
                )
            })
            .collect();
        Self {
            path: library.path.clone(),
            version: library.version,
            source_files: library.source_files.clone(),
            spaces: library.spaces.clone(),
            unique_space_index: library.unique_space_index,
            register_space_index: library.register_space_index,
            uniqbase: library.uniqbase,
            context_fields: library.context_fields.clone(),
            subtables,
        }
    }
}

impl SlaConstructor {
    fn from_compiled_template(template: &CompiledSlaConstructorTemplate) -> Self {
        Self {
            subtable_id: template.subtable_id,
            subtable_name: template.subtable_name.clone(),
            constructor_id: template.id,
            constructor_slot: template.constructor_slot,
            decode_status: template.decode_status,
            decode_error: template.decode_error.clone(),
            operands: template
                .operand_specs
                .iter()
                .cloned()
                .enumerate()
                .map(|(index, spec)| SlaOperandSymbol {
                    symbol_id: None,
                    hand_index: index,
                    spec,
                    display: template
                        .display_operands
                        .get(index)
                        .cloned()
                        .expect("compiled constructor operand display metadata is incomplete"),
                })
                .collect(),
            print: template.display_template.clone(),
            construct_tpl: SlaConstructTpl {
                num_labels: template.constructor_template.num_labels,
                result: template.constructor_template.result.clone(),
                ops: template.constructor_template.ops.clone(),
            },
            debug_source_file: template.source_file.clone(),
            debug_source_line: template.line,
        }
    }
}

impl SlaDecisionTree {
    fn from_compiled_tree(
        subtable_id: u32,
        tree: &crate::compiler::ir::CompiledDecisionTree,
    ) -> Self {
        Self {
            root_node_index: tree.root_node_index,
            nodes: tree
                .nodes
                .iter()
                .map(|node| SlaDecisionNode {
                    context_decision: matches!(
                        node.probe,
                        crate::compiler::ir::CompiledDecisionProbe::SlaContextBits { .. }
                            | crate::compiler::ir::CompiledDecisionProbe::ContextBitSlice { .. }
                    ),
                    start_bit: match node.probe {
                        crate::compiler::ir::CompiledDecisionProbe::SlaInstructionBits {
                            start_bit,
                            ..
                        }
                        | crate::compiler::ir::CompiledDecisionProbe::SlaContextBits {
                            start_bit,
                            ..
                        } => start_bit,
                        _ => 0,
                    },
                    bit_size: match node.probe {
                        crate::compiler::ir::CompiledDecisionProbe::SlaInstructionBits {
                            bit_size,
                            ..
                        }
                        | crate::compiler::ir::CompiledDecisionProbe::SlaContextBits {
                            bit_size,
                            ..
                        } => bit_size,
                        _ => 0,
                    },
                    children: node
                        .branches
                        .iter()
                        .map(|edge| SlaDecisionEdge {
                            value: u32::from(edge.value),
                            next_node_index: edge.next_node_index,
                        })
                        .collect(),
                    terminal_pairs: node
                        .leaf_entries
                        .iter()
                        .map(|entry| SlaDecisionPair {
                            subtable_id: if entry.subtable_id == 0 {
                                subtable_id
                            } else {
                                entry.subtable_id
                            },
                            constructor_id: entry.constructor_id,
                            pattern: entry.pattern.as_ref().clone(),
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}
