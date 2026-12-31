//! Writing a constructor tree into bytes.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::compiler::{
    CompiledDisjointPattern as Pattern, CompiledExecutableConstructor, CompiledFrontend,
    CompiledOperandDecodeStep as Step, CompiledOperandSpec as Spec, CompiledPatternBlock,
    CompiledPatternExpression as Expr,
};
use crate::packed_context::{set_packed_context_bits, set_packed_context_word, ContextWords};
use crate::runtime::ConstructorKey;

use super::super::walker::operand_spec_offsets;
use super::super::{u64_to_i64_bits, ForcedChoice, ForcedChoices};
use super::bits::Bits;
use super::parse::{Goal, Node};
use super::solve::{solve, Env, SolveError};

/// Leaf-pattern choices tried for one tree.
const MAX_COMBINATIONS: usize = 256;

/// Each table's constructors' decision-tree leaf patterns.
pub(super) type Leaves = BTreeMap<String, BTreeMap<usize, Vec<Arc<Pattern>>>>;

#[derive(Debug)]
pub(super) enum Rejection {
    /// A value does not fit; `operand` is the request operand it came from.
    NotRepresentable {
        operand: Option<usize>,
    },
    Unsupported(String),
    /// The chosen patterns cannot hold together.
    Conflict,
}

/// Bytes for a tree, and what the decoder must find in them.
pub(super) struct Candidate {
    pub(super) bytes: Vec<u8>,
    /// The bits of `bytes` that no pattern or operand decided.
    pub(super) unspecified: Vec<u8>,
    pub(super) root: ForcedChoice,
    pub(super) forced: ForcedChoices,
    /// Every constructor of the tree with its offset, the root first.
    pub(super) constructors: Vec<(ConstructorKey, usize)>,
}

struct Slot<'a> {
    node: &'a Node,
    constructor: &'a CompiledExecutableConstructor,
    offset: usize,
    parent: Option<usize>,
    /// Each operand's offset, and the expression its value comes from.
    operands: Vec<(usize, Option<Expr>)>,
    /// Each leaf pattern, and the instruction bytes it fixes.
    patterns: Vec<(&'a Arc<Pattern>, Option<&'a CompiledPatternBlock>)>,
}

/// A tree laid out: where every constructor and operand sits.
pub(super) struct Assembly<'a> {
    compiled: &'a CompiledFrontend,
    /// Parents before children.
    slots: Vec<Slot<'a>>,
    length: usize,
}

/// The byte requirements a leaf pattern allows: one per alternative.
fn alternatives<'a>(
    leaf: &'a Arc<Pattern>,
    pattern: &'a Pattern,
    out: &mut Vec<(&'a Arc<Pattern>, Option<&'a CompiledPatternBlock>)>,
) {
    match pattern {
        Pattern::Instruction(block) => out.push((leaf, Some(block))),
        Pattern::Context(_) => out.push((leaf, None)),
        Pattern::Combine { instruction, .. } => out.push((leaf, Some(instruction))),
        Pattern::Or(patterns) => {
            for pattern in patterns {
                alternatives(leaf, pattern, out);
            }
        }
    }
}

/// The operand of `constructor` that is the subtable `table`.
pub(super) fn operand_of_table(
    constructor: &CompiledExecutableConstructor,
    table: &str,
) -> Option<usize> {
    constructor
        .constructor_template
        .handles
        .iter()
        .position(|handle| {
            matches!(
                handle.spec.as_ref(),
                Spec::SubtableEvaluation { table_name, .. } if table_name == table
            )
        })
}

/// What the decoder evaluates for an operand, where the spec defines it.
fn expression(spec: &Spec) -> Option<Expr> {
    match *spec {
        Spec::SlaTokenField {
            big_endian,
            sign_bit,
            bit_start,
            bit_end,
            byte_start,
            byte_end,
            shift,
            ..
        }
        | Spec::SlaValueMap {
            big_endian,
            sign_bit,
            bit_start,
            bit_end,
            byte_start,
            byte_end,
            shift,
            ..
        } => Some(Expr::TokenField {
            big_endian,
            sign_bit,
            bit_start,
            bit_end,
            byte_start,
            byte_end,
            shift,
        }),
        // A register selector is read unsigned.
        Spec::SlaVarnodeList {
            big_endian,
            bit_start,
            bit_end,
            byte_start,
            byte_end,
            shift,
            ..
        } => Some(Expr::TokenField {
            big_endian,
            sign_bit: false,
            bit_start,
            bit_end,
            byte_start,
            byte_end,
            shift,
        }),
        Spec::SlaVarnodeListExpression { ref expr, .. }
        | Spec::SlaValueMapExpression { ref expr, .. }
        | Spec::SlaPatternExpression { ref expr, .. } => Some(expr.clone()),
        Spec::ContextFieldExtraction {
            bit_offset,
            bit_width,
            sign_extend,
        } => Some(Expr::ContextField {
            sign_bit: sign_extend,
            bit_start: bit_offset,
            bit_end: bit_offset + bit_width.saturating_sub(1),
            byte_start: 0,
            byte_end: 0,
            shift: 0,
        }),
        Spec::SlaFixedVarnode { .. } | Spec::SubtableEvaluation { .. } => None,
    }
}

/// `inherited` after the constructor's constant context changes. Changes
/// computed from the instruction are not modelled; the read-back rejects what
/// depends on them.
fn context_after(
    constructor: &CompiledExecutableConstructor,
    inherited: ContextWords,
) -> ContextWords {
    let mut context = inherited;
    for change in constructor
        .context_changes
        .iter()
        .filter(|change| change.expr.is_none())
    {
        let applied = if change.bit_offset >= 64 {
            set_packed_context_word(
                &mut context,
                change.word_index,
                change.value as u32,
                change.mask as u32,
            )
            .is_ok()
        } else {
            let width = change.bit_width.min(63);
            set_packed_context_bits(
                &mut context,
                change.bit_offset,
                change.bit_width,
                change.value & ((1u64 << width) - 1),
            )
            .is_ok()
        };
        debug_assert!(applied, "a compiled context change applies");
    }
    context
}

impl<'a> Assembly<'a> {
    pub(super) fn new(
        compiled: &'a CompiledFrontend,
        leaves: &'a Leaves,
        root: &'a Node,
    ) -> Result<Self, Rejection> {
        let mut assembly = Self {
            compiled,
            slots: Vec::new(),
            length: 0,
        };
        assembly.length = assembly.lay_out(leaves, root, 0, None)?;
        Ok(assembly)
    }

    /// Place `node` at `offset` and its operands after it, and return its
    /// length.
    fn lay_out(
        &mut self,
        leaves: &'a Leaves,
        node: &'a Node,
        offset: usize,
        parent: Option<usize>,
    ) -> Result<usize, Rejection> {
        let unsupported = |what: &str| Rejection::Unsupported(what.to_string());
        let compiled = self.compiled;
        let constructor = compiled
            .subtables
            .get(&node.key.table)
            .and_then(|table| table.constructors.get(node.key.index).ok().flatten())
            .ok_or_else(|| unsupported("constructor cannot be read"))?;
        let mut patterns = Vec::new();
        for leaf in leaves
            .get(&node.key.table)
            .and_then(|table| table.get(&node.key.index))
            .into_iter()
            .flatten()
        {
            alternatives(leaf, leaf, &mut patterns);
        }
        let template = &constructor.constructor_template;
        let count = template.handles.len();
        let slot = self.slots.len();
        self.slots.push(Slot {
            node,
            constructor,
            offset,
            parent,
            operands: vec![(offset, None); count],
            patterns,
        });

        let mut ends = vec![offset; count];
        let mut length = constructor.minimum_length as usize;
        for step in &template.decode_steps {
            let (index, wraps) = match step {
                Step::DecodeOperand { operand_index } => (*operand_index, false),
                Step::DescendSubtable {
                    table_name,
                    replace_current,
                } => (
                    operand_of_table(constructor, table_name)
                        .filter(|_| *replace_current)
                        .ok_or_else(|| unsupported("constructor descends without an operand"))?,
                    true,
                ),
            };
            let (Some(handle), Some(goal)) = (template.handles.get(index), node.goals.get(index))
            else {
                return Err(unsupported("decode step names no operand"));
            };
            let at = match operand_spec_offsets(&handle.spec) {
                Some((reloffset, offsetbase)) => {
                    let base = match usize::try_from(offsetbase) {
                        Ok(earlier) => ends.get(earlier).copied(),
                        Err(_) => Some(offset),
                    };
                    base.and_then(|base| base.checked_add_signed(reloffset as isize))
                        .ok_or_else(|| unsupported("operand offset is out of range"))?
                }
                None => offset,
            };
            // The child takes the wrapper's place, so it starts where it does.
            if wraps && at != offset {
                return Err(unsupported("a wrapper that consumes bytes"));
            }
            let size = match goal {
                Goal::Table(child) => self.lay_out(leaves, child, at, Some(slot))?,
                Goal::Unprinted | Goal::OneOf { .. } => handle.minimum_length as usize,
            };
            ends[index] = at + size;
            length = length.max((at + size).saturating_sub(offset));
            self.slots[slot].operands[index] = (at, expression(&handle.spec));
        }
        Ok(length)
    }

    /// How many ways the leaf patterns can be chosen.
    pub(super) fn combinations(&self) -> usize {
        self.slots
            .iter()
            .fold(1usize, |product, slot| {
                product.saturating_mul(slot.patterns.len())
            })
            .min(MAX_COMBINATIONS)
    }

    /// Write the tree with the `combination`th choice of patterns.
    pub(super) fn build(&self, combination: usize, address: u64) -> Result<Candidate, Rejection> {
        let mut bits = Bits::default();
        let mut chosen = Vec::with_capacity(self.slots.len());
        let mut rest = combination;
        for slot in &self.slots {
            let &(leaf, block) = slot
                .patterns
                .get(rest % slot.patterns.len().max(1))
                .ok_or(Rejection::Conflict)?;
            rest /= slot.patterns.len();
            if let Some(block) = block {
                if !bits.require_block(slot.offset, block) {
                    return Err(Rejection::Conflict);
                }
            }
            chosen.push(leaf);
        }

        let mut contexts: Vec<ContextWords> = Vec::with_capacity(self.slots.len());
        for slot in &self.slots {
            let inherited = slot
                .parent
                .map_or(self.compiled.default_context, |parent| contexts[parent]);
            contexts.push(context_after(slot.constructor, inherited));
        }
        let word_size = self.compiled.sla_default_space_word_size();
        let inst_start = u64_to_i64_bits(address / word_size);
        let inst_next = u64_to_i64_bits(address.wrapping_add(self.length as u64) / word_size);

        // Children first: a parent's expression may depend on what they hold.
        for (slot, context) in self.slots.iter().zip(&contexts).rev() {
            let lookup = |operand: usize| {
                let (at, expr) = slot.operands.get(operand)?;
                Some((*at, expr.as_ref()?))
            };
            let env = Env {
                inst_start,
                inst_next,
                context: *context,
                operand: &lookup,
            };
            for (goal, (at, expr)) in slot.node.goals.iter().zip(&slot.operands) {
                let Goal::OneOf { values, operand } = goal else {
                    continue;
                };
                let Some(expr) = expr else {
                    return Err(Rejection::Unsupported(
                        "operand has no defining expression".to_string(),
                    ));
                };
                let mut failure = SolveError::NotRepresentable;
                let solved = values.iter().any(|&value| {
                    solve(expr, value, *at, &mut bits, &env)
                        .map_err(|error| failure = error)
                        .is_ok()
                });
                if !solved {
                    return Err(match failure {
                        SolveError::NotRepresentable => {
                            Rejection::NotRepresentable { operand: *operand }
                        }
                        SolveError::Unsupported(what) => Rejection::Unsupported(what.to_string()),
                    });
                }
            }
        }

        let mut forced = ForcedChoices::new();
        let mut constructors = Vec::with_capacity(self.slots.len());
        for (slot, leaf) in self.slots.iter().zip(&chosen) {
            constructors.push((slot.node.key.clone(), slot.offset));
            if slot.parent.is_none() {
                continue;
            }
            let choice = ForcedChoice {
                index: slot.node.key.index,
                pattern: Arc::clone(leaf),
            };
            let key = (slot.node.key.table.clone(), slot.offset);
            if let Some(other) = forced.insert(key, choice) {
                if other.index != slot.node.key.index {
                    return Err(Rejection::Conflict);
                }
            }
        }
        let (Some(root), Some(leaf)) = (self.slots.first(), chosen.first()) else {
            return Err(Rejection::Conflict);
        };
        Ok(Candidate {
            bytes: bits.bytes(self.length),
            unspecified: bits.undecided(self.length),
            root: ForcedChoice {
                index: root.node.key.index,
                pattern: Arc::clone(leaf),
            },
            forced,
            constructors,
        })
    }
}
