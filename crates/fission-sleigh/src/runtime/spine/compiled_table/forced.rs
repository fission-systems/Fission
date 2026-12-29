//! Decoding with constructors the caller chose: the encoder's read-back, which
//! must not depend on what the decision tree would prefer.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;

/// A constructor chosen in place of the decision tree.
#[derive(Debug, Clone)]
pub(super) struct ForcedChoice {
    pub(super) index: usize,
    /// The leaf pattern the bytes and context must satisfy.
    pub(super) pattern: Arc<CompiledDisjointPattern>,
}

/// Choices by table and instruction offset. A table and offset not listed are
/// selected as usual.
pub(super) type ForcedChoices = BTreeMap<(String, usize), ForcedChoice>;

/// What the decision tree would return had it chosen `choice`, provided the
/// bytes and context satisfy its pattern.
pub(super) fn forced_selection<'a>(
    subtable: &'a CompiledSubtableDefinition,
    table_name: &str,
    ctx: &CompiledInstructionContext<'_>,
    choice: &ForcedChoice,
) -> Result<RuntimeSelection<'a>> {
    let index = choice.index;
    let constructor = subtable
        .constructors
        .get(index)?
        .ok_or_else(|| anyhow!("no constructor {index} in {table_name}"))?;
    let leaves = || {
        let nodes = subtable.decision_tree.nodes.iter();
        nodes.flat_map(|node| &node.leaf_entries)
    };
    // A choice holds one of the tree's own patterns, and a large table is too
    // slow to search by value.
    let pattern = leaves()
        .find(|leaf| Arc::ptr_eq(&leaf.pattern, &choice.pattern))
        .or_else(|| leaves().find(|leaf| leaf.pattern == choice.pattern))
        .map(|leaf| &leaf.pattern)
        .ok_or_else(|| anyhow!("no such leaf pattern of constructor {index} in {table_name}"))?;
    let evaluator = CompiledDecisionProbeEvaluator::new(ctx);
    if !spine::decision::disjoint_pattern_matches(&evaluator, pattern) {
        bail!("bytes do not match constructor {index} of {table_name}");
    }
    Ok(RuntimeSelection {
        constructor,
        constructor_index: index,
        subtable_id: subtable.sla_subtable_id,
        constructor_id: constructor.constructor_id,
        constructor_slot: constructor
            .sla_identity
            .as_ref()
            .map_or(index, |identity| identity.constructor_slot),
        is_instruction_root: table_name == "instruction",
        matched_leaf_pattern: Some(pattern),
        trace: None,
    })
}

/// Decode with `root` as the root constructor and `forced` below it, under the
/// frontend's default context.
pub(super) fn decode_forced(
    compiled: &CompiledFrontend,
    bytes: &[u8],
    address: u64,
    root: &ForcedChoice,
    forced: &ForcedChoices,
) -> Result<DecodedInstruction> {
    let table = compiled
        .subtables
        .get("instruction")
        .ok_or_else(|| anyhow!("no instruction table"))?;
    let mut ctx = CompiledInstructionContext::parse(bytes, address)?;
    ctx.context_register = compiled.default_context;
    ctx.context_known_mask = compiled.default_context_known_mask;
    ctx.forced = Some(forced);
    let selection = forced_selection(table, "instruction", &ctx, root)?;
    let strategy = RuntimeDecodeStrategy::for_table();
    let decoded = bind_instruction(compiled, strategy, &ctx, selection)?;
    decoded_instruction_from_state(compiled, address, bytes, &ctx, &decoded, true)
}

/// The normal decode, with the operand text `decode_instruction_no_pcode`
/// leaves out.
pub(super) fn decode_rendered(
    compiled: &CompiledFrontend,
    bytes: &[u8],
    address: u64,
) -> Result<DecodedInstruction> {
    clear_bind_cache();
    let mut ctx = CompiledInstructionContext::parse(bytes, address)?;
    ctx.context_register = compiled.default_context;
    ctx.context_known_mask = compiled.default_context_known_mask;
    let decoded = root_bindings::bind_root(compiled, &ctx, bytes, address)?;
    decoded_instruction_from_state(compiled, address, bytes, &ctx, &decoded, true)
}
