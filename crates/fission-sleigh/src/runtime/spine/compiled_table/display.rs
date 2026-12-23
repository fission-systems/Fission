use super::*;

pub(super) fn display_value_for_exported_handle(
    exported: &RuntimeHandle,
    sub_state: &RuntimeConstructState,
) -> Result<BoundOperand> {
    let exported_value = display_value_from_handle(exported, "exported subtable handle")?;
    let exported_is_direct_memory = matches!(
        exported_value,
        BoundOperand::Memory {
            base: None,
            index: None,
            rip_relative: false,
            absolute: Some(_),
            ..
        }
    );
    if exported_is_direct_memory {
        if let Some(rip_relative_operand) = display_template_rip_relative_memory(sub_state) {
            return Ok(rip_relative_operand.clone());
        }
        if let Some(relative_target) = display_template_relative_target(sub_state) {
            if let BoundOperand::Memory { size, .. } = exported_value {
                return Ok(BoundOperand::Memory {
                    base: None,
                    index: None,
                    scale: 1,
                    displacement: 0,
                    rip_relative: true,
                    absolute: Some(relative_target),
                    size,
                });
            }
        }
    }
    Ok(exported_value)
}

fn display_template_rip_relative_memory(state: &RuntimeConstructState) -> Option<&BoundOperand> {
    let find_handle = |index: usize| {
        state.handles.get(index).and_then(|handle| {
            if let Some(
                operand @ BoundOperand::Memory {
                    rip_relative: true, ..
                },
            ) = handle.debug_value.as_ref()
            {
                return Some(operand);
            }
            handle
                .subtable_state
                .as_deref()
                .and_then(display_template_rip_relative_memory)
        })
    };
    if let Some(flowthru_index) = state.display_template.flowthru_operand_index {
        return find_handle(flowthru_index);
    }
    state
        .display_template
        .pieces
        .iter()
        .filter_map(|piece| match piece {
            crate::compiler::CompiledDisplayPiece::OperandRef(index) => Some(*index),
            crate::compiler::CompiledDisplayPiece::Literal(_) => None,
        })
        .find_map(find_handle)
}

fn display_template_relative_target(state: &RuntimeConstructState) -> Option<u64> {
    let find_handle = |index: usize| {
        state.handles.get(index).and_then(|handle| {
            if let Some(BoundOperand::Relative { target }) = handle.debug_value.as_ref() {
                return Some(*target);
            }
            handle
                .subtable_state
                .as_deref()
                .and_then(display_template_relative_target)
        })
    };
    if let Some(flowthru_index) = state.display_template.flowthru_operand_index {
        return find_handle(flowthru_index);
    }
    state
        .display_template
        .pieces
        .iter()
        .filter_map(|piece| match piece {
            crate::compiler::CompiledDisplayPiece::OperandRef(index) => Some(*index),
            crate::compiler::CompiledDisplayPiece::Literal(_) => None,
        })
        .find_map(find_handle)
}

fn display_value_from_handle(handle: &RuntimeHandle, role: &str) -> Result<BoundOperand> {
    if let Some(value) = handle.debug_value.clone() {
        return Ok(value);
    }
    bail!("{role} {} has no display debug value", handle.operand_index)
}

/// How an instruction leaves, read off the p-code its constructors build.
///
/// The whole constructor tree is examined, not just the instruction's
/// top-level constructor. Where an architecture spells the flow op in the
/// top constructor -- x86's `CALL` -- either would do; where it delegates to
/// a subtable, only the tree has it. ARM does delegate: a Thumb `bl`'s
/// `Call` op is emitted by a sub-constructor, so reading only the top
/// constructor classified *every* ARM instruction as `None`, and function
/// discovery's sweep found no call or jump targets in any ARM binary.
pub(super) fn flow_kind_for_state(state: &RuntimeConstructState) -> DecodedFlowKind {
    match template_flow(state) {
        TemplateFlow::None => DecodedFlowKind::None,
        TemplateFlow::Jump => DecodedFlowKind::Jump,
        TemplateFlow::ConditionalJump => DecodedFlowKind::ConditionalJump,
        TemplateFlow::Call => DecodedFlowKind::Call,
        TemplateFlow::Return => DecodedFlowKind::Return,
    }
}

// The declaration order gives the precedence across the entire bound tree.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TemplateFlow {
    None,
    Jump,
    ConditionalJump,
    Call,
    Return,
}

/// The flow ops of a whole constructor tree, before they are combined.
#[derive(Clone, Copy)]
struct TemplateFlowFacts {
    /// The strongest flow op that leaves the instruction.
    flow: TemplateFlow,
    /// Some branch targets `inst_next`: the instruction can skip the rest of
    /// its own semantics and fall through.
    branches_to_fall_through: bool,
    /// Some constructor in the tree emits a `CALL`/`CALLIND` op, even if a
    /// guarded `RETURN` also makes `Return` the stronger flow op.
    has_call: bool,
}

fn template_flow(state: &RuntimeConstructState) -> TemplateFlow {
    let facts = template_flow_facts(state);
    match facts.flow {
        // A jump that a skip-to-`inst_next` guard can bypass also falls
        // through: ARM `addls pc, pc, r0, lsl #2` / `ldrls pc, [...]` switch
        // dispatch, a predicated `b`, x86 `rep movs` re-running itself.
        TemplateFlow::Jump if facts.branches_to_fall_through => TemplateFlow::ConditionalJump,
        // SPARC spells a call as `call target; if (didrestore == 0) goto
        // inst_next; return [o7]`: a normal call falls through to the next
        // instruction after its delay slot, and only a delay slot that
        // overwrote o7 turns it into a call/return. It is still a call
        // instruction, not an unconditional return.
        TemplateFlow::Return if facts.has_call && facts.branches_to_fall_through => {
            TemplateFlow::Call
        }
        flow => flow,
    }
}

/// Whether `op` branches to the address of the next instruction.
///
/// `inst_next` is the instruction's own fall-through, so such a branch never
/// leaves the instruction's straight-line flow: it only skips the rest of the
/// instruction's semantics. That is how SLEIGH spells predication -- ARM's
/// `COND` and Thumb's `ItCond` are `if (!cc) goto inst_next;`, as is x86
/// `CMOVcc`'s guard -- so it says nothing about where control goes next.
fn branches_to_fall_through(op: &CompiledOpTpl) -> bool {
    matches!(
        op.opcode,
        CompiledOpTplOpcode::Branch | CompiledOpTplOpcode::CBranch
    ) && matches!(
        op.inputs.first(),
        Some(CompiledVarnodeTpl::Varnode { offset, .. })
            if matches!(**offset, CompiledConstTpl::InstNext)
    )
}

/// Whether `op` branches to a label of its own constructor (`goto <done>`).
///
/// The destination is a p-code op index relative to the branch, not an
/// address: the branch loops or skips inside the instruction's semantics
/// (x86 `BSF`'s bit scan, a NEON lane loop) and never reaches another
/// instruction, so it is not machine control flow.
fn branches_within_instruction(op: &CompiledOpTpl) -> bool {
    matches!(
        op.opcode,
        CompiledOpTplOpcode::Branch | CompiledOpTplOpcode::CBranch
    ) && matches!(
        op.inputs.first(),
        Some(CompiledVarnodeTpl::Varnode { offset, .. })
            if matches!(**offset, CompiledConstTpl::Relative { .. })
    )
}

fn template_flow_facts(state: &RuntimeConstructState) -> TemplateFlowFacts {
    let mut facts = TemplateFlowFacts {
        flow: TemplateFlow::None,
        branches_to_fall_through: false,
        has_call: false,
    };
    for op in &state.constructor_template.ops {
        if branches_to_fall_through(op) {
            facts.branches_to_fall_through = true;
            continue;
        }
        if branches_within_instruction(op) {
            continue;
        }
        let candidate = match op.opcode {
            CompiledOpTplOpcode::Return => TemplateFlow::Return,
            CompiledOpTplOpcode::Call | CompiledOpTplOpcode::CallInd => TemplateFlow::Call,
            CompiledOpTplOpcode::CBranch => TemplateFlow::ConditionalJump,
            CompiledOpTplOpcode::Branch | CompiledOpTplOpcode::BranchInd => TemplateFlow::Jump,
            _ => continue,
        };
        if candidate == TemplateFlow::Call {
            facts.has_call = true;
        }
        facts.flow = facts.flow.max(candidate);
    }
    for child in state
        .handles
        .iter()
        .filter_map(|handle| handle.subtable_state.as_deref())
    {
        let child = template_flow_facts(child);
        facts.flow = facts.flow.max(child.flow);
        facts.branches_to_fall_through |= child.branches_to_fall_through;
        facts.has_call |= child.has_call;
    }
    facts
}

fn flow_reference_kind(flow_kind: DecodedFlowKind) -> Option<DecodedReferenceKind> {
    match flow_kind {
        DecodedFlowKind::Call => Some(DecodedReferenceKind::CallTarget),
        DecodedFlowKind::Jump | DecodedFlowKind::ConditionalJump => {
            Some(DecodedReferenceKind::BranchTarget)
        }
        _ => None,
    }
}

fn rip_relative_target_from_memory(
    address: u64,
    length: usize,
    operand: &BoundOperand,
) -> Option<u64> {
    let BoundOperand::Memory {
        displacement,
        absolute,
        rip_relative: true,
        ..
    } = operand
    else {
        return None;
    };
    absolute.or_else(|| {
        instruction_end_address(address, length).and_then(|base| add_signed(base, *displacement))
    })
}

pub(super) fn first_flow_target(
    state: &RuntimeConstructState,
    address: u64,
    length: usize,
    flow_kind: DecodedFlowKind,
) -> Option<u64> {
    if flow_reference_kind(flow_kind).is_none() {
        return None;
    }
    first_relative_target(state).or_else(|| first_rip_relative_flow_target(state, address, length))
}

fn first_rip_relative_flow_target(
    state: &RuntimeConstructState,
    address: u64,
    length: usize,
) -> Option<u64> {
    first_rip_relative_memory(state)
        .and_then(|operand| rip_relative_target_from_memory(address, length, operand))
        .or_else(|| {
            state.handles.iter().find_map(|handle| {
                handle
                    .debug_value
                    .as_ref()
                    .and_then(|operand| rip_relative_target_from_memory(address, length, operand))
                    .or_else(|| {
                        handle.subtable_state.as_deref().and_then(|child| {
                            first_rip_relative_flow_target(child, address, length)
                        })
                    })
            })
        })
}

pub(super) fn disasm_mnemonic(state: &RuntimeConstructState) -> String {
    if !state.mnemonic.contains('^') && !state.mnemonic.bytes().any(|b| b.is_ascii_uppercase()) {
        return state.mnemonic.clone();
    }
    state.mnemonic.replace('^', "").to_ascii_lowercase()
}

pub(super) fn render_instruction_display(
    state: &RuntimeConstructState,
) -> Result<(String, String)> {
    if state.display_template.pieces.is_empty() {
        let body = if state.operands.is_empty() {
            state
                .handles
                .iter()
                .filter_map(|handle| handle.debug_value.as_ref())
                .map(format_operand)
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            state
                .operands
                .iter()
                .map(format_operand)
                .collect::<Vec<_>>()
                .join(", ")
        };
        return Ok((disasm_mnemonic(state), body));
    }

    let (mnemonic, body) = render_display_template_parts(state)?;
    let mnemonic = if mnemonic.is_empty() {
        disasm_mnemonic(state)
    } else {
        mnemonic.replace('^', "").to_ascii_lowercase()
    };
    Ok((mnemonic, body))
}

/// Same result as [`render_instruction_display`]'s first element, but never
/// renders the operand body -- for callers that only need the mnemonic
/// (e.g. function-discovery's control-flow-shape validation, which checks
/// `mnemonic.is_empty()`/`"invalid"` and never reads operand text). Operand
/// rendering recurses through subtable handles building a full display
/// string (memory operands, scaled indices, etc.) and is the more
/// expensive half of `render_instruction_display` -- skipping it here
/// avoids that work and its string allocations entirely, not just the
/// allocation for the field that would have held the result.
pub(super) fn render_mnemonic_only(state: &RuntimeConstructState) -> Result<String> {
    if state.display_template.pieces.is_empty() {
        return Ok(disasm_mnemonic(state));
    }
    let mnemonic = render_display_template_mnemonic_only(state)?;
    Ok(if mnemonic.is_empty() {
        disasm_mnemonic(state)
    } else {
        mnemonic.replace('^', "").to_ascii_lowercase()
    })
}

fn render_display_template_mnemonic_only(state: &RuntimeConstructState) -> Result<String> {
    if let Some(flow_index) = state.display_template.flowthru_operand_index {
        if let Some(child) = state
            .handles
            .get(flow_index)
            .and_then(|handle| handle.subtable_state.as_deref())
        {
            return render_display_template_mnemonic_only(child);
        }
    }
    let split = display_template_split_index(state)?;
    render_display_pieces(state, &state.display_template.pieces[..split])
}

pub(super) fn render_display_template_parts(
    state: &RuntimeConstructState,
) -> Result<(String, String)> {
    if let Some(flow_index) = state.display_template.flowthru_operand_index {
        if let Some(child) = state
            .handles
            .get(flow_index)
            .and_then(|handle| handle.subtable_state.as_deref())
        {
            return render_display_template_parts(child);
        }
    }

    let split = display_template_split_index(state)?;
    let mnemonic = render_display_pieces(state, &state.display_template.pieces[..split])?;
    let body = if state.display_template.first_whitespace.is_some()
        && split < state.display_template.pieces.len()
    {
        render_display_pieces(state, &state.display_template.pieces[split + 1..])?
    } else {
        String::new()
    };
    Ok((mnemonic, body))
}

fn display_template_split_index(state: &RuntimeConstructState) -> Result<usize> {
    match state.display_template.first_whitespace {
        Some(index) if index <= state.display_template.pieces.len() => Ok(index),
        Some(index) => bail!(
            "display template first_whitespace {index} exceeds piece count {} for constructor {}",
            state.display_template.pieces.len(),
            state.constructor_id
        ),
        None => Ok(state.display_template.pieces.len()),
    }
}

pub(super) fn render_display_pieces(
    state: &RuntimeConstructState,
    pieces: &[crate::compiler::CompiledDisplayPiece],
) -> Result<String> {
    let mut rendered = String::new();
    for piece in pieces {
        match piece {
            crate::compiler::CompiledDisplayPiece::Literal(literal) => rendered.push_str(literal),
            crate::compiler::CompiledDisplayPiece::OperandRef(index) => {
                rendered.push_str(&render_operand_display(state, *index)?);
            }
        }
    }
    Ok(rendered)
}

pub(super) fn render_operand_display(
    state: &RuntimeConstructState,
    operand_index: usize,
) -> Result<String> {
    let Some(handle) = state.handles.get(operand_index) else {
        bail!(
            "display operand {operand_index} is missing for constructor {}",
            state.constructor_id
        );
    };
    if let Some(child) = handle.subtable_state.as_deref() {
        if let Some(name) = register_named_by_export(child) {
            return Ok(name);
        }
        let (mnemonic, body) = render_display_template_parts(child)?;
        return Ok(if body.is_empty() {
            mnemonic
        } else {
            format!("{mnemonic} {body}")
        });
    }
    let display_kind = state
        .display_operands
        .get(operand_index)
        .map(|operand| &operand.kind);
    let value = display_value_from_handle(handle, "display operand")?;
    Ok(format_operand_with_display_kind(&value, display_kind))
}

/// The register a subtable operand exports, when its own display is only the
/// number that computes it.
///
/// `reg is A_BITS_0_3 [ reg = (A_BITS_0_3 * 4) + 0x1000; ] { export
/// *[register]:4 reg; }` displays `reg` -- `0x1000` -- yet exports `v0`.
/// Ghidra lists the exported varnode; so does this. A subtable whose display
/// is anything but that one number (text around it, a name table) keeps its
/// own.
fn register_named_by_export(child: &RuntimeConstructState) -> Option<String> {
    let template = &child.display_template;
    let [crate::compiler::CompiledDisplayPiece::OperandRef(index)] = template.pieces.as_slice()
    else {
        return None;
    };
    // A bare number: its value is an immediate and no name table or value map
    // stands between it and the printed text.
    let shows_a_number = matches!(
        child
            .display_operands
            .get(*index)
            .map(|operand| &operand.kind),
        Some(
            crate::compiler::CompiledDisplayOperandKind::Generic
                | crate::compiler::CompiledDisplayOperandKind::ValueHex
        )
    ) && matches!(
        child
            .handles
            .get(*index)
            .and_then(|handle| handle.debug_value.as_ref()),
        Some(BoundOperand::Immediate { .. })
    );
    if !shows_a_number {
        return None;
    }
    match child.exported_handle.as_ref()?.debug_value.as_ref()? {
        BoundOperand::NamedVarnode {
            name,
            display_index: None,
            ..
        } => Some(name.to_string()),
        _ => None,
    }
}

pub(super) fn format_operand(operand: &BoundOperand) -> String {
    format_operand_with_display_kind(operand, None)
}

pub(super) fn format_operand_with_display_kind(
    operand: &BoundOperand,
    display_kind: Option<&crate::compiler::CompiledDisplayOperandKind>,
) -> String {
    if let Some(kind) = display_kind {
        match kind {
            crate::compiler::CompiledDisplayOperandKind::NameTable(names)
            | crate::compiler::CompiledDisplayOperandKind::VarnodeList(names) => {
                if let Some(index) = operand_display_index(operand) {
                    if let Some(name) = names.get(index) {
                        return name.clone();
                    }
                }
            }
            crate::compiler::CompiledDisplayOperandKind::ValueMap(values) => {
                // A value-map operand bound as an immediate already *holds* its
                // mapped value: `SlaValueMap` reads the raw field and looks the
                // table up at decode time. Indexing the table again applies the
                // attach twice. With x86's `attach values ss [1 2 4 8]`, a SIB
                // scale of 1 printed as `*0x2` and 2 as `*0x4`, while 4 and 8
                // landed out of range and came out right by accident.
                //
                // Other bindings (a register or named varnode) carry the raw
                // selector, and those still need the lookup.
                if matches!(operand, BoundOperand::Immediate { .. }) {
                    if let Some(value) = operand_display_value(operand) {
                        return format_signed_hex(value);
                    }
                }
                if let Some(index) = operand_display_index(operand) {
                    if let Some(value) = values.get(index) {
                        return format_signed_hex(*value);
                    }
                }
            }
            crate::compiler::CompiledDisplayOperandKind::ValueHex => {
                if let Some(value) = operand_display_value(operand) {
                    return format_signed_hex(value);
                }
            }
            crate::compiler::CompiledDisplayOperandKind::Generic
            | crate::compiler::CompiledDisplayOperandKind::Subtable => {}
        }
    }

    match operand {
        BoundOperand::Register { index, size } => format!("reg{size}_{index}"),
        BoundOperand::NamedVarnode { name, .. } => name.to_string(),
        BoundOperand::Immediate { value, .. } => format!("0x{value:x}"),
        BoundOperand::Relative { target } => format!("0x{target:x}"),
        BoundOperand::Memory {
            base,
            index,
            scale,
            displacement,
            rip_relative,
            ..
        } => {
            let base = base
                .map(|value| format!("reg8_{value}"))
                .unwrap_or_else(|| "none".to_string());
            let index = index
                .map(|value| format!("reg8_{value}"))
                .unwrap_or_else(|| "none".to_string());
            format!(
                "mem[base={base},index={index},scale={scale},disp={displacement},rip={rip_relative}]"
            )
        }
    }
}

pub(super) fn operand_display_index(operand: &BoundOperand) -> Option<usize> {
    match operand {
        BoundOperand::Immediate { value, .. } => display_table_index_from_u64(*value),
        BoundOperand::Register { index, .. } => display_table_index_from_u8(*index),
        BoundOperand::NamedVarnode { display_index, .. } => {
            display_index.and_then(display_table_index_from_u32)
        }
        BoundOperand::Relative { target } => display_table_index_from_u64(*target),
        BoundOperand::Memory {
            absolute,
            displacement,
            ..
        } => match absolute {
            Some(value) => display_table_index_from_u64(*value),
            None => display_table_index_from_i64(*displacement),
        },
    }
}

pub(super) fn operand_display_value(operand: &BoundOperand) -> Option<i64> {
    match operand {
        BoundOperand::Immediate { value, .. } => display_value_from_u64(*value),
        BoundOperand::Register { index, .. } => Some(i64::from(*index)),
        BoundOperand::NamedVarnode { display_index, .. } => display_index.map(i64::from),
        BoundOperand::Relative { target } => display_value_from_u64(*target),
        BoundOperand::Memory {
            absolute,
            displacement,
            ..
        } => match absolute {
            Some(value) => display_value_from_u64(*value),
            None => Some(*displacement),
        },
    }
}

fn display_table_index_from_u64(value: u64) -> Option<usize> {
    match usize::try_from(value) {
        Ok(index) => Some(index),
        Err(_) => None,
    }
}

fn display_table_index_from_u32(value: u32) -> Option<usize> {
    match usize::try_from(value) {
        Ok(index) => Some(index),
        Err(_) => None,
    }
}

fn display_table_index_from_u8(value: u8) -> Option<usize> {
    Some(usize::from(value))
}

fn display_table_index_from_i64(value: i64) -> Option<usize> {
    if value < 0 {
        return None;
    }
    display_table_index_from_u64(value.unsigned_abs())
}

fn display_value_from_u64(value: u64) -> Option<i64> {
    match i64::try_from(value) {
        Ok(value) => Some(value),
        Err(_) => None,
    }
}

pub(super) fn format_signed_hex(value: i64) -> String {
    if value >= 0 {
        let value = value.unsigned_abs();
        format!("0x{value:x}")
    } else {
        format!("-0x{:x}", value.unsigned_abs())
    }
}

pub(super) fn decoded_references(
    address: u64,
    length: usize,
    flow_kind: DecodedFlowKind,
    handles: &[RuntimeHandle],
) -> Vec<DecodedReference> {
    let mut refs = Vec::new();
    let flow_target_kind = flow_reference_kind(flow_kind);
    let mut immediate_call_references = Vec::new();
    for (operand_index, handle) in handles.iter().enumerate() {
        if let Some(reference) = handle.subtable_state.as_deref().and_then(|state| {
            reference_from_subtable_state(address, length, flow_kind, operand_index, state).or_else(
                || {
                    instruction_relative_reference_from_handle(
                        operand_index,
                        handle,
                        state,
                        flow_kind,
                    )
                },
            )
        }) {
            refs.push(reference);
            continue;
        }
        let Some(operand) = handle.debug_value.as_ref() else {
            continue;
        };
        match operand {
            BoundOperand::Relative { target } => {
                let kind = match flow_kind {
                    DecodedFlowKind::Call => DecodedReferenceKind::CallTarget,
                    DecodedFlowKind::Jump | DecodedFlowKind::ConditionalJump => {
                        DecodedReferenceKind::BranchTarget
                    }
                    _ => continue,
                };
                refs.push(DecodedReference {
                    target: *target,
                    kind,
                    operand_index,
                });
            }
            BoundOperand::Memory {
                base,
                index,
                displacement,
                rip_relative,
                absolute,
                ..
            } => {
                let subtable_relative_target = handles
                    .get(operand_index)
                    .and_then(|handle| handle.subtable_state.as_deref())
                    .and_then(first_relative_target)
                    .or_else(|| {
                        absolute.and_then(|target| {
                            handles
                                .get(operand_index)
                                .and_then(|handle| handle.subtable_state.as_deref())
                                .and_then(|state| first_materialized_address_target(state, target))
                        })
                    })
                    .or_else(|| {
                        absolute.and_then(|target| {
                            handles.iter().find_map(|handle| {
                                let relative = handle
                                    .subtable_state
                                    .as_deref()
                                    .and_then(first_relative_target)?;
                                (relative == target).then_some(relative)
                            })
                        })
                    })
                    .or_else(|| {
                        absolute.and_then(|target| {
                            handles.iter().find_map(|handle| {
                                let state = handle.subtable_state.as_deref()?;
                                first_materialized_address_target(state, target)
                            })
                        })
                    });
                let is_rip_relative = *rip_relative || subtable_relative_target.is_some();
                let target = if is_rip_relative {
                    subtable_relative_target.or(*absolute).or_else(|| {
                        instruction_end_address(address, length)
                            .and_then(|base| add_signed(base, *displacement))
                    })
                } else if *displacement > 0 {
                    Some(displacement.unsigned_abs())
                } else {
                    None
                };
                if let Some(target) = target {
                    let kind = flow_reference_kind(flow_kind).unwrap_or_else(|| {
                        if is_rip_relative {
                            DecodedReferenceKind::RipRelativeAddress
                        } else if base.is_none() && index.is_none() {
                            DecodedReferenceKind::MemoryAddress
                        } else {
                            DecodedReferenceKind::MemoryAddress
                        }
                    });
                    refs.push(DecodedReference {
                        target,
                        kind,
                        operand_index,
                    });
                }
            }
            BoundOperand::Immediate { value, .. } if *value != 0 => {
                // A control-flow constructor can also expose scalar selector
                // or condition operands. Defer immediate flow references
                // until explicit Relative/Memory/subtable targets are known;
                // those targets are stronger evidence than the instruction's
                // flow kind alone. The restricted immediate fallback below
                // retains resolved calls whose target is represented as an
                // immediate.
                let reference = DecodedReference {
                    target: *value,
                    kind: flow_target_kind.unwrap_or(DecodedReferenceKind::ImmediateAddress),
                    operand_index,
                };
                if flow_kind == DecodedFlowKind::Call {
                    immediate_call_references.push(reference);
                } else if flow_target_kind.is_none() {
                    refs.push(reference);
                }
            }
            _ => {}
        }
    }
    // Immediate-only fallback is useful for resolved direct calls, whose
    // constructor carries call semantics. A Jump classification alone does
    // not prove that an immediate is its destination: terminal instructions
    // can pass scalar operands to a userop and then emit an indirect branch.
    // Direct branch targets must use one of the address-bearing forms above.
    if flow_kind == DecodedFlowKind::Call
        && !refs
            .iter()
            .any(|reference| Some(reference.kind) == flow_target_kind)
    {
        refs.extend(immediate_call_references);
    }
    refs
}

fn instruction_relative_reference_from_handle(
    operand_index: usize,
    handle: &RuntimeHandle,
    state: &RuntimeConstructState,
    flow_kind: DecodedFlowKind,
) -> Option<DecodedReference> {
    let target = match handle.debug_value.as_ref() {
        Some(BoundOperand::Immediate { value, .. }) => Some(*value),
        Some(BoundOperand::Memory { absolute, .. }) => *absolute,
        _ => handle
            .fixed
            .offset_space
            .is_none()
            .then_some(handle.fixed.offset_offset),
    }?;
    if !state_materializes_pc_relative_value(state, target) {
        return None;
    }
    let kind = flow_reference_kind(flow_kind).unwrap_or(DecodedReferenceKind::RipRelativeAddress);
    Some(DecodedReference {
        target,
        kind,
        operand_index,
    })
}

fn reference_from_subtable_state(
    address: u64,
    length: usize,
    flow_kind: DecodedFlowKind,
    operand_index: usize,
    state: &RuntimeConstructState,
) -> Option<DecodedReference> {
    if let Some(BoundOperand::Memory {
        displacement,
        absolute,
        ..
    }) = first_rip_relative_memory(state)
    {
        let target = absolute.or_else(|| {
            instruction_end_address(address, length)
                .and_then(|base| add_signed(base, *displacement))
        })?;
        let kind =
            flow_reference_kind(flow_kind).unwrap_or(DecodedReferenceKind::RipRelativeAddress);
        return Some(DecodedReference {
            target,
            kind,
            operand_index,
        });
    }

    let target = first_relative_target(state)?;
    let kind = match flow_kind {
        DecodedFlowKind::Call => DecodedReferenceKind::CallTarget,
        DecodedFlowKind::Jump | DecodedFlowKind::ConditionalJump => {
            DecodedReferenceKind::BranchTarget
        }
        _ => DecodedReferenceKind::RipRelativeAddress,
    };
    Some(DecodedReference {
        target,
        kind,
        operand_index,
    })
}

fn state_materializes_pc_relative_value(state: &RuntimeConstructState, target: u64) -> bool {
    state.handles.iter().any(|handle| {
        (operand_spec_uses_pc_relative_expression(&handle.spec)
            && handle_debug_value_matches_address(handle, target))
            || handle
                .subtable_state
                .as_deref()
                .is_some_and(|state| state_materializes_pc_relative_value(state, target))
    })
}

fn handle_debug_value_matches_address(handle: &RuntimeHandle, target: u64) -> bool {
    let debug_value_matches = match handle.debug_value.as_ref() {
        Some(BoundOperand::Immediate { value, .. }) => *value == target,
        Some(BoundOperand::Relative { target: value }) => *value == target,
        Some(BoundOperand::Memory {
            absolute: Some(value),
            ..
        }) => *value == target,
        _ => false,
    };
    debug_value_matches
        || (handle.fixed.offset_space.is_none() && handle.fixed.offset_offset == target)
}

fn operand_spec_uses_pc_relative_expression(spec: &CompiledOperandSpec) -> bool {
    match spec {
        CompiledOperandSpec::SlaVarnodeListExpression { expr, .. }
        | CompiledOperandSpec::SlaValueMapExpression { expr, .. }
        | CompiledOperandSpec::SlaPatternExpression { expr, .. } => {
            pattern_expression_uses_instruction_address(expr)
        }
        _ => false,
    }
}

fn pattern_expression_uses_instruction_address(expr: &CompiledPatternExpression) -> bool {
    match expr {
        CompiledPatternExpression::InstStart
        | CompiledPatternExpression::InstNext
        | CompiledPatternExpression::InstNext2 => true,
        CompiledPatternExpression::Add(lhs, rhs)
        | CompiledPatternExpression::Sub(lhs, rhs)
        | CompiledPatternExpression::Mul(lhs, rhs)
        | CompiledPatternExpression::Div(lhs, rhs)
        | CompiledPatternExpression::LeftShift(lhs, rhs)
        | CompiledPatternExpression::RightShift(lhs, rhs)
        | CompiledPatternExpression::And(lhs, rhs)
        | CompiledPatternExpression::Or(lhs, rhs)
        | CompiledPatternExpression::Xor(lhs, rhs) => {
            pattern_expression_uses_instruction_address(lhs)
                || pattern_expression_uses_instruction_address(rhs)
        }
        CompiledPatternExpression::Negate(inner) | CompiledPatternExpression::Not(inner) => {
            pattern_expression_uses_instruction_address(inner)
        }
        _ => false,
    }
}

pub(super) fn first_rip_relative_memory(state: &RuntimeConstructState) -> Option<&BoundOperand> {
    let found = if state.operands.is_empty() {
        state
            .handles
            .iter()
            .filter_map(|handle| handle.debug_value.as_ref())
            .find(|operand| {
                matches!(
                    operand,
                    BoundOperand::Memory {
                        rip_relative: true,
                        ..
                    }
                )
            })
    } else {
        state.operands.iter().find(|operand| {
            matches!(
                operand,
                BoundOperand::Memory {
                    rip_relative: true,
                    ..
                }
            )
        })
    };
    found.or_else(|| {
        state.handles.iter().find_map(|handle| {
            handle
                .subtable_state
                .as_deref()
                .and_then(first_rip_relative_memory)
        })
    })
}

pub(super) fn first_relative_target(state: &RuntimeConstructState) -> Option<u64> {
    let found = if state.operands.is_empty() {
        None
    } else {
        state.operands.iter().find_map(|operand| match operand {
            BoundOperand::Relative { target } => Some(*target),
            _ => None,
        })
    };
    found.or_else(|| {
        state.handles.iter().find_map(|handle| {
            if let Some(BoundOperand::Relative { target }) = handle.debug_value.as_ref() {
                return Some(*target);
            }
            handle
                .subtable_state
                .as_deref()
                .and_then(first_relative_target)
        })
    })
}

fn first_materialized_address_target(state: &RuntimeConstructState, target: u64) -> Option<u64> {
    let match_target = |operand: &BoundOperand| match operand {
        BoundOperand::Immediate { value, .. } if *value == target => Some(target),
        BoundOperand::Memory {
            absolute: Some(value),
            ..
        } if *value == target => Some(target),
        _ => None,
    };
    let found = if state.operands.is_empty() {
        state
            .handles
            .iter()
            .filter_map(|handle| handle.debug_value.as_ref())
            .find_map(match_target)
    } else {
        state.operands.iter().find_map(match_target)
    };
    found.or_else(|| {
        state.handles.iter().find_map(|handle| {
            handle
                .subtable_state
                .as_deref()
                .and_then(|state| first_materialized_address_target(state, target))
        })
    })
}

pub(super) fn add_signed(base: u64, delta: i64) -> Option<u64> {
    if delta >= 0 {
        base.checked_add(nonnegative_i64_to_u64(delta))
    } else {
        base.checked_sub(delta.unsigned_abs())
    }
}

fn instruction_end_address(address: u64, length: usize) -> Option<u64> {
    address.checked_add(usize_to_u64(length)?)
}

fn nonnegative_i64_to_u64(value: i64) -> u64 {
    debug_assert!(value >= 0);
    value.unsigned_abs()
}

fn usize_to_u64(value: usize) -> Option<u64> {
    match u64::try_from(value) {
        Ok(value) => Some(value),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::{CompiledConstructorTemplate, CompiledDisplayTemplate};

    #[test]
    fn nested_template_flow_uses_global_precedence() {
        use std::sync::Arc;

        let mut root = state_with_display(Vec::new(), Vec::new());
        assert_eq!(flow_kind_for_state(&root), DecodedFlowKind::None);

        for (opcode, expected) in [
            (CompiledOpTplOpcode::BranchInd, DecodedFlowKind::Jump),
            (
                CompiledOpTplOpcode::CBranch,
                DecodedFlowKind::ConditionalJump,
            ),
            (CompiledOpTplOpcode::CallInd, DecodedFlowKind::Call),
            (CompiledOpTplOpcode::Return, DecodedFlowKind::Return),
        ] {
            let mut child = state_with_display(Vec::new(), Vec::new());
            Arc::make_mut(&mut Arc::make_mut(&mut child.constructor).constructor_template)
                .ops
                .push(CompiledOpTpl {
                    sla_raw_pcode_opcode: 0,
                    opcode,
                    output: None,
                    inputs: Vec::new(),
                    label: None,
                });
            let mut operand = handle(BoundOperand::Relative { target: 0x1234 });
            operand.subtable_state = Some(Box::new(child));
            root.handles.push(operand);
            assert_eq!(flow_kind_for_state(&root), expected);
        }
    }

    #[test]
    fn display_renderer_has_no_zero_bound_operand_fallback() {
        let source = include_str!("display.rs");
        let dummy_immediate_fallback = ["unwrap_or", "(BoundOperand::Immediate"].concat();
        let dummy_zero_size = ["encoded_size: ", "0"].concat();
        let fixed_handle_fallback = ["bound_operand", "from_fixed_handle"].join("_");
        let whitespace_len_fallback = "first_whitespace\n        .unwrap_or";
        let lossy_display_index_cast = ["value", "as", "usize"].join(" ");
        let lossy_display_value_cast = ["value", "as", "i64"].join(" ");
        let lossy_reference_length_cast = ["length", "as", "u64"].join(" ");
        let lossy_signed_hex_cast = ["value", "as", "u64"].join(" ");
        let silent_delta_conversion = ["u64::try_from(delta)", ".ok()?"].join("");
        let silent_length_conversion = ["u64::try_from(length)", ".ok()?"].join("");
        let silent_displacement_conversion = ["u64::try_from(*displacement)", ".ok()"].join("");
        let silent_nonnegative_conversion = ["u64::try_from(value)", ".ok()"].join("");

        assert!(
            !source.contains(&dummy_immediate_fallback),
            "display rendering must fail on unresolved handles instead of inventing dummy immediates"
        );
        assert!(
            !source.contains(&dummy_zero_size),
            "display rendering must not materialize zero-size dummy operands"
        );
        assert!(
            !source.contains(&fixed_handle_fallback),
            "display rendering must use decoded debug operands, not fixed-handle BoundOperand fallback"
        );
        assert!(
            !source.contains(whitespace_len_fallback),
            "display rendering must validate first_whitespace instead of silently slicing at pieces.len()"
        );
        assert!(
            !source.contains(&lossy_display_index_cast)
                && !source.contains(&lossy_display_value_cast),
            "display rendering must not truncate display table indexes or values with lossy casts"
        );
        assert!(
            !source.contains(&lossy_reference_length_cast),
            "display reference extraction must not cast instruction lengths through unchecked u64 conversion"
        );
        assert!(
            !source.contains(&lossy_signed_hex_cast)
                && !source.contains(&silent_delta_conversion)
                && !source.contains(&silent_length_conversion)
                && !source.contains(&silent_displacement_conversion)
                && !source.contains(&silent_nonnegative_conversion),
            "display reference extraction must name signed/length conversions before address arithmetic"
        );
    }

    #[test]
    fn nonnegative_signed_reference_offsets_convert_without_silent_drop() {
        assert_eq!(nonnegative_i64_to_u64(0), 0);
        assert_eq!(nonnegative_i64_to_u64(0x1234), 0x1234);
        assert_eq!(nonnegative_i64_to_u64(i64::MAX), i64::MAX as u64);
    }

    #[test]
    fn display_renderer_has_no_decoded_cc_mnemonic_table() {
        let source = include_str!("display.rs");
        let cc_mnemonic_symbol = ["jcc", "_mnemonic"].concat();
        let decoded_cc_field = ["condition", "_code"].concat();
        assert!(
            !source.contains(&cc_mnemonic_symbol),
            "display rendering must come from SLEIGH display templates, not a condition-code table"
        );
        assert!(
            !source.contains(&decoded_cc_field),
            "display rendering must not carry decoded condition-code side channels"
        );
    }

    #[test]
    fn exported_direct_memory_display_uses_referenced_display_operand_only() {
        let exported = handle(BoundOperand::Memory {
            base: None,
            index: None,
            scale: 1,
            displacement: 0x3000,
            rip_relative: false,
            absolute: Some(0x3000),
            size: 8,
        });
        let unreferenced_rip = handle(BoundOperand::Memory {
            base: None,
            index: None,
            scale: 1,
            displacement: 4,
            rip_relative: true,
            absolute: Some(0x2000),
            size: 8,
        });
        let referenced_relative = handle(BoundOperand::Relative { target: 0x3000 });
        let state = state_with_display(
            vec![
                crate::compiler::CompiledDisplayPiece::OperandRef(1),
                crate::compiler::CompiledDisplayPiece::Literal(" ".to_string()),
            ],
            vec![unreferenced_rip, referenced_relative],
        );

        let value =
            display_value_for_exported_handle(&exported, &state).expect("exported display value");

        assert!(matches!(
            value,
            BoundOperand::Memory {
                rip_relative: true,
                absolute: Some(0x3000),
                ..
            }
        ));
    }

    #[test]
    fn exported_direct_memory_display_uses_referenced_child_display_operand() {
        let exported = handle(BoundOperand::Memory {
            base: None,
            index: None,
            scale: 1,
            displacement: 0x4000,
            rip_relative: false,
            absolute: Some(0x4000),
            size: 8,
        });
        let child = state_with_display(
            vec![crate::compiler::CompiledDisplayPiece::OperandRef(0)],
            vec![handle(BoundOperand::Memory {
                base: None,
                index: None,
                scale: 1,
                displacement: -8,
                rip_relative: true,
                absolute: Some(0x4000),
                size: 8,
            })],
        );
        let parent_operand = RuntimeHandle {
            subtable_state: Some(Box::new(child)),
            ..handle(BoundOperand::Immediate {
                value: 0,
                encoded_size: 1,
                signed: false,
            })
        };
        let state = state_with_display(
            vec![crate::compiler::CompiledDisplayPiece::OperandRef(0)],
            vec![parent_operand],
        );

        let value =
            display_value_for_exported_handle(&exported, &state).expect("exported display value");

        assert!(matches!(
            value,
            BoundOperand::Memory {
                rip_relative: true,
                absolute: Some(0x4000),
                ..
            }
        ));
    }

    #[test]
    fn rip_relative_reference_uses_checked_instruction_end_address() {
        let refs = decoded_references(
            0x1000,
            4,
            DecodedFlowKind::None,
            &[handle(BoundOperand::Memory {
                base: None,
                index: None,
                scale: 1,
                displacement: -4,
                rip_relative: true,
                absolute: None,
                size: 8,
            })],
        );

        assert_eq!(
            refs,
            vec![DecodedReference {
                target: 0x1000,
                kind: DecodedReferenceKind::RipRelativeAddress,
                operand_index: 0,
            }]
        );
    }

    #[test]
    fn conditional_branch_scalar_immediate_is_not_an_extra_target() {
        let target = 0x1084;
        let condition = handle(BoundOperand::Immediate {
            value: 1,
            encoded_size: 1,
            signed: false,
        });
        let branch_target = handle(BoundOperand::Relative { target });

        for (handles, target_operand_index) in [
            (vec![branch_target.clone(), condition.clone()], 0),
            (vec![condition, branch_target], 1),
        ] {
            let refs = decoded_references(0x1000, 4, DecodedFlowKind::ConditionalJump, &handles);

            assert_eq!(
                refs,
                vec![DecodedReference {
                    target,
                    kind: DecodedReferenceKind::BranchTarget,
                    operand_index: target_operand_index,
                }]
            );
        }
    }

    #[test]
    fn conditional_flow_without_address_bearing_target_does_not_promote_scalars() {
        let immediate = |value| {
            handle(BoundOperand::Immediate {
                value,
                encoded_size: 1,
                signed: false,
            })
        };

        for handles in [vec![immediate(6), immediate(4)], vec![immediate(4)]] {
            assert!(
                decoded_references(0x1000, 4, DecodedFlowKind::ConditionalJump, &handles,)
                    .is_empty()
            );
        }
    }

    #[test]
    fn immediate_only_flow_target_remains_a_reference() {
        let target = 0x1234;
        let refs = decoded_references(
            0x1000,
            4,
            DecodedFlowKind::Call,
            &[handle(BoundOperand::Immediate {
                value: target,
                encoded_size: 4,
                signed: false,
            })],
        );

        assert_eq!(
            refs,
            vec![DecodedReference {
                target,
                kind: DecodedReferenceKind::CallTarget,
                operand_index: 0,
            }]
        );
    }

    #[test]
    fn immediate_only_jump_operand_is_not_promoted_to_a_target() {
        let trap_code = handle(BoundOperand::Immediate {
            value: 0x3e8,
            encoded_size: 2,
            signed: false,
        });

        assert!(decoded_references(0x1000, 4, DecodedFlowKind::Jump, &[trap_code]).is_empty());
    }

    #[test]
    fn rip_relative_reference_does_not_saturate_on_overflow() {
        let refs = decoded_references(
            u64::MAX - 1,
            4,
            DecodedFlowKind::None,
            &[handle(BoundOperand::Memory {
                base: None,
                index: None,
                scale: 1,
                displacement: 8,
                rip_relative: true,
                absolute: None,
                size: 8,
            })],
        );

        assert!(
            refs.is_empty(),
            "overflowing RIP-relative reference must not be clipped into a false target"
        );
    }

    #[test]
    fn instruction_end_address_rejects_overflowing_length() {
        assert_eq!(instruction_end_address(0x1000, 4), Some(0x1004));
        assert_eq!(instruction_end_address(u64::MAX - 1, 4), None);
    }

    #[test]
    fn display_template_rejects_out_of_range_first_whitespace() {
        let mut state = state_with_display(
            vec![crate::compiler::CompiledDisplayPiece::Literal(
                "nop".to_string(),
            )],
            Vec::new(),
        );
        std::sync::Arc::make_mut(
            &mut std::sync::Arc::make_mut(&mut state.constructor).display_template,
        )
        .first_whitespace = Some(2);

        let err = render_display_template_parts(&state).expect_err("invalid split should fail");

        assert!(
            err.to_string().contains("first_whitespace"),
            "unexpected display error: {err:#}"
        );
    }

    #[test]
    fn display_operand_tables_ignore_overflowing_indexes() {
        let operand = BoundOperand::Immediate {
            value: u64::MAX,
            encoded_size: 8,
            signed: false,
        };
        let kind = crate::compiler::CompiledDisplayOperandKind::NameTable(vec![
            "truncated-zero".to_string()
        ]);

        assert_eq!(
            format_operand_with_display_kind(&operand, Some(&kind)),
            format_operand(&operand)
        );
    }

    #[test]
    fn display_value_hex_ignores_overflowing_signed_values() {
        let operand = BoundOperand::Relative {
            target: i64::MAX as u64 + 1,
        };
        let kind = crate::compiler::CompiledDisplayOperandKind::ValueHex;

        assert_eq!(
            format_operand_with_display_kind(&operand, Some(&kind)),
            format_operand(&operand)
        );
    }

    fn handle(value: BoundOperand) -> RuntimeHandle {
        RuntimeHandle {
            operand_index: 0,
            spec: CompiledOperandSpec::SubtableEvaluation {
                table_name: "test".to_string(),
                reloffset: 0,
                offsetbase: -1,
            }
            .into(),
            fixed: RuntimeFixedHandle::default(),
            debug_value: Some(value),
            subtable_state: None,
        }
    }

    fn state_with_display(
        pieces: Vec<crate::compiler::CompiledDisplayPiece>,
        mut handles: Vec<RuntimeHandle>,
    ) -> RuntimeConstructState {
        for (index, handle) in handles.iter_mut().enumerate() {
            handle.operand_index = index;
        }
        RuntimeConstructState {
            constructor: crate::runtime::spine::construct::test_constructor_metadata(
                "test".to_string(),
                CompiledConstructTplKind::Generic,
                std::sync::Arc::new(CompiledConstructorTemplate {
                    handles: Vec::new(),
                    decode_steps: Vec::new(),
                    num_labels: 0,
                    result: None,
                    ops: Vec::new(),
                    template_source: CompiledTemplateSource::SpecDerived,
                }),
                Vec::new(),
                Vec::new(),
                CompiledDisplayTemplate {
                    constructor_hash: 0,
                    pieces,
                    first_whitespace: None,
                    flowthru_operand_index: None,
                    display: String::new(),
                }
                .into(),
                Vec::new().into(),
            ),
            subtable_id: 0,
            constructor_id: 0,
            constructor_slot: 0,
            construct_nodes: Vec::new(),
            operands: handles
                .iter()
                .filter_map(|handle| handle.debug_value.clone())
                .collect(),
            handles,
            exported_handle: None,
            context_register: Default::default(),
            context_known_mask: Default::default(),
            context_commit_values: Vec::new(),
            absolute_offset: 0,
            relative_length: 0,
            length: 0,
            match_trace: Some(spine::RuntimeMatchTrace {
                root_bucket: "test".into(),
                probes: spine::RuntimeMatchProbes::default(),
                leaf_constructor_indexes: Default::default(),
                matched_leaf_pattern: None,
            }),
            replaced_wrapper_patterns: Vec::new(),
        }
    }
}
