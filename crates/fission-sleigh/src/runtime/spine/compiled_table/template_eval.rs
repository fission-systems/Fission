use super::*;
use crate::packed_context::{ContextWords, PackedContextOverride};

/// Ghidra ConstTpl::getReal() V_OFFSET_PLUS case.
///
/// `plus` is value_real read from ATTR_PLUS in the SLA.
/// - Non-constant space: effective_offset + (plus & 0xFFFF)
/// - Constant space: effective_offset >> (8 * (plus >> 16)), using Java long shift masking.
pub(super) fn resolve_offset_plus_pub(handle: &RuntimeHandle, plus: u64) -> Result<u64> {
    resolve_offset_plus(handle, plus)
}

fn resolve_offset_plus(handle: &RuntimeHandle, plus: u64) -> Result<u64> {
    let effective_offset = if handle.fixed.offset_space.is_some() {
        handle.fixed.temp_offset
    } else {
        handle.fixed.offset_offset
    };
    let is_const_space = handle
        .fixed
        .space
        .as_ref()
        .ok_or_else(|| anyhow!("offset_plus handle missing primary space metadata"))?
        .name
        .as_ref()
        == "const";
    if !is_const_space {
        Ok(effective_offset.wrapping_add(plus & 0xFFFF))
    } else {
        let shift_bits = u32::try_from(((plus >> 16).wrapping_mul(8)) & 0x3f)
            .expect("masked Java shift amount fits u32");
        Ok(effective_offset >> shift_bits)
    }
}

pub(super) fn reject_non_offset_handle_plus(plus: Option<u64>, role: &str) -> Result<()> {
    if let Some(plus) = plus {
        bail!("{role} non-offset_plus handle unexpectedly carried plus {plus}");
    }
    Ok(())
}

/// Ghidra `UniqueLayout.RUNTIME_BITRANGE_EA`: the unique slot, relative to the
/// language's `uniqbase`, that holds a bit-range operand's effective address.
const RUNTIME_BITRANGE_EA: u64 = 0x100;

fn const_varnode(value: u64, size: u32) -> Varnode {
    Varnode::constant(u64_to_i64_bits(value), size)
}

fn space_id_const_varnode(
    space: &crate::runtime::spine::RuntimeSpaceRef,
    role: &str,
) -> Result<Varnode> {
    let value = i64::try_from(space.index)
        .map_err(|_| anyhow!("{role} space id {} exceeds i64", space.index))?;
    Ok(Varnode::constant(value, 4))
}

fn build_operand_index_from_op(op: &CompiledOpTpl) -> Result<usize> {
    let input = op
        .inputs
        .first()
        .ok_or_else(|| anyhow!("BUILD template missing operand input"))?;
    let CompiledVarnodeTpl::Varnode { offset, .. } = input else {
        bail!("BUILD template operand input must be a VarnodeTpl");
    };
    let CompiledConstTpl::Real { value } = offset.as_ref() else {
        bail!("BUILD template operand offset must be a real operand index");
    };
    usize::try_from(*value).map_err(|_| anyhow!("BUILD operand index {value} exceeds usize"))
}

/// The p-code-internal label a branch destination template names, if it names
/// one at all.
///
/// `goto <label>` compiles to a destination whose offset is a
/// `CompiledConstTpl::Relative`; every other destination is an address.
fn relative_label_target(template: &CompiledVarnodeTpl) -> Option<u64> {
    match template {
        CompiledVarnodeTpl::Varnode { offset, .. } => match offset.as_ref() {
            CompiledConstTpl::Relative { value } => Some(*value),
            _ => None,
        },
        CompiledVarnodeTpl::HandleTpl(_) => None,
    }
}

/// Whether a branch destination template is `goto inst_next`.
fn is_inst_next_target(template: &CompiledVarnodeTpl) -> bool {
    matches!(
        template,
        CompiledVarnodeTpl::Varnode { offset, .. }
            if matches!(offset.as_ref(), CompiledConstTpl::InstNext)
    )
}

fn label_id_from_op_tpl(op: &CompiledOpTpl) -> Result<u64> {
    if op.output.is_some() || op.inputs.len() != 1 {
        bail!("LABEL template shape is unsupported");
    }
    let CompiledVarnodeTpl::Varnode { offset, .. } = &op.inputs[0] else {
        bail!("LABEL template input must be a constant varnode");
    };
    let CompiledConstTpl::Real { value } = offset.as_ref() else {
        bail!("LABEL template input offset must be a real label id");
    };
    Ok(*value)
}

fn template_label_span(num_labels: u32, ops: &[CompiledOpTpl]) -> Result<u64> {
    let mut max_plus_one = u64::from(num_labels);
    for op in ops {
        if op.opcode == CompiledOpTplOpcode::Label {
            let id = label_id_from_op_tpl(op)?;
            let next = id
                .checked_add(1)
                .ok_or_else(|| anyhow!("label id {id} overflows label span"))?;
            max_plus_one = max_plus_one.max(next);
        }
        if matches!(
            op.opcode,
            CompiledOpTplOpcode::Branch | CompiledOpTplOpcode::CBranch
        ) {
            if let Some(first) = op.inputs.first() {
                if let Some(id) = relative_label_target(first) {
                    let next = id
                        .checked_add(1)
                        .ok_or_else(|| anyhow!("relative label id {id} overflows label span"))?;
                    max_plus_one = max_plus_one.max(next);
                }
            }
        }
    }
    Ok(max_plus_one)
}

fn required_const_tpl_u32(value: Option<u64>, role: &str) -> Result<u32> {
    let value = value.ok_or_else(|| anyhow!("{role} is missing"))?;
    u32::try_from(value).map_err(|_| anyhow!("{role} value {value} exceeds u32"))
}

pub(super) fn emit_pcode_for_state(
    compiled: &CompiledFrontend,
    address: u64,
    memory_window: &[u8],
    memory_base: u64,
    decoded: &RuntimeConstructState,
    flow: FlowEmitOptions,
) -> Result<(Vec<PcodeOp>, RuntimeExecutionDetails)> {
    emit_pcode_for_state_with_bytes(compiled, address, memory_window, memory_base, decoded, flow)
}

/// Options for pcode template emission (Ghidra `PcodeEmit` parity hooks).
#[derive(Debug, Clone, Default)]
pub struct FlowEmitOptions {
    /// Ghidra `PcodeEmit` fallOffset: decoded instruction length used for `inst_next`.
    pub instruction_length: Option<u64>,
    /// Context register bits when binding cross-build / delay-slot instructions at another PC.
    pub instruction_context_register: crate::packed_context::ContextWords,
    pub instruction_context_known_mask: crate::packed_context::ContextWords,
    /// When set, Ghidra-style `ConstTpl` flowref / flowdest constants resolve from these.
    pub flow_ref_addr: Option<u64>,
    pub flow_ref_space_index: Option<u64>,
    pub flow_dest_addr: Option<u64>,
    pub flow_dest_space_index: Option<u64>,
    /// Ghidra `FlowOverride` — only `None` is fully supported; other variants fail closed until ported.
    pub flow_override: RuntimeFlowOverride,
}

/// Ghidra `PcodeEmit.flowOverride` (subset; extend as pcode replacement is ported).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuntimeFlowOverride {
    #[default]
    None,
    Branch,
    Call,
    CallReturn,
    Return,
}

pub(super) fn emit_pcode_for_state_with_bytes(
    compiled: &CompiledFrontend,
    address: u64,
    memory_window: &[u8],
    memory_base: u64,
    decoded: &RuntimeConstructState,
    flow: FlowEmitOptions,
) -> Result<(Vec<PcodeOp>, RuntimeExecutionDetails)> {
    emit_pcode_for_state_with_bytes_tracked(
        compiled,
        address,
        memory_window,
        memory_base,
        decoded,
        flow,
        None,
        None,
    )
}

/// [`emit_pcode_for_state_with_bytes`], setting `window_read` when emission
/// decodes another instruction out of `memory_window` (a delay slot or a
/// CROSSBUILD target). Those reads are outside the instruction context's own
/// read tracking.
pub(super) fn emit_pcode_for_state_with_bytes_tracked<'a>(
    compiled: &'a CompiledFrontend,
    address: u64,
    memory_window: &'a [u8],
    memory_base: u64,
    decoded: &RuntimeConstructState,
    flow: FlowEmitOptions,
    window_read: Option<&'a std::cell::Cell<bool>>,
    crossbuild_contexts: Option<
        &'a std::collections::BTreeMap<u64, crate::packed_context::PackedContextOverride>,
    >,
) -> Result<(Vec<PcodeOp>, RuntimeExecutionDetails)> {
    let mut emitter =
        CompiledTableEmitter::new(compiled, address, memory_window, memory_base, flow);
    emitter.window_read = window_read;
    emitter.crossbuild_contexts = crossbuild_contexts;
    emitter.next_label_base = template_label_span(
        decoded.constructor_template.num_labels,
        &decoded.constructor_template.ops,
    )?;
    // If the template uses InstNext2 (skip-next / delay-slot architectures),
    // or emits delay-slot instructions inline (`delayslot`), pre-decode the
    // next instruction(s) to get the actual byte length(s). Ghidra sets the
    // instruction's `naddr` (`inst_next`) past every delay-slot instruction.
    let delay_directive_bytes = delay_slot_directive_bytes(&decoded.constructor_template.ops)?;
    let mut delay_slot_total = 0u32;
    if (uses_inst_next2(&decoded.constructor_template.ops) || delay_directive_bytes.is_some())
        && !memory_window.is_empty()
    {
        delay_slot_total =
            emitter.precompute_delay_slot_length(decoded, decoded.length, delay_directive_bytes)?;
    }
    let inst_length = u64::try_from(decoded.length)
        .map_err(|_| anyhow!("decoded instruction length exceeds u64"))?;
    emitter.inst_next_address = Some(
        address
            .checked_add(inst_length)
            .and_then(|next| next.checked_add(u64::from(delay_slot_total)))
            .ok_or_else(|| anyhow!("InstNext address overflowed"))?,
    );
    let mut details = RuntimeTemplateEvaluator::new(&mut emitter)
        .emit(&compiled.entry_id, decoded)
        .map_err(|err| template_emit_error(compiled, err))?;
    details.delay_slot_bytes = emitter.delay_slot_bytes;
    if details.unimplemented_pcode.is_none() {
        details.unimplemented_pcode = emitter.unimplemented.take();
    }
    Ok((emitter.finish()?, details))
}

fn ptrsub_named_section_index(op: &CompiledOpTpl) -> Result<usize> {
    let v1 = op
        .inputs
        .get(1)
        .ok_or_else(|| anyhow!("PTRSUB/CROSSBUILD missing section index input"))?;
    match v1 {
        CompiledVarnodeTpl::Varnode { offset, .. } => match offset.as_ref() {
            CompiledConstTpl::Real { value } => usize::try_from(*value)
                .map_err(|_| anyhow!("PTRSUB named section index does not fit usize")),
            _ => bail!("PTRSUB section index must be ConstTpl::Real"),
        },
        _ => bail!("PTRSUB section index must be a VarnodeTpl"),
    }
}

fn indirect_placeholder_delay_bytes(op: &CompiledOpTpl) -> Result<u32> {
    let v0 = op
        .inputs
        .first()
        .ok_or_else(|| anyhow!("INDIRECT delay-slot placeholder missing inputs"))?;
    match v0 {
        CompiledVarnodeTpl::Varnode { offset, .. } => match offset.as_ref() {
            CompiledConstTpl::Real { value } => u32::try_from(*value)
                .map_err(|_| anyhow!("INDIRECT delay byte count does not fit u32")),
            _ => bail!("INDIRECT delay size must be ConstTpl::Real (Ghidra walkTemplates)"),
        },
        CompiledVarnodeTpl::HandleTpl(_) => {
            bail!("INDIRECT delay placeholder has unexpected HandleTpl shape")
        }
    }
}

fn uses_delay_slot_indirect(ops: &[CompiledOpTpl]) -> bool {
    ops.iter()
        .any(|op| op.opcode == CompiledOpTplOpcode::DelaySlotIndirect)
}

/// Byte count declared by a constructor's `delayslot` directive, if it has one.
fn delay_slot_directive_bytes(ops: &[CompiledOpTpl]) -> Result<Option<u32>> {
    ops.iter()
        .find(|op| op.opcode == CompiledOpTplOpcode::DelaySlotIndirect)
        .map(indirect_placeholder_delay_bytes)
        .transpose()
}

/// Returns true if the template contains an InstNext2 constant, meaning this
/// is a delay-slot instruction and we need the delay slot's actual length.
fn uses_inst_next2(ops: &[CompiledOpTpl]) -> bool {
    ops.iter().any(|op| {
        let check_const = |c: &CompiledConstTpl| matches!(c, CompiledConstTpl::InstNext2);
        let check_varnode = |v: &CompiledVarnodeTpl| match v {
            CompiledVarnodeTpl::Varnode { offset, size, .. } => {
                check_const(offset) || check_const(size)
            }
            _ => false,
        };
        op.output.as_ref().is_some_and(check_varnode) || op.inputs.iter().any(check_varnode)
    })
}

pub(super) fn template_emit_error(
    compiled: &CompiledFrontend,
    err: anyhow::Error,
) -> anyhow::Error {
    let msg = err.to_string();
    if msg.contains("HandleTpl") || msg.contains("ConstTpl") || msg.contains("unsupported") {
        RuntimeSleighError::UnsupportedPcodeTemplate {
            language: compiled.entry_id.clone(),
            reason: format!("emission_time_template_resolution_failed: {msg}"),
        }
        .into()
    } else {
        err
    }
}

/// Sentinel used to tag branch targets that reference pcode-internal relative labels.
/// Convention follows Ghidra: `-(label_num + 1)` as i64, stored as u64.
/// Any branch target constant with value > RELATIVE_LABEL_SENTINEL_THRESHOLD is a sentinel.
const RELATIVE_LABEL_SENTINEL_THRESHOLD: u64 = u64::MAX - 0x10000;

fn encode_relative_sentinel(label_num: u64) -> Result<u64> {
    let label_num = i64::try_from(label_num)
        .map_err(|_| anyhow!("relative label id {label_num} exceeds i64"))?;
    let sentinel = label_num
        .checked_add(1)
        .and_then(|value| value.checked_neg())
        .ok_or_else(|| anyhow!("relative label sentinel overflow"))?;
    Ok(i64_to_u64_bits(sentinel))
}

fn decode_relative_sentinel(sentinel: u64) -> Option<u64> {
    if sentinel > RELATIVE_LABEL_SENTINEL_THRESHOLD {
        let sentinel = u64_to_i64_bits(sentinel);
        let label_num = sentinel.checked_neg()?.checked_sub(1)?;
        Some(nonnegative_i64_to_u64(label_num)?)
    } else {
        None
    }
}

/// Ghidra masks a patched branch destination to the destination varnode's own
/// width; a wider value would not survive a round trip through it.
fn mask_to_varnode_width(value: u64, size: u32) -> u64 {
    match size {
        0 => 0,
        s if s >= 8 => value,
        s => value & ((1u64 << (s * 8)) - 1),
    }
}

fn nonnegative_i64_to_u64(value: i64) -> Option<u64> {
    if value < 0 {
        None
    } else {
        Some(value.unsigned_abs())
    }
}

#[derive(Debug, Clone)]
pub(super) struct CompiledTableEmitter<'c> {
    compiled: &'c CompiledFrontend,
    /// Byte window for the current decode; `memory_window[0]` is at `memory_base`.
    memory_window: &'c [u8],
    memory_base: u64,
    emitter: RuntimePcodeEmitter,
    address: u64,
    built_operands: std::collections::BTreeSet<usize>,
    /// Exported varnodes produced by BUILD subconstructors. Ghidra templates
    /// reference these through negative handle indices in parent templates.
    exported_build_varnodes: std::collections::BTreeMap<i64, Varnode>,
    /// Index of the unique (temporary) address space, derived from `.sla` metadata.
    unique_space_index: u64,
    /// Label positions: scoped `label_num` → emitter op count at the time the Label was seen.
    /// Used for `resolveRelatives()` post-processing.
    label_positions: std::collections::BTreeMap<u64, u32>,
    /// Per-template label base (Ghidra `PcodeCacher` `labelbase`), isolating
    /// parent constructors, `BUILD` subconstructors, `CROSSBUILD` sections, and
    /// `DELAYSLOT` targets that each number their own local labels `0..num_labels`.
    current_label_base: u64,
    /// Monotonic high-water label id allocated across template scopes in this instruction.
    next_label_base: u64,
    /// Branch ops whose destination is a p-code-internal label: `(op index,
    /// scoped label_num)`.
    ///
    /// Ghidra's `PcodeCacher` keeps the same list (`label_refs`) and patches
    /// each site in `resolveRelatives()`. Recording the site is the only way
    /// that works: the sentinel it writes into the varnode meanwhile is
    /// truncated to the varnode's own width on the way in, so `-1` for
    /// `label 0` comes back out as `0xFFFFFFFF` in a 4-byte destination and no
    /// longer looks like a sentinel at all.
    pending_label_refs: Vec<(u32, u64)>,
    /// Pre-computed delay slot instruction length in bytes (first slot only).
    /// Used for `InstNext2 = inst_next + delay_slot_length`.
    delay_slot_length: Option<u32>,
    /// Ghidra `ParserContext::getAddr()` for the constructor being emitted:
    /// the root instruction address, or a delay-slot instruction's own
    /// address while its p-code is emitted inline. A CROSSBUILD keeps the
    /// parent instruction's address (`ParserWalker::getAddr` with cross context).
    inst_start_address: u64,
    /// Ghidra `ParserContext::getNaddr()` for the constructor being emitted:
    /// the address after the instruction, including all of a delayed
    /// instruction's delay-slot bytes. `None` falls back to state length for
    /// direct emitter tests that do not set `flow.instruction_length`.
    inst_next_address: Option<u64>,
    /// Bytes of delay-slot instructions emitted inline into this instruction's
    /// p-code (`DelaySlotIndirect`), reported as
    /// [`RuntimeExecutionDetails::delay_slot_bytes`].
    delay_slot_bytes: u32,
    /// Mnemonic of the first `unimpl` constructor reached below the root,
    /// reported as [`RuntimeExecutionDetails::unimplemented_pcode`].
    unimplemented: Option<String>,
    flow: FlowEmitOptions,
    /// Ghidra `PcodeEmit.build(construct, secnum)` — named-section pcode uses secnum ≥ 0.
    pcode_build_secnum: i32,
    in_delay_slot: bool,
    /// Label after the p-code of the delay-slot instruction being emitted:
    /// where that instruction's own `goto inst_next` goes.
    delay_slot_exit_label: Option<u64>,
    uniq_mask: u64,
    crossbuild_depth: u32,
    /// Decoded instruction-start context overrides by address, supplied by
    /// whole-function/block lifters so a CROSSBUILD target earlier in the same
    /// packet binds under its own context (packetOffset/immexted/packetBits).
    crossbuild_contexts:
        Option<&'c std::collections::BTreeMap<u64, crate::packed_context::PackedContextOverride>>,
    /// Set whenever emission reads `memory_window` itself.
    window_read: Option<&'c std::cell::Cell<bool>>,
}

#[derive(Debug, Clone)]
pub(super) struct DynamicMemoryTarget {
    space: Varnode,
    ptr: Varnode,
    temp: Varnode,
    size: u32,
    /// Byte offset of a bit-range operand (`[handle:offset+plus]`) into the
    /// memory the handle addresses; the STORE goes to `ptr + plus`.
    plus: u64,
}

impl<'c> CompiledTableEmitter<'c> {
    fn new(
        compiled: &'c CompiledFrontend,
        address: u64,
        memory_window: &'c [u8],
        memory_base: u64,
        flow: FlowEmitOptions,
    ) -> Self {
        let unique_seed =
            RuntimePcodeEmitter::unique_seed_for_address(compiled.sla_uniqmask, address);
        let mut emitter = RuntimePcodeEmitter::new(address, compiled.sla_uniqbase);
        emitter.set_unique_offset(unique_seed);
        emitter.set_unique_space_index(compiled.sla_unique_space_index);
        Self {
            compiled,
            memory_window,
            memory_base,
            address,
            emitter,
            built_operands: std::collections::BTreeSet::new(),
            exported_build_varnodes: std::collections::BTreeMap::new(),
            unique_space_index: compiled.sla_unique_space_index,
            label_positions: std::collections::BTreeMap::new(),
            current_label_base: 0,
            next_label_base: 0,
            pending_label_refs: Vec::new(),
            delay_slot_length: None,
            inst_start_address: address,
            inst_next_address: None,
            delay_slot_bytes: 0,
            unimplemented: None,
            flow,
            pcode_build_secnum: -1,
            in_delay_slot: false,
            delay_slot_exit_label: None,
            uniq_mask: compiled.sla_uniqmask,
            crossbuild_depth: 0,
            crossbuild_contexts: None,
            window_read: None,
        }
    }

    /// Record `state` if the spec declares it `unimpl`, and say so: there is
    /// nothing to emit for it. Display-only decoding ignores the record; the
    /// lift APIs turn it into an error.
    fn note_unimplemented(&mut self, state: &RuntimeConstructState) -> bool {
        let unimplemented =
            state.constructor_template.template_source == CompiledTemplateSource::Unimplemented;
        if unimplemented {
            self.unimplemented
                .get_or_insert_with(|| state.mnemonic.to_string());
        }
        unimplemented
    }

    fn note_window_read(&self) {
        if let Some(flag) = self.window_read {
            flag.set(true);
        }
    }

    /// The context a delay-slot instruction of `state` is decoded in: what
    /// the context database holds at `slot_address` when the stream reaches it
    /// after the branch. The `flow` bits are the branch's (the ISA mode), the
    /// `noflow` ones are the language defaults -- the branch's own prefix
    /// state, such as MicroBlaze `imm`, is not the slot's -- and a `globalset`
    /// of the branch that names the slot applies on top.
    fn delay_slot_context(
        &self,
        state: &RuntimeConstructState,
        slot_address: u64,
    ) -> Result<(ContextWords, ContextWords)> {
        let compiled = self.compiled;
        let mut register = compiled.default_context;
        let mut known = compiled.default_context_known_mask;
        let mut flowing = PackedContextOverride::default();
        for (index, &flow) in compiled.sla_context_flow_mask.iter().enumerate() {
            let index = u32::try_from(index)?;
            flowing.merge_commit_word(
                index,
                flow & self.flow.instruction_context_known_mask.word(index)?,
                self.flow.instruction_context_register.word(index)?,
            )?;
        }
        for (target, word, mask, value) in
            apply_context_commits(compiled, state, self.address, state.context_register)?
        {
            if target == slot_address {
                flowing.merge_commit_word(word, mask, value)?;
            }
        }
        flowing.apply_to(&mut register, &mut known);
        Ok((register, known))
    }

    /// Pre-compute the delay slot instruction length (first slot, for
    /// `InstNext2 = inst_next + delay_slot_length`). Called from the emit
    /// wrapper when instruction bytes are available. When the constructor has
    /// a `delayslot` directive, walks all of its slot instructions and returns
    /// their total byte count for the root `inst_next` (`naddr`), matching
    /// Ghidra's `Sleigh::oneInstruction`.
    fn precompute_delay_slot_length(
        &mut self,
        state: &RuntimeConstructState,
        inst_length: usize,
        delay_total: Option<u32>,
    ) -> Result<u32> {
        self.note_window_read();
        let base = self
            .address
            .checked_add(
                u64::try_from(inst_length)
                    .map_err(|_| anyhow!("delay-slot instruction length exceeds u64"))?,
            )
            .ok_or_else(|| anyhow!("delay-slot InstNext address overflowed"))?;
        let mut fall_offset = u64::try_from(inst_length)
            .map_err(|_| anyhow!("delay-slot instruction length exceeds u64"))?;
        let mut byte_count = 0u32;
        let mut first = true;
        loop {
            if let Some(total) = delay_total {
                if byte_count >= total {
                    break;
                }
            } else if !first {
                break;
            }
            let slot_address = self
                .address
                .checked_add(fall_offset)
                .ok_or_else(|| anyhow!("delay-slot instruction address overflowed"))?;
            let slot_offset = slot_address.checked_sub(self.memory_base).ok_or_else(|| {
                anyhow!(
                    "delay-slot instruction at 0x{slot_address:x} precedes memory base 0x{:x}",
                    self.memory_base
                )
            })?;
            let slot_offset = usize::try_from(slot_offset)
                .map_err(|_| anyhow!("delay-slot memory offset exceeds usize"))?;
            let (ctx_reg, ctx_mask) = self.delay_slot_context(state, slot_address)?;
            let len = decode_instruction_length(
                self.compiled,
                self.memory_window,
                slot_address,
                slot_offset,
                ctx_reg,
                ctx_mask,
            )?;
            if first {
                self.delay_slot_length = Some(len);
                first = false;
                if delay_total.is_none() {
                    break;
                }
            }
            fall_offset = fall_offset
                .checked_add(u64::from(len))
                .ok_or_else(|| anyhow!("delay-slot fallthrough offset overflowed"))?;
            byte_count = byte_count
                .checked_add(len)
                .ok_or_else(|| anyhow!("delay-slot byte count overflowed"))?;
        }
        Ok(if delay_total.is_some() { byte_count } else { 0 })
    }

    fn truncate_to_pointer_size(
        space: &crate::runtime::spine::RuntimeSpaceRef,
        offset: u64,
    ) -> Result<u64> {
        let bits = space
            .addr_size
            .checked_mul(8)
            .ok_or_else(|| anyhow!("address space {} pointer size overflowed", space.name))?;
        if space.addr_size == 0 || bits >= 64 {
            Ok(offset)
        } else {
            Ok(offset & ((1u64 << bits) - 1))
        }
    }

    /// A memory varnode's offset, wrapped into its space (Ghidra's
    /// `AddrSpace::wrapOffset`): a signed 32-bit absolute operand such as
    /// m68k's `jsr 0x800013bc.l` names `0x800013bc`, not its sign extension.
    /// Unique and register offsets are not guest addresses, and an instruction
    /// that itself lies outside the code space keeps the addresses it names.
    fn wrap_space_offset(
        &self,
        space: &crate::runtime::spine::RuntimeSpaceRef,
        offset: u64,
    ) -> u64 {
        if space.addr_size == 0
            || space.addr_size >= 8
            || &*space.name == "unique"
            || &*space.name == "register"
        {
            return offset;
        }
        let modulus = (1i128 << (space.addr_size * 8)) * i128::from(space.word_size.max(1));
        if i128::from(offset) < modulus
            || self
                .compiled
                .is_outside_code_space(space.index, self.inst_start_address)
        {
            return offset;
        }
        // The offset is the two's-complement image of a signed address.
        let signed = i64::from_ne_bytes(offset.to_ne_bytes());
        i128::from(signed).rem_euclid(modulus) as u64
    }

    fn crossbuild_flat_address(
        &mut self,
        tpl: &CompiledVarnodeTpl,
        state: &RuntimeConstructState,
    ) -> Result<(crate::runtime::spine::RuntimeSpaceRef, u64)> {
        match tpl {
            CompiledVarnodeTpl::Varnode {
                space: space_tpl,
                offset: off_tpl,
                ..
            } => {
                let space = self.resolve_space_tpl(space_tpl, state)?;
                let offset = self.resolve_const_value(off_tpl, state)?;
                Ok((space, offset))
            }
            _ => bail!("CROSSBUILD address input must be a plain varnode template"),
        }
    }

    /// Put a direct branch/call destination in the shape consumers read: a
    /// constant template value becomes a code-space address.
    ///
    /// A destination that names a p-code-internal label (`is_label`) is the
    /// exception and stays in the constant space (`space_id = 0, is_constant = true`),
    /// even if the template named `CurSpace`/`ram`. `finish` later patches it to
    /// a signed op delta, and "constant space" is how every consumer tells that
    /// delta from a machine address. Recognising it by value is not enough:
    /// the sentinel is masked to the destination's width (4 bytes), so
    /// `decode_relative_sentinel` no longer sees it, and the label would be
    /// rewritten into a code-space address.
    fn normalize_direct_control_target(&self, target: Varnode, is_label: bool) -> Result<Varnode> {
        if is_label || decode_relative_sentinel(target.offset).is_some() {
            return Ok(Varnode {
                space_id: 0,
                offset: target.offset,
                size: target.size,
                is_constant: true,
                constant_val: target.constant_val,
            });
        }
        if !target.is_constant {
            return Ok(target);
        }
        let size = if target.size == 0 {
            self.compiled.sla_default_cur_space_pointer_size()?
        } else {
            target.size
        };
        Ok(Varnode {
            space_id: self.compiled.sla_default_cur_space_index()?,
            offset: target.offset,
            size,
            is_constant: false,
            constant_val: 0,
        })
    }

    fn scoped_label(&self, local_label: u64) -> Result<u64> {
        self.current_label_base
            .checked_add(local_label)
            .ok_or_else(|| {
                anyhow!(
                    "scoped label overflow: base={}, local={local_label}",
                    self.current_label_base
                )
            })
    }

    fn with_label_scope<T>(
        &mut self,
        num_labels: u32,
        ops: &[CompiledOpTpl],
        f: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let span = template_label_span(num_labels, ops)?;
        let base = self.next_label_base;
        self.next_label_base = base
            .checked_add(span)
            .ok_or_else(|| anyhow!("label base allocator overflow"))?;
        let saved_base = self.current_label_base;
        self.current_label_base = base;
        let result = f(self);
        self.current_label_base = saved_base;
        result
    }

    /// Remember that the branch just emitted targets a p-code-internal label.
    ///
    /// Called immediately after the emit, so the op index is the last one.
    fn note_label_ref(&mut self, label: Option<u64>) -> Result<()> {
        let Some(local_label) = label else {
            return Ok(());
        };
        let label_num = self.scoped_label(local_label)?;
        self.next_label_base = self.next_label_base.max(label_num.saturating_add(1));
        let op_index = self
            .emitter
            .op_count()?
            .checked_sub(1)
            .ok_or_else(|| anyhow!("branch emitted no op to attach a label reference to"))?;
        self.pending_label_refs.push((op_index, label_num));
        Ok(())
    }

    /// Record the label of the branch just emitted, if it stays inside this
    /// instruction's p-code.
    ///
    /// A delay-slot instruction's `inst_next` is the address after the slot.
    /// Its `goto inst_next` ends that instruction only (a predicated or
    /// guarded slot instruction that does nothing); the delayed branch that
    /// owns the slot still runs. As a machine address it would skip the
    /// owner's jump or return.
    fn note_branch_label(
        &mut self,
        target_tpl: &CompiledVarnodeTpl,
        label: Option<u64>,
    ) -> Result<()> {
        match self.delay_slot_exit_label {
            Some(exit) if is_inst_next_target(target_tpl) => {
                let op_index = self.emitter.op_count()?.checked_sub(1).ok_or_else(|| {
                    anyhow!("branch emitted no op to attach a label reference to")
                })?;
                self.pending_label_refs.push((op_index, exit));
                Ok(())
            }
            _ => self.note_label_ref(label),
        }
    }

    fn finish(self) -> Result<Vec<PcodeOp>> {
        let label_positions = self.label_positions;
        let pending = self.pending_label_refs;
        let mut ops = self.emitter.finish();
        // resolveRelatives: turn each internal-label branch destination into the
        // constant-space signed op distance to its label, preserving `target.size`
        // and encoding `offset` masked to width alongside `constant_val = relative`.
        for (op_index, label_num) in pending {
            let i = usize::try_from(op_index)
                .map_err(|_| anyhow!("branch op index {op_index} exceeds usize"))?;
            let Some(op) = ops.get_mut(i) else {
                bail!(
                    "label reference names op {i}, past the {} emitted",
                    ops.len()
                );
            };
            if !matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
                bail!(
                    "label reference names op {i}, which is {:?}, not a branch",
                    op.opcode
                );
            }
            let &label_op_count = label_positions.get(&label_num).ok_or_else(|| {
                anyhow!("branch at op {i} targets label {label_num}, which was never placed")
            })?;
            let branch_op = i64::try_from(i).map_err(|_| anyhow!("branch op index exceeds i64"))?;
            let label_pos =
                i64::try_from(label_op_count).map_err(|_| anyhow!("label op index exceeds i64"))?;
            // Positive = forward, negative = backward, both measured in ops from
            // the branch itself -- the convention every consumer here applies as
            // `target_index = branch_index + relative`.
            let relative = label_pos - branch_op;
            let target = ops[i]
                .inputs
                .first_mut()
                .ok_or_else(|| anyhow!("branch at op {i} has no destination"))?;
            target.space_id = 0;
            target.is_constant = true;
            target.constant_val = relative;
            target.offset = mask_to_varnode_width(i64_to_u64_bits(relative), target.size);
        }
        Ok(ops)
    }

    fn emit_op_template(
        &mut self,
        state: &RuntimeConstructState,
        op: &CompiledOpTpl,
    ) -> Result<()> {
        let mnemonic = op.opcode.as_str();
        if !matches!(self.flow.flow_override, RuntimeFlowOverride::None)
            && !self.in_delay_slot
            && matches!(
                op.opcode,
                CompiledOpTplOpcode::Branch
                    | CompiledOpTplOpcode::BranchInd
                    | CompiledOpTplOpcode::Call
                    | CompiledOpTplOpcode::CallInd
                    | CompiledOpTplOpcode::Return
            )
        {
            bail!(
                "FlowOverride {:?} pcode substitution is not supported yet",
                self.flow.flow_override
            );
        }
        match op.opcode {
            CompiledOpTplOpcode::Label => {
                // Record the current emitter op count as this label's position.
                // Labels themselves don't emit pcode ops; they are position markers.
                // Ghidra PcodeCompile::placeLabel encodes the label id in the
                // first input varnode's offset, with no output varnode.
                let label_num = self.scoped_label(label_id_from_op_tpl(op)?)?;
                self.next_label_base = self.next_label_base.max(label_num.saturating_add(1));
                // Use the emitter's actual op count so even recursively emitted ops
                // (via BUILD) are accounted for correctly.
                self.label_positions
                    .insert(label_num, self.emitter.op_count()?);
                Ok(())
            }
            CompiledOpTplOpcode::Return => {
                if op.output.is_some() || op.inputs.len() > 1 {
                    bail!("RETURN template shape is unsupported");
                }
                if let Some(target_tpl) = op.inputs.first() {
                    // Use size 0 (no constraint): address size varies by architecture.
                    let target = self.read_template_varnode(target_tpl, state, 0)?;
                    self.emitter.emit_return_target(target, mnemonic)
                } else {
                    self.emitter.emit_return(mnemonic)
                }
            }
            CompiledOpTplOpcode::Call => {
                let target_tpl = op
                    .inputs
                    .first()
                    .ok_or_else(|| anyhow!("CALL template requires one input"))?;
                // Use size 0: address size is architecture-dependent (4 for 32-bit, 8 for 64-bit).
                let target = self.read_template_varnode(target_tpl, state, 0)?;
                let target = self.normalize_direct_control_target(target, false)?;
                self.emitter.emit_call(target, mnemonic)
            }
            CompiledOpTplOpcode::CallInd => {
                let target_tpl = op
                    .inputs
                    .first()
                    .ok_or_else(|| anyhow!("CALLIND template requires one input"))?;
                let target = self.read_template_varnode(target_tpl, state, 0)?;
                self.emitter.emit_call_ind(target, mnemonic)
            }
            CompiledOpTplOpcode::Branch => {
                let target_tpl = op
                    .inputs
                    .first()
                    .ok_or_else(|| anyhow!("BRANCH template requires one input"))?;
                // Ghidra principle: BRANCH vs BRANCHIND is determined solely by the
                // SLA template opcode, NOT by the target's address space. A direct
                // jmp with a RAM-space absolute target is still a BRANCH.
                // Use size 0: address size is architecture-dependent.
                let label = relative_label_target(target_tpl);
                let target = self.read_template_varnode(target_tpl, state, 0)?;
                let target = self.normalize_direct_control_target(target, label.is_some())?;
                self.emitter.emit_branch(target, mnemonic)?;
                self.note_branch_label(target_tpl, label)?;
                Ok(())
            }
            CompiledOpTplOpcode::BranchInd => {
                let target_tpl = op
                    .inputs
                    .first()
                    .ok_or_else(|| anyhow!("BRANCHIND template requires one input"))?;
                let target = self.read_template_varnode(target_tpl, state, 0)?;
                self.emitter.emit_branch_ind(target, mnemonic)
            }
            CompiledOpTplOpcode::Copy => {
                let out_tpl = op
                    .output
                    .as_ref()
                    .ok_or_else(|| anyhow!("COPY template requires output"))?;
                let out_size = self.template_varnode_size(out_tpl, state)?;
                let input_tpl = op
                    .inputs
                    .first()
                    .ok_or_else(|| anyhow!("COPY template requires one input"))?;

                // Read input at its natural size (pass 0 = accept any size).
                // The SUBPIECE path below handles any size mismatch.
                let value = self.read_template_varnode(input_tpl, state, 0)?;

                if let Some(target) = self.dynamic_memory_target(out_tpl, state)? {
                    // Ghidra `PcodeEmit` materializes a dynamic output
                    // location as a temporary varnode first, then emits the
                    // backing STORE from that temporary. Do not fold the
                    // parent COPY away for register inputs: raw p-code parity
                    // depends on this two-step location generation.
                    self.emitter
                        .emit_copy(target.temp.clone(), value, mnemonic)?;
                    let store_value = target.temp;
                    if store_value.size != target.size {
                        bail!(
                            "dynamic memory STORE value size {} did not match target size {}",
                            store_value.size,
                            target.size
                        );
                    }
                    let ptr = self.dynamic_pointer(target.ptr, target.plus)?;
                    self.emitter
                        .emit_store(target.space, ptr, store_value, mnemonic)
                } else if value.size > out_size && out_size > 0 {
                    // Size mismatch: source is wider than destination.
                    // Emit SUBPIECE to truncate (matches Ghidra's behavior).
                    let out = self.template_write_target(out_tpl, state)?;
                    let trunc_const = Varnode::constant(0, 4);
                    self.emitter.append_checked(
                        fission_pcode_ir::PcodeOpcode::SubPiece,
                        Some(out.clone()),
                        vec![value, trunc_const],
                        "SUBPIECE",
                    )?;
                    Ok(())
                } else {
                    self.write_template_target(out_tpl, value, state, mnemonic)
                }
            }
            CompiledOpTplOpcode::IntZExt
            | CompiledOpTplOpcode::IntSExt
            | CompiledOpTplOpcode::Int2Comp
            | CompiledOpTplOpcode::IntNegate
            | CompiledOpTplOpcode::BoolNegate
            | CompiledOpTplOpcode::PopCount
            | CompiledOpTplOpcode::LzCount
            | CompiledOpTplOpcode::Cast
            | CompiledOpTplOpcode::FloatNan
            | CompiledOpTplOpcode::FloatNeg
            | CompiledOpTplOpcode::FloatAbs
            | CompiledOpTplOpcode::FloatSqrt
            | CompiledOpTplOpcode::FloatInt2Float
            | CompiledOpTplOpcode::FloatFloat2Float
            | CompiledOpTplOpcode::FloatTrunc
            | CompiledOpTplOpcode::FloatCeil
            | CompiledOpTplOpcode::FloatFloor
            | CompiledOpTplOpcode::FloatRound => {
                let out_tpl = op
                    .output
                    .as_ref()
                    .ok_or_else(|| anyhow!("{} template requires output", mnemonic))?;
                let input_tpl = op
                    .inputs
                    .first()
                    .ok_or_else(|| anyhow!("{} template requires one input", mnemonic))?;
                let input = self.read_template_varnode(input_tpl, state, 0)?;
                let out = self.materialize_write_varnode(out_tpl, state, mnemonic)?;
                let opcode = self.unary_pcode_opcode(op.opcode)?;
                self.emitter
                    .emit_int_unop(opcode, out.clone(), input, mnemonic)?;
                self.commit_template_write_target(out_tpl, out, state, mnemonic)
            }
            CompiledOpTplOpcode::IntAdd
            | CompiledOpTplOpcode::IntSub
            | CompiledOpTplOpcode::IntCarry
            | CompiledOpTplOpcode::IntSCarry
            | CompiledOpTplOpcode::IntSBorrow
            | CompiledOpTplOpcode::IntAnd
            | CompiledOpTplOpcode::IntOr
            | CompiledOpTplOpcode::IntXor
            | CompiledOpTplOpcode::IntMult
            | CompiledOpTplOpcode::IntDiv
            | CompiledOpTplOpcode::IntSDiv
            | CompiledOpTplOpcode::IntRem
            | CompiledOpTplOpcode::IntSRem
            | CompiledOpTplOpcode::IntLeft
            | CompiledOpTplOpcode::IntRight
            | CompiledOpTplOpcode::IntSRight
            | CompiledOpTplOpcode::IntEqual
            | CompiledOpTplOpcode::IntNotEqual
            | CompiledOpTplOpcode::IntLess
            | CompiledOpTplOpcode::IntLessEqual
            | CompiledOpTplOpcode::IntSLess
            | CompiledOpTplOpcode::IntSLessEqual
            | CompiledOpTplOpcode::BoolXor
            | CompiledOpTplOpcode::BoolAnd
            | CompiledOpTplOpcode::BoolOr
            | CompiledOpTplOpcode::FloatEqual
            | CompiledOpTplOpcode::FloatNotEqual
            | CompiledOpTplOpcode::FloatLess
            | CompiledOpTplOpcode::FloatLessEqual
            | CompiledOpTplOpcode::FloatAdd
            | CompiledOpTplOpcode::FloatDiv
            | CompiledOpTplOpcode::FloatMult
            | CompiledOpTplOpcode::FloatSub => {
                let out_tpl = op
                    .output
                    .as_ref()
                    .ok_or_else(|| anyhow!("{} template requires output", mnemonic))?;
                if op.inputs.len() != 2 {
                    bail!("{mnemonic} template requires two inputs");
                }
                let mut lhs = self.read_template_varnode(&op.inputs[0], state, 0)?;
                let mut rhs = self.read_template_varnode(&op.inputs[1], state, 0)?;

                // Enforce P-code invariants: binary op inputs should generally match in size.
                // Ghidra's SLEIGH compiler implicitly folds constants to the required size,
                // but Fission bypasses subconstructors, so we must promote constants here.
                let is_shift_op = matches!(
                    op.opcode,
                    CompiledOpTplOpcode::IntLeft
                        | CompiledOpTplOpcode::IntRight
                        | CompiledOpTplOpcode::IntSRight
                );
                if lhs.is_constant && rhs.size > lhs.size {
                    lhs.size = rhs.size;
                } else if !is_shift_op && rhs.is_constant && lhs.size > rhs.size {
                    rhs.size = lhs.size;
                }

                let out = self.materialize_write_varnode(out_tpl, state, mnemonic)?;
                let opcode = self.binary_pcode_opcode(op.opcode)?;
                self.emitter
                    .emit_int_binop(opcode, out.clone(), lhs, rhs, mnemonic)?;
                self.commit_template_write_target(out_tpl, out, state, mnemonic)
            }
            CompiledOpTplOpcode::Load => {
                let out_tpl = op
                    .output
                    .as_ref()
                    .ok_or_else(|| anyhow!("LOAD template requires output"))?;
                if op.inputs.len() != 2 {
                    bail!("LOAD template requires two inputs");
                }
                let _out_size = self.template_varnode_size(out_tpl, state)?;
                // Space and pointer sizes are architecture-dependent (4 for 32-bit, 8 for 64-bit).
                let space = self.read_template_varnode(&op.inputs[0], state, 0)?;
                let ptr = self.read_template_varnode(&op.inputs[1], state, 0)?;
                let out = self.materialize_write_varnode(out_tpl, state, mnemonic)?;
                if space.is_constant && space.constant_val == 0 {
                    self.emit_const_space_deref(out.clone(), ptr, mnemonic)?;
                } else {
                    self.emitter.emit_load(out.clone(), space, ptr, mnemonic)?;
                }
                self.commit_template_write_target(out_tpl, out, state, mnemonic)
            }
            CompiledOpTplOpcode::SegmentOp
            | CompiledOpTplOpcode::CPoolRef
            | CompiledOpTplOpcode::New
            | CompiledOpTplOpcode::Insert
            | CompiledOpTplOpcode::Extract => {
                let out_tpl = op
                    .output
                    .as_ref()
                    .ok_or_else(|| anyhow!("{} template requires output", mnemonic))?;
                let mut inputs = Vec::with_capacity(op.inputs.len());
                for input_tpl in &op.inputs {
                    inputs.push(self.read_template_varnode(input_tpl, state, 0)?);
                }
                let out = self.materialize_write_varnode(out_tpl, state, mnemonic)?;
                let opcode = self.dataflow_pcode_opcode(op.opcode)?;
                self.emitter
                    .append_checked(opcode, Some(out.clone()), inputs, mnemonic)?;
                self.commit_template_write_target(out_tpl, out, state, mnemonic)
            }
            CompiledOpTplOpcode::Store => {
                if op.output.is_some() || op.inputs.len() != 3 {
                    bail!("STORE template requires three inputs and no output");
                }
                // Space and pointer sizes are architecture-dependent (4 for 32-bit, 8 for 64-bit).
                let space = self.read_template_varnode(&op.inputs[0], state, 0)?;
                let ptr = self.read_template_varnode(&op.inputs[1], state, 0)?;
                let value_size = self.template_varnode_size(&op.inputs[2], state)?;
                let value = self.read_template_varnode(&op.inputs[2], state, value_size)?;
                self.emitter.emit_store(space, ptr, value, mnemonic)
            }
            CompiledOpTplOpcode::Piece
            | CompiledOpTplOpcode::Subpiece
            | CompiledOpTplOpcode::CBranch => {
                let out_tpl = op.output.as_ref();
                if matches!(op.opcode, CompiledOpTplOpcode::CBranch) {
                    if out_tpl.is_some() || op.inputs.len() != 2 {
                        bail!("CBRANCH template requires two inputs and no output");
                    }
                    // Target size is architecture-dependent (4 for 32-bit, 8 for 64-bit).
                    let label = relative_label_target(&op.inputs[0]);
                    let target = self.read_template_varnode(&op.inputs[0], state, 0)?;
                    let target = self.normalize_direct_control_target(target, label.is_some())?;
                    let cond = self.read_template_varnode(&op.inputs[1], state, 1)?;
                    self.emitter.emit_cbranch(target, cond, mnemonic)?;
                    self.note_branch_label(&op.inputs[0], label)?;
                    Ok(())
                } else {
                    let out_tpl =
                        out_tpl.ok_or_else(|| anyhow!("{} template requires output", mnemonic))?;
                    if op.inputs.len() != 2 {
                        bail!("{mnemonic} template requires two inputs");
                    }
                    let out_size = self.template_varnode_size(out_tpl, state)?;
                    let lhs_expected_size = if matches!(op.opcode, CompiledOpTplOpcode::Subpiece) {
                        0
                    } else {
                        out_size
                    };
                    let lhs =
                        self.read_template_varnode(&op.inputs[0], state, lhs_expected_size)?;
                    let rhs_size = self.template_varnode_size(&op.inputs[1], state)?;
                    let rhs = self.read_template_varnode(&op.inputs[1], state, rhs_size)?;
                    let out = self.materialize_write_varnode(out_tpl, state, mnemonic)?;
                    let opcode = self.binary_pcode_opcode(op.opcode)?;
                    self.emitter
                        .emit_int_binop(opcode, out.clone(), lhs, rhs, mnemonic)?;
                    self.commit_template_write_target(out_tpl, out, state, mnemonic)
                }
            }
            // Build: subtable inlining directive. Ghidra executes the matched
            // operand/sub-constructor template; it does not synthesize an
            // architecture-specific effective-address expression from the
            // already decoded display operand.
            CompiledOpTplOpcode::Build => {
                let idx = build_operand_index_from_op(op)?;
                if crate::runtime::diagnostics::sleigh_build_debug_enabled() {
                    let handle = state.handles.get(idx);
                    let has_sub = handle
                        .as_ref()
                        .and_then(|h| h.subtable_state.as_ref())
                        .is_some();
                    let template_src = handle
                        .as_ref()
                        .and_then(|h| h.subtable_state.as_ref())
                        .map(|s| format!("{:?}", s.constructor_template.template_source))
                        .unwrap_or_else(|| "None".to_string());
                    let ops_count = handle
                        .as_ref()
                        .and_then(|h| h.subtable_state.as_ref())
                        .map_or(0, |s| s.constructor_template.ops.len());
                    eprintln!(
                        "[BUILD] operand={idx} has_sub={has_sub} template_src={template_src} ops={ops_count} already_built={}",
                        self.built_operands.contains(&idx)
                    );
                }
                self.emit_build_operand(state, idx)?;
                Ok(())
            }
            // CallOther: user-defined pcodeop. Ghidra emits this as a real
            // CALLOTHER P-code op. Input[0] is the pcodeop index.
            CompiledOpTplOpcode::CallOther => {
                let mut inputs = Vec::new();
                for input in &op.inputs {
                    let size = self.template_varnode_size(input, state)?;
                    inputs.push(self.read_template_varnode(input, state, size)?);
                }
                if let Some(ref out_ref) = op.output {
                    let output = self.materialize_write_varnode(out_ref, state, mnemonic)?;
                    self.emitter
                        .emit_callother(Some(output.clone()), inputs, mnemonic)?;
                    self.commit_template_write_target(out_ref, output, state, mnemonic)
                } else {
                    self.emitter.emit_callother(None, inputs, mnemonic)
                }
            }
            CompiledOpTplOpcode::CrossBuild => {
                if self.pcode_build_secnum >= 0 {
                    bail!(
                        "CROSSBUILD (PTRSUB) while emitting named pcode section {} (Ghidra recursion guard)",
                        self.pcode_build_secnum
                    );
                }
                if self.crossbuild_depth >= 8 {
                    bail!(
                        "CROSSBUILD recursion limit (8) exceeded (depth={})",
                        self.crossbuild_depth
                    );
                }
                if op.inputs.len() < 2 {
                    bail!("CROSSBUILD (PTRSUB) requires two varnode inputs");
                }
                let (target_space, target_offset) =
                    self.crossbuild_flat_address(&op.inputs[0], state)?;
                let target_pc = Self::truncate_to_pointer_size(&target_space, target_offset)?;
                let section = ptrsub_named_section_index(op)?;
                let (ctx_reg, ctx_mask) = match self
                    .crossbuild_contexts
                    .and_then(|contexts| contexts.get(&target_pc))
                {
                    Some(override_bits) => {
                        let mut register = self.compiled.default_context;
                        let mut known_mask = self.compiled.default_context_known_mask;
                        override_bits.apply_to(&mut register, &mut known_mask);
                        (register, known_mask)
                    }
                    None => (
                        self.flow.instruction_context_register,
                        self.flow.instruction_context_known_mask,
                    ),
                };
                self.note_window_read();
                let cross_state = try_bind_runtime_state_at(
                    self.compiled,
                    self.memory_window,
                    self.memory_base,
                    target_pc,
                    ctx_reg,
                    ctx_mask,
                )?;
                let unique_seed =
                    RuntimePcodeEmitter::unique_seed_for_address(self.uniq_mask, target_pc);
                let saved_emit = self.emitter.emit_context();
                let saved_built = std::mem::take(&mut self.built_operands);
                let saved_exported = std::mem::take(&mut self.exported_build_varnodes);
                let saved_inst_start = self.inst_start_address;
                let saved_inst_next = self.inst_next_address;
                // Cross-built p-code executes as part of the enclosing
                // instruction (Hexagon's packet tail), even though its unique
                // temporaries are seeded at the earlier target address.  Keep
                // the enclosing instruction address on emitted ops so CFG
                // construction attributes packet flow to that instruction
                // instead of splitting it onto an earlier packet word.
                self.emitter
                    .set_emit_context(saved_emit.0, saved_emit.1, unique_seed);
                self.inst_start_address = target_pc;
                self.inst_next_address = Some(
                    target_pc
                        .checked_add(
                            u64::try_from(cross_state.length)
                                .map_err(|_| anyhow!("crossbuild target length exceeds u64"))?,
                        )
                        .ok_or_else(|| anyhow!("crossbuild target InstNext overflowed"))?,
                );
                self.crossbuild_depth += 1;
                let saved_sec = self.pcode_build_secnum;
                let emit_result = self.emit_named_section_tree(&cross_state, section, 0);
                self.pcode_build_secnum = saved_sec;
                self.crossbuild_depth -= 1;
                self.exported_build_varnodes = saved_exported;
                self.built_operands = saved_built;
                self.emitter
                    .set_emit_context(saved_emit.0, saved_emit.1, saved_emit.2);
                self.inst_start_address = saved_inst_start;
                self.inst_next_address = saved_inst_next;
                emit_result
            }
            CompiledOpTplOpcode::DelaySlotIndirect => {
                if self.in_delay_slot {
                    bail!(
                        "INDIRECT delay-slot recursion at pcode address 0x{:x}",
                        self.address
                    );
                }
                let delay_total = indirect_placeholder_delay_bytes(op)?;
                self.note_window_read();
                self.in_delay_slot = true;
                let emit_result = (|| -> Result<()> {
                    let mut fall_offset = u64::try_from(state.length)
                        .map_err(|_| anyhow!("delay slot state length exceeds u64"))?;
                    let mut byte_count: u32 = 0;
                    while byte_count < delay_total {
                        let slot_pc = self
                            .address
                            .checked_add(fall_offset)
                            .ok_or_else(|| anyhow!("delay slot address overflow"))?;
                        let (ctx_reg, ctx_mask) = self.delay_slot_context(state, slot_pc)?;
                        let slot_state = try_bind_runtime_state_at(
                            self.compiled,
                            self.memory_window,
                            self.memory_base,
                            slot_pc,
                            ctx_reg,
                            ctx_mask,
                        )?;
                        let slot_len = u32::try_from(slot_state.length)
                            .map_err(|_| anyhow!("delay slot length exceeds u32"))?;
                        if slot_len == 0 {
                            bail!("delay slot decode returned zero length at 0x{slot_pc:x}");
                        }
                        let unique_seed =
                            RuntimePcodeEmitter::unique_seed_for_address(self.uniq_mask, slot_pc);
                        let saved_emit = self.emitter.emit_context();
                        let saved_built = std::mem::take(&mut self.built_operands);
                        let saved_exported = std::mem::take(&mut self.exported_build_varnodes);
                        let saved_inst_start = self.inst_start_address;
                        let saved_inst_next = self.inst_next_address;
                        self.emitter
                            .set_emit_context(slot_pc, saved_emit.1, unique_seed);
                        self.inst_start_address = slot_pc;
                        self.inst_next_address = Some(
                            slot_pc
                                .checked_add(u64::from(slot_len))
                                .ok_or_else(|| anyhow!("delay-slot InstNext overflowed"))?,
                        );
                        // A scoped label of its own, past every template's.
                        let exit_label = self.next_label_base;
                        self.next_label_base = exit_label
                            .checked_add(1)
                            .ok_or_else(|| anyhow!("label base allocator overflow"))?;
                        self.delay_slot_exit_label = Some(exit_label);
                        let inner = if self.note_unimplemented(&slot_state) {
                            Ok(())
                        } else {
                            self.with_label_scope(
                                slot_state.constructor_template.num_labels,
                                &slot_state.constructor_template.ops,
                                |this| {
                                    for cop in &slot_state.constructor_template.ops {
                                        this.emit_op_template(&slot_state, cop)?;
                                    }
                                    Ok(())
                                },
                            )
                        };
                        self.delay_slot_exit_label = None;
                        self.label_positions
                            .insert(exit_label, self.emitter.op_count()?);
                        self.exported_build_varnodes = saved_exported;
                        self.built_operands = saved_built;
                        self.emitter
                            .set_emit_context(saved_emit.0, saved_emit.1, saved_emit.2);
                        self.inst_start_address = saved_inst_start;
                        self.inst_next_address = saved_inst_next;
                        inner?;
                        fall_offset = fall_offset
                            .checked_add(u64::from(slot_len))
                            .ok_or_else(|| anyhow!("delay slot fallthrough offset overflow"))?;
                        byte_count = byte_count
                            .checked_add(slot_len)
                            .ok_or_else(|| anyhow!("delay slot byte count overflow"))?;
                    }
                    // Only the instruction's own delay slot moves its
                    // fall-through, not one inside a CROSSBUILD target.
                    if self.crossbuild_depth == 0 {
                        self.delay_slot_bytes = self.delay_slot_bytes.max(byte_count);
                    }
                    Ok(())
                })();
                self.in_delay_slot = false;
                emit_result
            }
            CompiledOpTplOpcode::Unsupported => bail!(
                "compiled op template {} is not executable in compiled-table cutover",
                mnemonic
            ),
        }
    }

    fn emit_build_operand(
        &mut self,
        state: &RuntimeConstructState,
        operand_index: usize,
    ) -> Result<()> {
        if !self.built_operands.insert(operand_index) {
            return Ok(());
        }
        let saved_sec = self.pcode_build_secnum;
        let result = (|| -> Result<()> {
            let handle = state
                .handles
                .get(operand_index)
                .ok_or_else(|| anyhow!("BUILD operand {operand_index} has no bound handle"))?;
            let Some(child) = handle.subtable_state.as_deref() else {
                return Ok(());
            };
            if self.note_unimplemented(child) {
                return Ok(());
            }
            if child.constructor_template.template_source != CompiledTemplateSource::SpecDerived {
                bail!(
                    "BUILD operand {operand_index} is not backed by a SpecDerived subconstructor"
                );
            }
            if crate::runtime::diagnostics::sleigh_build_debug_enabled() {
                eprintln!(
                    "[emit_build_operand] operand={operand_index} mnemonic={} child_ops_count={}",
                    child.mnemonic,
                    child.constructor_template.ops.len()
                );
                for (i, child_op) in child.constructor_template.ops.iter().enumerate() {
                    eprintln!("  [child_op {}] {:?}", i, child_op.opcode);
                }
            }
            // Ghidra: each sub-constructor's BUILD scope is independent. Save and
            // restore `built_operands` so that child operand indices (e.g. 0 for the
            // base register within a memory-addressing subtable) are not mistakenly
            // treated as "already built" because the parent used the same numeric
            // index for a different operand (e.g. 0 for the memory operand itself).
            let saved_built = std::mem::take(&mut self.built_operands);
            let saved_exported = std::mem::take(&mut self.exported_build_varnodes);
            // Child negative handles name its own BUILD results. Resolve its
            // export before restoring the caller, and publish only that result.
            let child_result = (|| -> Result<Option<Varnode>> {
                // Ghidra `PcodeBuilder::appendBuild`: the current named section
                // (`secnum`, -1 for the main template) selects the child
                // constructor's named template of the same section id, falling
                // back to its main template when it has none. Hexagon's
                // `<<COMMIT_COND>>`/`<<FLOW>>` phases and every other sectioned
                // language rely on this propagation.
                if self.pcode_build_secnum >= 0 {
                    let section = usize::try_from(self.pcode_build_secnum)
                        .map_err(|_| anyhow!("negative p-code build section"))?;
                    self.emit_named_section_tree(child, section, 0)?;
                } else {
                    self.with_label_scope(
                        child.constructor_template.num_labels,
                        &child.constructor_template.ops,
                        |this| {
                            for child_op in &child.constructor_template.ops {
                                this.emit_op_template(child, child_op)?;
                            }
                            Ok(())
                        },
                    )?;
                }
                Ok(child
                    .constructor_template
                    .result
                    .as_ref()
                    .and_then(|export_tpl| {
                        let tpl = CompiledVarnodeTpl::HandleTpl(Box::new(export_tpl.clone()));
                        self.resolve_varnode_tpl(&tpl, child).ok()
                    }))
            })();
            self.exported_build_varnodes = saved_exported;
            self.built_operands = saved_built;
            if let Some(varnode) = child_result? {
                let handle_key = exported_build_handle_key(operand_index)?;
                self.exported_build_varnodes.insert(handle_key, varnode);
            }
            Ok(())
        })();
        self.pcode_build_secnum = saved_sec;
        result
    }

    /// Ghidra `SleighBuilder::buildEmpty`: a constructor that has no p-code of
    /// its own for `section` still propagates that named phase to its subtable
    /// operands. Wrappers (`:^instruction` phase constructors) have no named
    /// templates themselves; their nested instruction constructor does.
    fn emit_named_section_tree(
        &mut self,
        state: &RuntimeConstructState,
        section: usize,
        depth: usize,
    ) -> Result<()> {
        if depth > 64 {
            bail!("named p-code section {section} recursion limit exceeded");
        }
        if self.note_unimplemented(state) {
            return Ok(());
        }
        if let Some(named) = state.named_templates.get(section).and_then(Option::as_ref) {
            let saved_sec = self.pcode_build_secnum;
            let saved_built = std::mem::take(&mut self.built_operands);
            let saved_exported = std::mem::take(&mut self.exported_build_varnodes);
            self.pcode_build_secnum = i32::try_from(section)
                .map_err(|_| anyhow!("p-code section {section} exceeds i32"))?;
            let result = self.with_label_scope(named.num_labels, &named.ops, |this| {
                for op in &named.ops {
                    this.emit_op_template(state, op)?;
                }
                Ok(())
            });
            self.pcode_build_secnum = saved_sec;
            self.exported_build_varnodes = saved_exported;
            self.built_operands = saved_built;
            return result;
        }
        for handle in &state.handles {
            if let Some(child) = handle.subtable_state.as_deref() {
                self.emit_named_section_tree(child, section, depth + 1)?;
            }
        }
        Ok(())
    }

    fn template_varnode_size(
        &mut self,
        template: &CompiledVarnodeTpl,
        state: &RuntimeConstructState,
    ) -> Result<u32> {
        match template {
            CompiledVarnodeTpl::Varnode { size, .. } => {
                let value = self.resolve_const_value(size, state)?;
                u32::try_from(value).map_err(|_| anyhow!("VarnodeTpl size {value} exceeds u32"))
            }
            CompiledVarnodeTpl::HandleTpl(handle_tpl) => {
                let size = handle_tpl
                    .size
                    .as_ref()
                    .ok_or_else(|| anyhow!("HandleTpl size is missing"))?;
                let value = self.resolve_const_value(size, state)?;
                u32::try_from(value).map_err(|_| anyhow!("HandleTpl size {value} exceeds u32"))
            }
        }
    }

    fn read_template_varnode(
        &mut self,
        template: &CompiledVarnodeTpl,
        state: &RuntimeConstructState,
        expected_size: u32,
    ) -> Result<Varnode> {
        match template {
            CompiledVarnodeTpl::Varnode { .. } | CompiledVarnodeTpl::HandleTpl(_) => {
                // Ghidra: check isDynamic before resolving — emit LOAD for dynamic memory inputs.
                if let Some(loaded) = self.dynamic_memory_source(template, state)? {
                    if expected_size > 0 && loaded.size != expected_size {
                        bail!(
                            "dynamic memory source size {} did not match expected size {expected_size}",
                            loaded.size
                        );
                    }
                    return Ok(loaded);
                }
                let varnode = self.resolve_varnode_tpl(template, state)?;
                if expected_size > 0 && varnode.size != expected_size {
                    bail!(
                        "VarnodeTpl size {} did not match expected size {expected_size}",
                        varnode.size
                    );
                }
                Ok(varnode)
            }
        }
    }

    fn materialize_write_varnode(
        &mut self,
        template: &CompiledVarnodeTpl,
        state: &RuntimeConstructState,
        _mnemonic: &str,
    ) -> Result<Varnode> {
        if let Some(target) = self.dynamic_memory_target(template, state)? {
            Ok(target.temp)
        } else {
            self.template_write_target(template, state)
        }
    }

    fn commit_template_write_target(
        &mut self,
        template: &CompiledVarnodeTpl,
        value: Varnode,
        state: &RuntimeConstructState,
        mnemonic: &str,
    ) -> Result<()> {
        if let Some(target) = self.dynamic_memory_target(template, state)? {
            let ptr = self.dynamic_pointer(target.ptr, target.plus)?;
            self.emitter.emit_store(target.space, ptr, value, mnemonic)
        } else {
            let _ = (value, mnemonic);
            self.template_write_target(template, state).map(|_| ())
        }
    }

    fn write_template_target(
        &mut self,
        template: &CompiledVarnodeTpl,
        value: Varnode,
        state: &RuntimeConstructState,
        mnemonic: &str,
    ) -> Result<()> {
        let out = self.template_write_target(template, state)?;
        self.emitter.emit_copy(out, value, mnemonic)
    }

    fn template_write_target(
        &mut self,
        template: &CompiledVarnodeTpl,
        state: &RuntimeConstructState,
    ) -> Result<Varnode> {
        match template {
            CompiledVarnodeTpl::Varnode { .. } | CompiledVarnodeTpl::HandleTpl(_) => {
                self.resolve_varnode_tpl(template, state)
            }
        }
    }

    fn dynamic_memory_target(
        &mut self,
        template: &CompiledVarnodeTpl,
        state: &RuntimeConstructState,
    ) -> Result<Option<DynamicMemoryTarget>> {
        let CompiledVarnodeTpl::Varnode {
            space,
            offset,
            size,
        } = template
        else {
            return Ok(None);
        };
        let Some(handle_index) =
            handle_selector_index_in_space(space, CompiledHandleSelector::Space)
        else {
            return Ok(None);
        };
        let Some((offset_handle, plus)) = offset_handle_selector(offset) else {
            return Ok(None);
        };
        if offset_handle != handle_index {
            return Ok(None);
        }
        let handle = state
            .handles
            .get(handle_index)
            .ok_or_else(|| anyhow!("handle {} is missing or unresolved", handle_index))?;
        let Some(target_space) = handle.fixed.space.as_ref() else {
            return Ok(None);
        };
        if target_space.index == 0
            || &*target_space.name == "const"
            || &*target_space.name == "register"
            || &*target_space.name == "unique"
            || target_space.index == self.compiled.sla_register_space_index
            || target_space.index == self.unique_space_index
        {
            return Ok(None);
        }
        if handle.fixed.offset_space.is_none() {
            return Ok(None);
        }
        if !handle.fixed.fixable {
            bail!("dynamic memory handle {handle_index} is not fixable");
        }
        let space = handle
            .fixed
            .space
            .as_ref()
            .ok_or_else(|| anyhow!("dynamic memory handle {handle_index} missing space"))?;
        let offset_space =
            handle.fixed.offset_space.as_ref().ok_or_else(|| {
                anyhow!("dynamic memory handle {handle_index} missing offset space")
            })?;
        let temp_space =
            handle.fixed.temp_space.as_ref().ok_or_else(|| {
                anyhow!("dynamic memory handle {handle_index} missing temp space")
            })?;
        let target_size = u32::try_from(self.resolve_const_value(size, state)?)
            .map_err(|_| anyhow!("dynamic memory target size exceeds u32"))?;
        let ptr = Varnode {
            space_id: offset_space.index,
            offset: handle.fixed.offset_offset,
            size: handle.fixed.offset_size,
            is_constant: false,
            constant_val: 0,
        };
        let temp_offset = match plus {
            Some(plus) => resolve_offset_plus(handle, plus)?,
            None => handle.fixed.temp_offset,
        };
        Ok(Some(DynamicMemoryTarget {
            space: space_id_const_varnode(space, "dynamic memory target")?,
            ptr,
            temp: Varnode {
                space_id: temp_space.index,
                offset: temp_offset,
                size: target_size,
                is_constant: false,
                constant_val: 0,
            },
            size: target_size,
            plus: plus.map_or(0, |plus| plus & 0xFFFF),
        }))
    }

    /// The address a dynamic operand's LOAD or STORE uses: the handle's
    /// pointer, plus the byte offset of a bit range (`m128[64,64]`).
    ///
    /// Ghidra `PcodeEmit.generatePointerAdd`: a nonzero `[handle:offset+plus]`
    /// adds the offset into the runtime bit-range temporary
    /// (`UniqueLayout.RUNTIME_BITRANGE_EA`, `uniqbase + 0x100`) before the
    /// access. Without it the access would read or write the operand's
    /// low bytes.
    fn dynamic_pointer(&mut self, ptr: Varnode, plus: u64) -> Result<Varnode> {
        if plus == 0 {
            return Ok(ptr);
        }
        let ea = Varnode {
            space_id: self.unique_space_index,
            offset: self
                .compiled
                .sla_uniqbase
                .checked_add(RUNTIME_BITRANGE_EA)
                .ok_or_else(|| anyhow!("bit-range effective address offset overflowed"))?,
            size: ptr.size,
            is_constant: false,
            constant_val: 0,
        };
        let size = ptr.size;
        self.emitter.emit_int_binop(
            PcodeOpcode::IntAdd,
            ea.clone(),
            ptr,
            const_varnode(plus, size),
            "INT_ADD",
        )?;
        Ok(ea)
    }

    /// Ghidra `VarnodeTpl.isDynamic(walker)` path for **input** varnodes.
    ///
    /// When the offset ConstTpl of a VarnodeTpl is a HANDLE reference (selector=Offset)
    /// and the resolved FixedHandle has a non-null `offset_space`, Ghidra's `PcodeEmit.dump()`
    /// emits a synthetic LOAD op to materialise the value before the parent op.
    ///
    /// Returns the temp varnode (LOAD output) if a LOAD was emitted; `None` otherwise.
    fn dynamic_memory_source(
        &mut self,
        template: &CompiledVarnodeTpl,
        state: &RuntimeConstructState,
    ) -> Result<Option<Varnode>> {
        // Only `Varnode { space, offset, size }` can be dynamic (matches Ghidra's VarnodeTpl).
        let CompiledVarnodeTpl::Varnode { offset, size, .. } = template else {
            return Ok(None);
        };

        // isDynamic condition 1: offset.getType() == ConstTpl.HANDLE, either
        // `[handle:offset]` or a bit range of it, `[handle:offset+plus]`.
        let Some((handle_index, plus)) = offset_handle_selector(offset) else {
            return Ok(None);
        };

        let handle = state
            .handles
            .get(handle_index)
            .ok_or_else(|| anyhow!("handle {} is missing or unresolved", handle_index))?;

        // isDynamic condition 2: fixedHandle.offset_space != null
        if handle.fixed.offset_space.is_none() {
            return Ok(None);
        }

        let space = handle
            .fixed
            .space
            .as_ref()
            .ok_or_else(|| anyhow!("dynamic source handle {} missing space", handle_index))?;
        let offset_space = handle.fixed.offset_space.as_ref().ok_or_else(|| {
            anyhow!(
                "dynamic source handle {} missing offset_space",
                handle_index
            )
        })?;
        let temp_space =
            handle.fixed.temp_space.as_ref().ok_or_else(|| {
                anyhow!("dynamic source handle {} missing temp_space", handle_index)
            })?;

        let data_size = u32::try_from(self.resolve_const_value(size, state)?)
            .map_err(|_| anyhow!("dynamic memory source size exceeds u32"))?;

        // Ghidra: generateLocation → incache[i] = (temp_space, temp_offset, size)
        //         generatePointer  → dyncache[1] = (offset_space, offset_offset, offset_size)
        //         dump LOAD(ram_id, ptr) → temp
        let space_id = space_id_const_varnode(space, "dynamic memory source")?;
        let ptr = Varnode {
            space_id: offset_space.index,
            offset: handle.fixed.offset_offset,
            size: handle.fixed.offset_size,
            is_constant: false,
            constant_val: 0,
        };
        // generateLocation: a bit range lands at `temp_offset + plus` (ConstTpl
        // V_OFFSET_PLUS fix), loaded from `ptr + plus` (generatePointerAdd).
        let (temp_offset, plus) = match plus {
            Some(plus) => (resolve_offset_plus(handle, plus)?, plus & 0xFFFF),
            None => (handle.fixed.temp_offset, 0),
        };
        let temp = Varnode {
            space_id: temp_space.index,
            offset: temp_offset,
            size: data_size,
            is_constant: false,
            constant_val: 0,
        };

        let ptr = self.dynamic_pointer(ptr, plus)?;
        if space.index == 0 || &*space.name == "const" {
            self.emit_const_space_deref(temp.clone(), ptr, "COPY")?;
        } else {
            self.emitter
                .emit_load(temp.clone(), space_id, ptr, "LOAD")?;
        }

        Ok(Some(temp))
    }

    /// SLEIGH `*[const]:N expr` treats the dynamic value as an immediate in the
    /// constant space rather than a memory address to dereference via `LOAD`.
    fn emit_const_space_deref(&mut self, out: Varnode, src: Varnode, mnemonic: &str) -> Result<()> {
        if src.size == out.size {
            self.emitter.emit_copy(out, src, mnemonic)
        } else if src.size < out.size {
            self.emitter
                .append_checked(PcodeOpcode::IntZExt, Some(out), vec![src], mnemonic)
        } else {
            self.emitter.append_checked(
                PcodeOpcode::SubPiece,
                Some(out),
                vec![src, const_varnode(0, 4)],
                mnemonic,
            )
        }
    }

    fn resolve_varnode_tpl(
        &mut self,
        template: &CompiledVarnodeTpl,
        state: &RuntimeConstructState,
    ) -> Result<Varnode> {
        match template {
            CompiledVarnodeTpl::Varnode {
                space,
                offset,
                size,
            } => {
                if let Some(exported_vn) =
                    self.exported_build_varnode(space, offset, size, state)?
                {
                    return Ok(exported_vn);
                }
                let space = self.resolve_space_tpl(space, state)?;
                if (space.index == 0 || &*space.name == "const")
                    && handle_selector_index(offset, CompiledHandleSelector::Offset).is_some()
                {
                    let handle_index =
                        handle_selector_index(offset, CompiledHandleSelector::Offset)
                            .expect("checked above");
                    let handle = state.handles.get(handle_index).ok_or_else(|| {
                        anyhow!("handle {} is missing or unresolved", handle_index)
                    })?;
                    if let Some(offset_space) = &handle.fixed.offset_space {
                        let size = u32::try_from(self.resolve_const_value(size, state)?)
                            .map_err(|_| anyhow!("VarnodeTpl size exceeds u32"))?;
                        if offset_space.index == 0 || &*offset_space.name == "const" {
                            return Ok(const_varnode(handle.fixed.offset_offset, size));
                        }
                        return Ok(Varnode {
                            space_id: offset_space.index,
                            offset: self
                                .wrap_space_offset(offset_space, handle.fixed.offset_offset),
                            size,
                            is_constant: false,
                            constant_val: 0,
                        });
                    }
                }
                let offset = self.resolve_const_value(offset, state)?;
                let size = u32::try_from(self.resolve_const_value(size, state)?)
                    .map_err(|_| anyhow!("VarnodeTpl size exceeds u32"))?;
                if space.index == 0 || &*space.name == "const" {
                    return Ok(const_varnode(offset, size));
                }
                Ok(Varnode {
                    space_id: space.index,
                    offset: self.wrap_space_offset(&space, offset),
                    size,
                    is_constant: false,
                    constant_val: 0,
                })
            }
            CompiledVarnodeTpl::HandleTpl(handle_tpl) => {
                if let Some(ptr_space_tpl) = &handle_tpl.ptr_space {
                    let ptr_space = self.resolve_space_tpl(ptr_space_tpl, state)?;
                    let ptr_offset_tpl = handle_tpl
                        .ptr_offset
                        .as_ref()
                        .ok_or_else(|| anyhow!("HandleTpl missing ptr_offset"))?;
                    let ptr_offset = self.resolve_const_value(ptr_offset_tpl, state)?;
                    let ptr_size = handle_tpl
                        .ptr_size
                        .as_ref()
                        .map(|size| self.resolve_const_value(size, state))
                        .transpose()
                        .and_then(|size| required_const_tpl_u32(size, "HandleTpl ptr_size"))?;
                    if ptr_space.index == 0 || &*ptr_space.name == "const" {
                        return Ok(const_varnode(ptr_offset, ptr_size));
                    }
                    return Ok(Varnode {
                        space_id: ptr_space.index,
                        offset: self.wrap_space_offset(&ptr_space, ptr_offset),
                        size: ptr_size,
                        is_constant: false,
                        constant_val: 0,
                    });
                }
                let space = if let Some(space) = &handle_tpl.space {
                    self.resolve_space_tpl(space, state)?
                } else {
                    bail!("HandleTpl missing space")
                };
                let offset = if let Some(offset) = &handle_tpl.ptr_offset {
                    self.resolve_const_value(offset, state)?
                } else {
                    bail!("HandleTpl missing ptr_offset")
                };
                let size_tpl = handle_tpl
                    .size
                    .as_ref()
                    .ok_or_else(|| anyhow!("HandleTpl size is missing"))?;
                let size = u32::try_from(self.resolve_const_value(size_tpl, state)?)
                    .map_err(|_| anyhow!("HandleTpl size exceeds u32"))?;
                if space.index == 0 || &*space.name == "const" {
                    return Ok(const_varnode(offset, size));
                }
                Ok(Varnode {
                    space_id: space.index,
                    offset: self.wrap_space_offset(&space, offset),
                    size,
                    is_constant: false,
                    constant_val: 0,
                })
            }
        }
    }

    fn exported_build_varnode(
        &mut self,
        space: &CompiledSpaceTpl,
        offset: &CompiledConstTpl,
        size: &CompiledConstTpl,
        state: &RuntimeConstructState,
    ) -> Result<Option<Varnode>> {
        let Some(handle_index) =
            negative_handle_selector_index_in_space(space, CompiledHandleSelector::Space)
        else {
            return Ok(None);
        };
        if !matches_negative_handle_selector(offset, handle_index, CompiledHandleSelector::Offset)
            || !matches_negative_handle_selector(size, handle_index, CompiledHandleSelector::Size)
        {
            return Ok(None);
        }
        let varnode = self
            .exported_build_varnodes
            .get(&handle_index)
            .cloned()
            .ok_or_else(|| anyhow!("exported BUILD handle {handle_index} is missing"))?;
        let _ = (size, state);
        Ok(Some(varnode))
    }

    fn resolve_space_tpl(
        &mut self,
        template: &CompiledSpaceTpl,
        state: &RuntimeConstructState,
    ) -> Result<crate::runtime::spine::RuntimeSpaceRef> {
        match template {
            CompiledSpaceTpl::SpaceRef(space) => {
                Ok(crate::runtime::spine::RuntimeSpaceRef::from_compiled(space))
            }
            CompiledSpaceTpl::Const(const_tpl) => {
                let space_id = self.resolve_const_value(const_tpl, state)?;
                // Look up the space name from the SLA-derived space table instead
                // of using a hardcoded architecture-specific mapping.
                if let Some(space_ref) = self.compiled.sla_spaces.get(&space_id) {
                    return Ok(crate::runtime::spine::RuntimeSpaceRef::from_compiled(
                        space_ref,
                    ));
                }
                bail!("SpaceTpl references unknown SLA space id {space_id}")
            }
        }
    }

    fn resolve_const_value(
        &mut self,
        template: &CompiledConstTpl,
        state: &RuntimeConstructState,
    ) -> Result<u64> {
        match template {
            CompiledConstTpl::Real { value } => Ok(*value),
            CompiledConstTpl::Integer { value, .. } if *value >= 0 => {
                u64::try_from(*value).map_err(|_| anyhow!("positive integer ConstTpl exceeds u64"))
            }
            CompiledConstTpl::Integer { value, .. } => Ok(i64_to_u64_bits(*value)),
            CompiledConstTpl::InstStart => Ok(self.inst_start_address),
            CompiledConstTpl::InstNext => match self.inst_next_address {
                Some(next) => Ok(next),
                None => {
                    let fall_offset = self.inst_next_fall_offset(state)?;
                    self.inst_start_address
                        .checked_add(fall_offset)
                        .ok_or_else(|| anyhow!("InstNext address overflowed"))
                }
            },
            CompiledConstTpl::SpaceId(space) => Ok(space.index),
            CompiledConstTpl::Handle {
                handle_index,
                selector,
                plus,
            } => {
                let handle_index = checked_handle_index(*handle_index, "template")?;
                let handle = state
                    .handles
                    .get(handle_index)
                    .ok_or_else(|| anyhow!("handle {} is missing or unresolved", handle_index))?;

                if matches!(selector, CompiledHandleSelector::OffsetPlus) {
                    let plus = plus.ok_or_else(|| anyhow!("offset_plus handle is missing plus"))?;
                    return resolve_offset_plus(handle, plus);
                }

                reject_non_offset_handle_plus(*plus, "template")?;
                let val = self.resolve_fixed_handle_selector(handle, *selector)?;
                Ok(val)
            }
            CompiledConstTpl::Relative { value: label_num } => {
                // Emit a sentinel value; resolveRelatives() in finish() will replace it
                // with the actual relative op offset after all ops are emitted.
                // Uses Ghidra's convention: -(label_num + 1) so the value is in the
                // RELATIVE_LABEL_SENTINEL_THRESHOLD range (large unsigned values).
                let scoped = self.scoped_label(*label_num)?;
                encode_relative_sentinel(scoped)
            }
            CompiledConstTpl::InstNext2 => {
                // Ghidra: inst_next2 = inst_next + delay_slot_instruction_length.
                // `inst_next` = address of the instruction after the current one.
                // `delay_slot_length` = actual length of the instruction in the delay slot,
                // pre-decoded in `precompute_delay_slot_length`.
                let inst_next = match self.inst_next_address {
                    Some(next) => next,
                    None => {
                        let fall_offset = self.inst_next_fall_offset(state)?;
                        self.inst_start_address
                            .checked_add(fall_offset)
                            .ok_or_else(|| anyhow!("InstNext2 base address overflowed"))?
                    }
                };
                let delay_len = self
                    .delay_slot_length
                    .ok_or_else(|| anyhow!("InstNext2 requires decoded delay-slot length"))?;
                let delay_len = u64::from(delay_len);
                inst_next
                    .checked_add(delay_len)
                    .ok_or_else(|| anyhow!("InstNext2 address overflowed"))
            }
            CompiledConstTpl::CurSpace => self.compiled.sla_default_cur_space_index(),
            CompiledConstTpl::CurSpaceSize => self
                .compiled
                .sla_default_cur_space_pointer_size()
                .map(u64::from),
            CompiledConstTpl::FlowRef => self
                .flow
                .flow_ref_addr
                .ok_or_else(|| anyhow!("ConstTpl FlowRef requires FlowEmitOptions.flow_ref_addr")),
            CompiledConstTpl::FlowRefSize => {
                let idx = self.flow.flow_ref_space_index.ok_or_else(|| {
                    anyhow!("ConstTpl FlowRefSize requires FlowEmitOptions.flow_ref_space_index")
                })?;
                let space = self.compiled.sla_spaces.get(&idx).ok_or_else(|| {
                    anyhow!("FlowRefSize space index {idx} missing from sla_spaces")
                })?;
                if space.addr_size == 0 {
                    bail!("FlowRefSize space {} has addr_size=0", space.name);
                }
                Ok(u64::from(space.addr_size))
            }
            CompiledConstTpl::FlowDest => self.flow.flow_dest_addr.ok_or_else(|| {
                anyhow!("ConstTpl FlowDest requires FlowEmitOptions.flow_dest_addr")
            }),
            CompiledConstTpl::FlowDestSize => {
                let idx = self.flow.flow_dest_space_index.ok_or_else(|| {
                    anyhow!("ConstTpl FlowDestSize requires FlowEmitOptions.flow_dest_space_index")
                })?;
                let space = self.compiled.sla_spaces.get(&idx).ok_or_else(|| {
                    anyhow!("FlowDestSize space index {idx} missing from sla_spaces")
                })?;
                if space.addr_size == 0 {
                    bail!("FlowDestSize space {} has addr_size=0", space.name);
                }
                Ok(u64::from(space.addr_size))
            }
        }
    }

    fn inst_next_fall_offset(&self, state: &RuntimeConstructState) -> Result<u64> {
        if let Some(instruction_length) = self.flow.instruction_length {
            return Ok(instruction_length);
        }
        if state.length > 0 {
            return u64::try_from(state.length)
                .map_err(|_| anyhow!("InstNext state length exceeds u64"));
        }
        bail!("InstNext requires decoded instruction length")
    }

    fn resolve_fixed_handle_selector(
        &self,
        handle: &RuntimeHandle,
        selector: CompiledHandleSelector,
    ) -> Result<u64> {
        match selector {
            CompiledHandleSelector::Space => {
                // Ghidra: ConstTpl.fixSpace() — when offset_space != null (dynamic),
                // returns temp_space rather than the primary space.
                if handle.fixed.offset_space.is_some() {
                    handle
                        .fixed
                        .temp_space
                        .as_ref()
                        .map(|s| s.index)
                        .ok_or_else(|| {
                            anyhow!("dynamic handle missing temp_space for Space selector")
                        })
                } else {
                    handle
                        .fixed
                        .space
                        .as_ref()
                        .map(|space| space.index)
                        .ok_or_else(|| anyhow!("fixed handle missing space"))
                }
            }
            CompiledHandleSelector::Offset => {
                // Ghidra: ConstTpl.fix() for V_OFFSET — when offset_space != null (dynamic),
                // returns temp_offset (the output temp of the implicit LOAD) rather than
                // offset_offset (the pointer location).
                if handle.fixed.offset_space.is_some() {
                    Ok(handle.fixed.temp_offset)
                } else {
                    Ok(handle.fixed.offset_offset)
                }
            }
            CompiledHandleSelector::Size => Ok(u64::from(handle.fixed.size)),
            CompiledHandleSelector::OffsetPlus => {
                unreachable!("OffsetPlus is handled before calling resolve_fixed_handle_selector")
            }
        }
    }

    fn unary_pcode_opcode(&self, opcode: CompiledOpTplOpcode) -> Result<PcodeOpcode> {
        Ok(match opcode {
            CompiledOpTplOpcode::IntZExt => PcodeOpcode::IntZExt,
            CompiledOpTplOpcode::IntSExt => PcodeOpcode::IntSExt,
            CompiledOpTplOpcode::Int2Comp => PcodeOpcode::Int2Comp,
            CompiledOpTplOpcode::IntNegate => PcodeOpcode::IntNegate,
            CompiledOpTplOpcode::BoolNegate => PcodeOpcode::BoolNegate,
            CompiledOpTplOpcode::PopCount => PcodeOpcode::PopCount,
            CompiledOpTplOpcode::LzCount => PcodeOpcode::LzCount,
            CompiledOpTplOpcode::Cast => PcodeOpcode::Cast,
            CompiledOpTplOpcode::FloatNan => PcodeOpcode::FloatNan,
            CompiledOpTplOpcode::FloatNeg => PcodeOpcode::FloatNeg,
            CompiledOpTplOpcode::FloatAbs => PcodeOpcode::FloatAbs,
            CompiledOpTplOpcode::FloatSqrt => PcodeOpcode::FloatSqrt,
            CompiledOpTplOpcode::FloatInt2Float => PcodeOpcode::FloatInt2Float,
            CompiledOpTplOpcode::FloatFloat2Float => PcodeOpcode::FloatFloat2Float,
            CompiledOpTplOpcode::FloatTrunc => PcodeOpcode::FloatTrunc,
            CompiledOpTplOpcode::FloatCeil => PcodeOpcode::FloatCeil,
            CompiledOpTplOpcode::FloatFloor => PcodeOpcode::FloatFloor,
            CompiledOpTplOpcode::FloatRound => PcodeOpcode::FloatRound,
            _ => bail!("unsupported unary compiled opcode {}", opcode.as_str()),
        })
    }

    fn binary_pcode_opcode(&self, opcode: CompiledOpTplOpcode) -> Result<PcodeOpcode> {
        Ok(match opcode {
            CompiledOpTplOpcode::IntAdd => PcodeOpcode::IntAdd,
            CompiledOpTplOpcode::IntSub => PcodeOpcode::IntSub,
            CompiledOpTplOpcode::IntCarry => PcodeOpcode::IntCarry,
            CompiledOpTplOpcode::IntSCarry => PcodeOpcode::IntSCarry,
            CompiledOpTplOpcode::IntSBorrow => PcodeOpcode::IntSBorrow,
            CompiledOpTplOpcode::IntAnd => PcodeOpcode::IntAnd,
            CompiledOpTplOpcode::IntOr => PcodeOpcode::IntOr,
            CompiledOpTplOpcode::IntXor => PcodeOpcode::IntXor,
            CompiledOpTplOpcode::IntMult => PcodeOpcode::IntMult,
            CompiledOpTplOpcode::IntDiv => PcodeOpcode::IntDiv,
            CompiledOpTplOpcode::IntSDiv => PcodeOpcode::IntSDiv,
            CompiledOpTplOpcode::IntRem => PcodeOpcode::IntRem,
            CompiledOpTplOpcode::IntSRem => PcodeOpcode::IntSRem,
            CompiledOpTplOpcode::IntLeft => PcodeOpcode::IntLeft,
            CompiledOpTplOpcode::IntRight => PcodeOpcode::IntRight,
            CompiledOpTplOpcode::IntSRight => PcodeOpcode::IntSRight,
            CompiledOpTplOpcode::IntEqual => PcodeOpcode::IntEqual,
            CompiledOpTplOpcode::IntNotEqual => PcodeOpcode::IntNotEqual,
            CompiledOpTplOpcode::IntLess => PcodeOpcode::IntLess,
            CompiledOpTplOpcode::IntLessEqual => PcodeOpcode::IntLessEqual,
            CompiledOpTplOpcode::IntSLess => PcodeOpcode::IntSLess,
            CompiledOpTplOpcode::IntSLessEqual => PcodeOpcode::IntSLessEqual,
            CompiledOpTplOpcode::BoolXor => PcodeOpcode::BoolXor,
            CompiledOpTplOpcode::BoolAnd => PcodeOpcode::BoolAnd,
            CompiledOpTplOpcode::BoolOr => PcodeOpcode::BoolOr,
            CompiledOpTplOpcode::FloatEqual => PcodeOpcode::FloatEqual,
            CompiledOpTplOpcode::FloatNotEqual => PcodeOpcode::FloatNotEqual,
            CompiledOpTplOpcode::FloatLess => PcodeOpcode::FloatLess,
            CompiledOpTplOpcode::FloatLessEqual => PcodeOpcode::FloatLessEqual,
            CompiledOpTplOpcode::FloatAdd => PcodeOpcode::FloatAdd,
            CompiledOpTplOpcode::FloatDiv => PcodeOpcode::FloatDiv,
            CompiledOpTplOpcode::FloatMult => PcodeOpcode::FloatMult,
            CompiledOpTplOpcode::FloatSub => PcodeOpcode::FloatSub,
            CompiledOpTplOpcode::Piece => PcodeOpcode::Piece,
            CompiledOpTplOpcode::Subpiece => PcodeOpcode::SubPiece,
            _ => bail!("unsupported binary compiled opcode {}", opcode.as_str()),
        })
    }

    fn dataflow_pcode_opcode(&self, opcode: CompiledOpTplOpcode) -> Result<PcodeOpcode> {
        Ok(match opcode {
            CompiledOpTplOpcode::SegmentOp => PcodeOpcode::SegmentOp,
            CompiledOpTplOpcode::CPoolRef => PcodeOpcode::CPoolRef,
            CompiledOpTplOpcode::New => PcodeOpcode::New,
            CompiledOpTplOpcode::Insert => PcodeOpcode::Insert,
            CompiledOpTplOpcode::Extract => PcodeOpcode::Extract,
            _ => bail!("unsupported dataflow compiled opcode {}", opcode.as_str()),
        })
    }
}

impl RuntimeTemplateExecutor for CompiledTableEmitter<'_> {
    fn emit_op_template(
        &mut self,
        state: &RuntimeConstructState,
        op: &CompiledOpTpl,
    ) -> Result<()> {
        CompiledTableEmitter::emit_op_template(self, state, op)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::{
        CompiledConstructTpl, CompiledConstructorTemplate, CompiledDisplayTemplate,
        CompiledLanguageLayout,
    };
    use crate::runtime::spine::RuntimeMatchTrace;

    fn minimal_frontend_with_spaces(
        spaces: std::collections::BTreeMap<u64, CompiledSpaceRef>,
    ) -> CompiledFrontend {
        CompiledFrontend {
            arch: "test".to_string(),
            default_context: Default::default(),
            default_context_known_mask: Default::default(),
            entry_spec: "test.slaspec".to_string(),
            entry_id: "test".to_string(),
            include_manifest: Vec::new(),
            defines: Vec::new(),
            definitions: Vec::new(),
            macros: Vec::new(),
            constructors: Vec::new(),
            subtables: std::collections::BTreeMap::new(),
            language_layout: CompiledLanguageLayout {
                address_spaces: Vec::new(),
                registers: Vec::new(),
                token_fields: Vec::new(),
                context_fields: Vec::new(),
                subtables: Vec::new(),
                display_templates: Vec::new(),
            },
            construct_templates: Vec::new(),
            pcode_ops: Vec::new(),
            pattern_nodes: Vec::new(),
            sla_spaces: spaces,
            sla_default_space_index: None,
            fast_spaces: Default::default(),
            root_bindings: Default::default(),
            sla_unique_space_index: 0,
            sla_register_space_index: 0,
            sla_uniqbase: 0,
            sla_uniqmask: u64::MAX,
            sla_alignment: 1,
            sla_context_flow_mask: Vec::new(),
            sla_register_names: Vec::new(),
            userops: std::sync::Arc::new(std::collections::BTreeMap::new()),
        }
    }

    fn minimal_construct_state() -> RuntimeConstructState {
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
                    pieces: Vec::new(),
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
            handles: Vec::new(),
            exported_handle: None,
            operands: Vec::new(),
            context_register: Default::default(),
            context_known_mask: Default::default(),
            context_commit_values: Vec::new(),
            absolute_offset: 0,
            relative_length: 0,
            length: 0,
            match_trace: Some(RuntimeMatchTrace {
                root_bucket: "test".into(),
                probes: crate::runtime::spine::RuntimeMatchProbes::default(),
                leaf_constructor_indexes: Default::default(),
                matched_leaf_pattern: None,
            }),
            replaced_wrapper_patterns: Vec::new(),
        }
    }

    fn build_op_with_operand_index(value: u64) -> CompiledOpTpl {
        CompiledOpTpl {
            sla_raw_pcode_opcode: 0,
            opcode: CompiledOpTplOpcode::Build,
            output: None,
            inputs: vec![CompiledVarnodeTpl::Varnode {
                space: CompiledSpaceTpl::Const(Box::new(CompiledConstTpl::Real { value: 0 })),
                offset: Box::new(CompiledConstTpl::Real { value }),
                size: Box::new(CompiledConstTpl::Real { value: 0 }),
            }],
            label: None,
        }
    }

    fn test_handle(space_name: &str, offset: u64) -> RuntimeHandle {
        RuntimeHandle {
            operand_index: 0,
            spec: CompiledOperandSpec::ContextFieldExtraction {
                bit_offset: 0,
                bit_width: 1,
                sign_extend: false,
            }
            .into(),
            fixed: RuntimeFixedHandle {
                space: Some(
                    CompiledSpaceRef {
                        name: space_name.into(),
                        index: 0,
                        word_size: 1,
                        addr_size: 8,
                    }
                    .into(),
                ),
                size: 8,
                offset_offset: offset,
                ..RuntimeFixedHandle::default()
            },
            debug_value: None,
            subtable_state: None,
        }
    }

    #[test]
    fn offset_plus_constant_space_uses_ghidra_java_shift_masking() {
        let handle = test_handle("const", 0x8877_6655_4433_2211);

        assert_eq!(
            resolve_offset_plus(&handle, 1 << 16).unwrap(),
            0x0088_7766_5544_3322
        );
        assert_eq!(
            resolve_offset_plus(&handle, 8 << 16).unwrap(),
            0x8877_6655_4433_2211
        );
    }

    #[test]
    fn offset_plus_non_constant_space_preserves_ghidra_long_addition() {
        let handle = test_handle("ram", u64::MAX);

        assert_eq!(resolve_offset_plus(&handle, 1).unwrap(), 0);
    }

    #[test]
    fn offset_plus_rejects_missing_primary_space_metadata() {
        let mut handle = test_handle("ram", 0);
        handle.fixed.space = None;

        let err = resolve_offset_plus(&handle, 1)
            .expect_err("offset_plus requires decoded primary space metadata");

        assert!(err
            .to_string()
            .contains("offset_plus handle missing primary space metadata"));
    }

    #[test]
    fn non_offset_handle_plus_is_rejected_as_malformed_sla_contract() {
        let err = reject_non_offset_handle_plus(Some(1), "template")
            .expect_err("non-offset_plus ATTR_PLUS must fail closed");

        assert!(err
            .to_string()
            .contains("non-offset_plus handle unexpectedly carried plus"));
    }

    #[test]
    fn const_space_tpl_requires_decoded_sla_space_metadata() {
        let compiled = minimal_frontend_with_spaces(std::collections::BTreeMap::new());
        let mut emitter =
            CompiledTableEmitter::new(&compiled, 0x1000, &[], 0x1000, FlowEmitOptions::default());
        let state = minimal_construct_state();
        let err = emitter
            .resolve_space_tpl(
                &CompiledSpaceTpl::Const(Box::new(CompiledConstTpl::Real { value: 0 })),
                &state,
            )
            .expect_err("const space id must come from decoded SLA space metadata");

        assert!(err
            .to_string()
            .contains("SpaceTpl references unknown SLA space id 0"));
    }

    #[test]
    fn build_operand_index_fails_closed_on_malformed_templates() {
        assert_eq!(
            build_operand_index_from_op(&build_op_with_operand_index(3)).unwrap(),
            3
        );

        if usize::try_from(u64::MAX).is_err() {
            let err = build_operand_index_from_op(&build_op_with_operand_index(u64::MAX))
                .expect_err("oversized BUILD operand index must fail closed");
            assert!(err.to_string().contains("BUILD operand index"));
        }

        let mut missing_input = build_op_with_operand_index(0);
        missing_input.inputs.clear();
        let err = build_operand_index_from_op(&missing_input)
            .expect_err("missing BUILD operand input must fail closed");
        assert!(err
            .to_string()
            .contains("BUILD template missing operand input"));
    }

    #[test]
    fn relative_label_sentinel_decode_names_signed_conversion() {
        let label = 7;
        let sentinel = encode_relative_sentinel(label).expect("encode label sentinel");

        assert_eq!(decode_relative_sentinel(sentinel), Some(label));
        assert_eq!(nonnegative_i64_to_u64(0), Some(0));
        assert_eq!(nonnegative_i64_to_u64(i64::MAX), Some(i64::MAX as u64));
        assert_eq!(nonnegative_i64_to_u64(-1), None);
    }

    #[test]
    fn offset_plus_source_has_no_saturating_shift_fallback() {
        let source = include_str!("template_eval.rs");
        let saturating_shift_fallback =
            ["let shift_bits = shift_bytes.", "saturating", "_mul(8);"].concat();
        let dynamic_space_id_lossy_cast = ["space.index", "as", "i64"].join(" ");
        let build_index_ok_fallback = ["usize::try_from(*value)", ".ok()"].join("");
        let relative_label_ok_fallback = ["u64::try_from(label_num)", ".ok()"].join("");
        let missing_space_non_const_fallback =
            [".map(|s| s.name == \"const\")", ".unwrap_or(false)"].join("\n");
        let missing_const_space_materialization = [
            "name: \"const\".to_string()",
            "word_size: 0",
            "addr_size: 0",
        ]
        .join("\n");

        assert!(
            !source.contains(&saturating_shift_fallback),
            "constant-space offset_plus must mirror Ghidra Java long shift masking"
        );
        assert!(
            !source.contains(&missing_space_non_const_fallback),
            "offset_plus must require decoded primary space metadata instead of assuming non-constant space"
        );
        assert!(
            !source.contains(&dynamic_space_id_lossy_cast),
            "dynamic LOAD/STORE space-id constants must fail closed instead of truncating SLA space ids"
        );
        assert!(
            !source.contains(&build_index_ok_fallback),
            "BUILD operand index conversion must fail closed instead of skipping malformed templates"
        );
        assert!(
            !source.contains(&relative_label_ok_fallback),
            "relative label sentinel decode must name signed conversion instead of silently dropping it"
        );
        assert!(
            !source.contains(&missing_const_space_materialization),
            "SpaceTpl::Const must use decoded SLA const-space metadata instead of materializing it at runtime"
        );
    }

    #[test]
    fn dynamic_space_id_constant_rejects_oversized_metadata() {
        let space: crate::runtime::spine::RuntimeSpaceRef = CompiledSpaceRef {
            name: "oversized".into(),
            index: i64::MAX as u64 + 1,
            word_size: 1,
            addr_size: 8,
        }
        .into();

        let err = space_id_const_varnode(&space, "test").expect_err("oversized space id");

        assert!(err.to_string().contains("space id"));
    }

    #[test]
    fn pointer_size_truncation_fails_on_metadata_overflow() {
        let space: crate::runtime::spine::RuntimeSpaceRef = CompiledSpaceRef {
            name: "oversized".into(),
            index: 1,
            word_size: 1,
            addr_size: u32::MAX,
        }
        .into();

        let err = CompiledTableEmitter::truncate_to_pointer_size(&space, 0x1234)
            .expect_err("pointer-size overflow must fail closed");

        assert!(err
            .to_string()
            .contains("address space oversized pointer size overflowed"));
    }

    #[test]
    fn pointer_size_truncation_masks_known_widths() {
        let space: crate::runtime::spine::RuntimeSpaceRef = CompiledSpaceRef {
            name: "ram32".into(),
            index: 1,
            word_size: 1,
            addr_size: 4,
        }
        .into();

        assert_eq!(
            CompiledTableEmitter::truncate_to_pointer_size(&space, 0x1_0000_1234).unwrap(),
            0x1234
        );
    }

    #[test]
    fn callother_commits_dynamic_memory_write_target() {
        let mut spaces = std::collections::BTreeMap::new();
        spaces.insert(
            0,
            CompiledSpaceRef {
                name: "const".into(),
                index: 0,
                word_size: 1,
                addr_size: 8,
            },
        );
        let compiled = minimal_frontend_with_spaces(spaces);
        let mut emitter =
            CompiledTableEmitter::new(&compiled, 0x1000, &[], 0x1000, FlowEmitOptions::default());
        let mut state = minimal_construct_state();
        let mut handle = test_handle("ram", 0x20);
        handle.fixed.space = Some(
            CompiledSpaceRef {
                name: "ram".into(),
                index: 1,
                word_size: 1,
                addr_size: 8,
            }
            .into(),
        );
        handle.fixed.offset_space = Some(
            CompiledSpaceRef {
                name: "register".into(),
                index: 2,
                word_size: 1,
                addr_size: 8,
            }
            .into(),
        );
        handle.fixed.offset_offset = 0x30;
        handle.fixed.offset_size = 8;
        handle.fixed.temp_space = Some(
            CompiledSpaceRef {
                name: "unique".into(),
                index: 3,
                word_size: 1,
                addr_size: 8,
            }
            .into(),
        );
        handle.fixed.temp_offset = 0x100;
        handle.fixed.fixable = true;
        state.handles.push(handle);

        let out_tpl = CompiledVarnodeTpl::Varnode {
            space: CompiledSpaceTpl::Const(Box::new(CompiledConstTpl::Handle {
                handle_index: 0,
                selector: CompiledHandleSelector::Space,
                plus: None,
            })),
            offset: Box::new(CompiledConstTpl::Handle {
                handle_index: 0,
                selector: CompiledHandleSelector::Offset,
                plus: None,
            }),
            size: Box::new(CompiledConstTpl::Real { value: 4 }),
        };

        let op = CompiledOpTpl {
            sla_raw_pcode_opcode: 0,
            opcode: CompiledOpTplOpcode::CallOther,
            output: Some(out_tpl),
            inputs: vec![CompiledVarnodeTpl::Varnode {
                space: CompiledSpaceTpl::Const(Box::new(CompiledConstTpl::Real { value: 0 })),
                offset: Box::new(CompiledConstTpl::Real { value: 7 }),
                size: Box::new(CompiledConstTpl::Real { value: 4 }),
            }],
            label: None,
        };

        emitter
            .emit_op_template(&state, &op)
            .expect("emit callother");
        let ops = emitter.finish().expect("finish emitter");
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[0].opcode, fission_pcode_ir::PcodeOpcode::CallOther);
        assert_eq!(
            ops[0]
                .output
                .as_ref()
                .map(|v| (v.space_id, v.offset, v.size)),
            Some((3, 0x100, 4))
        );
        assert_eq!(ops[1].opcode, fission_pcode_ir::PcodeOpcode::Store);
        assert_eq!(ops[1].inputs.len(), 3);
        assert_eq!(
            (
                ops[1].inputs[1].space_id,
                ops[1].inputs[1].offset,
                ops[1].inputs[1].size
            ),
            (2, 0x30, 8)
        );
        assert_eq!(
            (
                ops[1].inputs[2].space_id,
                ops[1].inputs[2].offset,
                ops[1].inputs[2].size
            ),
            (3, 0x100, 4)
        );
    }
    fn review_build_state(
        ops: Vec<CompiledOpTpl>,
        result: Option<CompiledHandleTpl>,
    ) -> RuntimeConstructState {
        let mut state = minimal_construct_state();
        std::sync::Arc::make_mut(&mut state.constructor).constructor_template =
            std::sync::Arc::new(CompiledConstructorTemplate {
                handles: vec![],
                decode_steps: vec![],
                num_labels: 0,
                result,
                ops,
                template_source: CompiledTemplateSource::SpecDerived,
            });
        state
    }

    fn review_child_handle(child: RuntimeConstructState) -> RuntimeHandle {
        let mut handle = test_handle("const", 0);
        handle.subtable_state = Some(Box::new(child));
        handle
    }

    fn review_constant_export(value: u64) -> CompiledHandleTpl {
        CompiledHandleTpl {
            space: Some(CompiledSpaceTpl::SpaceRef(CompiledSpaceRef {
                name: "const".into(),
                index: 0,
                word_size: 1,
                addr_size: 8,
            })),
            size: Some(CompiledConstTpl::Real { value: 4 }),
            ptr_offset: Some(CompiledConstTpl::Real { value }),
            ptr_space: None,
            ptr_size: None,
            temp_space: None,
            temp_offset: None,
        }
    }

    fn named_section_op(space_name: &str, marker: u64) -> CompiledOpTpl {
        let ram = CompiledSpaceRef {
            name: space_name.into(),
            index: 1,
            word_size: 1,
            addr_size: 8,
        };
        CompiledOpTpl {
            sla_raw_pcode_opcode: 0,
            opcode: CompiledOpTplOpcode::Copy,
            output: Some(CompiledVarnodeTpl::Varnode {
                space: CompiledSpaceTpl::SpaceRef(ram),
                offset: Box::new(CompiledConstTpl::Real { value: 0x10 }),
                size: Box::new(CompiledConstTpl::Real { value: 4 }),
            }),
            inputs: vec![CompiledVarnodeTpl::Varnode {
                space: CompiledSpaceTpl::Const(Box::new(CompiledConstTpl::Real { value: 0 })),
                offset: Box::new(CompiledConstTpl::Real { value: marker }),
                size: Box::new(CompiledConstTpl::Real { value: 4 }),
            }],
            label: None,
        }
    }

    fn state_with_named_section(
        main_ops: Vec<CompiledOpTpl>,
        named_templates: Vec<Option<CompiledConstructTpl>>,
        handles: Vec<RuntimeHandle>,
    ) -> RuntimeConstructState {
        let mut state = minimal_construct_state();
        let template = std::sync::Arc::new(CompiledConstructorTemplate {
            handles: Vec::new(),
            decode_steps: Vec::new(),
            num_labels: 0,
            result: None,
            ops: main_ops,
            template_source: CompiledTemplateSource::SpecDerived,
        });
        state.constructor = crate::runtime::spine::construct::test_constructor_metadata(
            "test".to_string(),
            CompiledConstructTplKind::Generic,
            template,
            named_templates,
            Vec::new(),
            CompiledDisplayTemplate {
                constructor_hash: 0,
                pieces: Vec::new(),
                first_whitespace: None,
                flowthru_operand_index: None,
                display: String::new(),
            }
            .into(),
            Vec::new().into(),
        );
        state.handles = handles;
        state
    }

    #[test]
    fn build_operand_propagates_active_named_section_and_walks_empty_wrappers() {
        let spaces = std::collections::BTreeMap::from([
            (
                0,
                CompiledSpaceRef {
                    name: "const".into(),
                    index: 0,
                    word_size: 0,
                    addr_size: 0,
                },
            ),
            (
                1,
                CompiledSpaceRef {
                    name: "ram".into(),
                    index: 1,
                    word_size: 1,
                    addr_size: 8,
                },
            ),
        ]);
        let compiled = minimal_frontend_with_spaces(spaces);
        let child = state_with_named_section(
            vec![named_section_op("ram", 0x11)],
            vec![
                None,
                Some(CompiledConstructTpl {
                    constructor_hash: 0,
                    num_labels: 0,
                    result: None,
                    ops: vec![named_section_op("ram", 0x44)],
                }),
            ],
            Vec::new(),
        );
        let root =
            state_with_named_section(Vec::new(), Vec::new(), vec![review_child_handle(child)]);
        let mut emitter =
            CompiledTableEmitter::new(&compiled, 0x1000, &[], 0x1000, FlowEmitOptions::default());
        emitter.pcode_build_secnum = 1;
        emitter.emit_build_operand(&root, 0).unwrap();
        let ops = emitter.finish().unwrap();
        assert_eq!(ops.len(), 1, "ops={ops:?}");
        assert_eq!(ops[0].inputs[0].offset, 0x44);

        let grandchild = state_with_named_section(
            Vec::new(),
            vec![
                None,
                Some(CompiledConstructTpl {
                    constructor_hash: 0,
                    num_labels: 0,
                    result: None,
                    ops: vec![named_section_op("ram", 0x88)],
                }),
            ],
            Vec::new(),
        );
        let empty_child = state_with_named_section(
            Vec::new(),
            Vec::new(),
            vec![review_child_handle(grandchild)],
        );
        let root = state_with_named_section(
            Vec::new(),
            Vec::new(),
            vec![review_child_handle(empty_child)],
        );
        let mut emitter =
            CompiledTableEmitter::new(&compiled, 0x1000, &[], 0x1000, FlowEmitOptions::default());
        emitter.pcode_build_secnum = 1;
        emitter.emit_build_operand(&root, 0).unwrap();
        let ops = emitter.finish().unwrap();
        assert_eq!(ops.len(), 1, "ops={ops:?}");
        assert_eq!(ops[0].inputs[0].offset, 0x88);
    }

    #[test]
    fn review_nested_build_exports_do_not_overwrite_a_parent_sibling() {
        let compiled = minimal_frontend_with_spaces(std::collections::BTreeMap::new());
        let mut emitter =
            CompiledTableEmitter::new(&compiled, 0x1000, &[], 0x1000, FlowEmitOptions::default());
        let first = review_build_state(vec![], Some(review_constant_export(11)));
        let nested = review_build_state(vec![], Some(review_constant_export(22)));
        let mut second = review_build_state(vec![build_op_with_operand_index(0)], None);
        second.handles.push(review_child_handle(nested));
        let mut root = minimal_construct_state();
        root.handles = vec![review_child_handle(first), review_child_handle(second)];
        emitter.emit_build_operand(&root, 0).unwrap();
        emitter.emit_build_operand(&root, 1).unwrap();
        assert_eq!(
            emitter
                .exported_build_varnodes
                .get(&-1)
                .unwrap()
                .constant_val,
            11
        );
        assert!(!emitter.exported_build_varnodes.contains_key(&-2));
    }

    #[test]
    fn review_failed_build_restores_parent_scope() {
        let compiled = minimal_frontend_with_spaces(std::collections::BTreeMap::new());
        let mut emitter =
            CompiledTableEmitter::new(&compiled, 0x1000, &[], 0x1000, FlowEmitOptions::default());
        let mut root = minimal_construct_state();
        root.handles.push(review_child_handle(review_build_state(
            vec![build_op_with_operand_index(99)],
            None,
        )));
        emitter.built_operands.insert(7);
        emitter
            .exported_build_varnodes
            .insert(-8, const_varnode(77, 4));
        assert!(emitter.emit_build_operand(&root, 0).is_err());
        assert!(emitter.built_operands.contains(&7));
        assert!(!emitter.built_operands.contains(&99));
        assert_eq!(
            emitter
                .exported_build_varnodes
                .get(&-8)
                .unwrap()
                .constant_val,
            77
        );
    }

    #[test]
    fn dynamic_memory_target_emits_store_for_non_ram_address_spaces() {
        let mut spaces = std::collections::BTreeMap::new();
        spaces.insert(
            0,
            CompiledSpaceRef {
                name: "const".into(),
                index: 0,
                word_size: 1,
                addr_size: 4,
            },
        );
        let data_space = CompiledSpaceRef {
            name: "data".into(),
            index: 5,
            word_size: 1,
            addr_size: 4,
        };
        spaces.insert(5, data_space.clone());
        let mut compiled = minimal_frontend_with_spaces(spaces);
        compiled.sla_register_space_index = 2;
        compiled.sla_unique_space_index = 3;

        let mut emitter =
            CompiledTableEmitter::new(&compiled, 0x1000, &[], 0x1000, FlowEmitOptions::default());
        let mut state = minimal_construct_state();
        let mut handle = test_handle("data", 0x20);
        handle.fixed.space = Some(data_space.into());
        handle.fixed.offset_space = Some(
            CompiledSpaceRef {
                name: "register".into(),
                index: 2,
                word_size: 1,
                addr_size: 4,
            }
            .into(),
        );
        handle.fixed.offset_offset = 0x10;
        handle.fixed.offset_size = 4;
        handle.fixed.temp_space = Some(
            CompiledSpaceRef {
                name: "unique".into(),
                index: 3,
                word_size: 1,
                addr_size: 4,
            }
            .into(),
        );
        handle.fixed.temp_offset = 0x200;
        handle.fixed.fixable = true;
        state.handles.push(handle);

        let out_tpl = CompiledVarnodeTpl::Varnode {
            space: CompiledSpaceTpl::Const(Box::new(CompiledConstTpl::Handle {
                handle_index: 0,
                selector: CompiledHandleSelector::Space,
                plus: None,
            })),
            offset: Box::new(CompiledConstTpl::Handle {
                handle_index: 0,
                selector: CompiledHandleSelector::Offset,
                plus: None,
            }),
            size: Box::new(CompiledConstTpl::Real { value: 4 }),
        };
        let copy_op = CompiledOpTpl {
            sla_raw_pcode_opcode: 0,
            opcode: CompiledOpTplOpcode::Copy,
            output: Some(out_tpl.clone()),
            inputs: vec![CompiledVarnodeTpl::Varnode {
                space: CompiledSpaceTpl::Const(Box::new(CompiledConstTpl::Real { value: 0 })),
                offset: Box::new(CompiledConstTpl::Real { value: 0x42 }),
                size: Box::new(CompiledConstTpl::Real { value: 4 }),
            }],
            label: None,
        };

        emitter.emit_op_template(&state, &copy_op).unwrap();
        let ops = emitter.finish().unwrap();
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[0].opcode, fission_pcode_ir::PcodeOpcode::Copy);
        assert_eq!(ops[1].opcode, fission_pcode_ir::PcodeOpcode::Store);
        assert_eq!(ops[1].inputs[0].constant_val, 5);
        assert_eq!(ops[1].inputs[1].space_id, 2);
        assert_eq!(ops[1].inputs[1].offset, 0x10);

        // Non-memory spaces (const/register/unique) must never trigger dynamic Store.
        for (name, index) in [("const", 0), ("register", 2), ("unique", 3)] {
            let mut non_mem_emitter = CompiledTableEmitter::new(
                &compiled,
                0x1000,
                &[],
                0x1000,
                FlowEmitOptions::default(),
            );
            let mut non_mem_state = state.clone();
            non_mem_state.handles[0].fixed.space = Some(
                CompiledSpaceRef {
                    name: name.into(),
                    index,
                    word_size: 1,
                    addr_size: 4,
                }
                .into(),
            );
            assert!(non_mem_emitter
                .dynamic_memory_target(&out_tpl, &non_mem_state)
                .unwrap()
                .is_none());
        }
    }

    #[test]
    fn finish_patches_backward_relative_label_even_when_template_used_non_const_space() {
        let ram = CompiledSpaceRef {
            name: "ram".into(),
            index: 1,
            word_size: 1,
            addr_size: 4,
        };
        let spaces = std::collections::BTreeMap::from([
            (
                0,
                CompiledSpaceRef {
                    name: "const".into(),
                    index: 0,
                    word_size: 0,
                    addr_size: 0,
                },
            ),
            (1, ram.clone()),
        ]);
        let compiled = minimal_frontend_with_spaces(spaces);
        let state = minimal_construct_state();

        let const_vn_tpl = |value: u64, size: u64| CompiledVarnodeTpl::Varnode {
            space: CompiledSpaceTpl::Const(Box::new(CompiledConstTpl::Real { value: 0 })),
            offset: Box::new(CompiledConstTpl::Real { value }),
            size: Box::new(CompiledConstTpl::Real { value: size }),
        };
        let reg_vn_tpl = |offset: u64, size: u64| CompiledVarnodeTpl::Varnode {
            space: CompiledSpaceTpl::SpaceRef(ram.clone()),
            offset: Box::new(CompiledConstTpl::Real { value: offset }),
            size: Box::new(CompiledConstTpl::Real { value: size }),
        };
        let copy_tpl = || CompiledOpTpl {
            sla_raw_pcode_opcode: 0,
            opcode: CompiledOpTplOpcode::Copy,
            output: Some(reg_vn_tpl(0x10, 4)),
            inputs: vec![const_vn_tpl(1, 4)],
            label: None,
        };
        let label_tpl = CompiledOpTpl {
            sla_raw_pcode_opcode: 0,
            opcode: CompiledOpTplOpcode::Label,
            output: None,
            inputs: vec![const_vn_tpl(0, 4)],
            label: None,
        };
        let rel_target_in_ram = CompiledVarnodeTpl::Varnode {
            space: CompiledSpaceTpl::Const(Box::new(CompiledConstTpl::CurSpace)),
            offset: Box::new(CompiledConstTpl::Relative { value: 0 }),
            size: Box::new(CompiledConstTpl::Real { value: 4 }),
        };

        for (is_cbranch, branch_op_tpl) in [
            (
                false,
                CompiledOpTpl {
                    sla_raw_pcode_opcode: 0,
                    opcode: CompiledOpTplOpcode::Branch,
                    output: None,
                    inputs: vec![rel_target_in_ram.clone()],
                    label: None,
                },
            ),
            (
                true,
                CompiledOpTpl {
                    sla_raw_pcode_opcode: 0,
                    opcode: CompiledOpTplOpcode::CBranch,
                    output: None,
                    inputs: vec![rel_target_in_ram, const_vn_tpl(1, 1)],
                    label: None,
                },
            ),
        ] {
            let mut emitter = CompiledTableEmitter::new(
                &compiled,
                0x1000,
                &[],
                0x1000,
                FlowEmitOptions::default(),
            );
            // op 0: Copy, op 1: Copy, <label 0> at op 2, op 2: Copy, op 3: Copy, op 4: Branch/CBranch -> relative = 2 - 4 = -2
            for op in [
                copy_tpl(),
                copy_tpl(),
                label_tpl.clone(),
                copy_tpl(),
                copy_tpl(),
                branch_op_tpl,
            ] {
                emitter.emit_op_template(&state, &op).unwrap();
            }
            let ops = emitter.finish().unwrap();
            assert_eq!(ops.len(), 5);
            let branch = &ops[4];
            assert_eq!(
                branch.opcode,
                if is_cbranch {
                    fission_pcode_ir::PcodeOpcode::CBranch
                } else {
                    fission_pcode_ir::PcodeOpcode::Branch
                }
            );
            let dest = &branch.inputs[0];
            assert!(dest.is_constant, "dest={dest:?}");
            assert_eq!(dest.space_id, 0);
            assert_eq!(dest.size, 4);
            assert_eq!(dest.constant_val, -2);
            assert_eq!(dest.offset, 0xffff_fffe);
        }
    }
}
