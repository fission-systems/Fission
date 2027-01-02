//! Deterministic storage/binding tables, universal ABI parameter discovery
//! (register and stack arguments, LE and BE), and stack-slot recovery.

use std::collections::{BTreeMap, BTreeSet};

use fission_cspec::RegisterNamer;
use fission_loader::loader::LoadedBinary;
use fission_midend_core::AbiRegisterNames;
use fission_midend_core::ir::{
    BindingId, MlilPreviewOptions, NirBindingOrigin, NirScalarSsa, NirType, PreviewFunctionHints,
    PreviewTypeContext, SsaOpSite, SsaStorageKey, SsaUseSite, SsaValueDefinition, SsaValueId,
    StmtOrigin,
};
use fission_midend_prehir::{
    FlatAbiContract, FlatBinding, FlatStorage, FlatStorageEntry, PreHirBinaryOp, PreHirExpr,
    PreHirLValue, PreHirStmt, StorageId,
};
use fission_midend_ssa::call_effects::active_register_space;
use fission_pcode_ir::space::is_register_space_id;
use fission_pcode_ir::{PcodeFunction, PcodeOpcode, Varnode};

use super::liveness::LiveSlice;

/// Unsigned integer [`NirType`] for `bytes` byte width (`1..=64`).
pub(super) fn uint_type(bytes: u32) -> NirType {
    match bytes {
        1..=64 => NirType::Int {
            bits: bytes * 8,
            signed: false,
        },
        _ => NirType::Unknown,
    }
}

/// Signed integer [`NirType`] for `bytes` byte width (`1..=64`).
pub(super) fn sint_type(bytes: u32) -> NirType {
    match bytes {
        1..=64 => NirType::Int {
            bits: bytes * 8,
            signed: true,
        },
        _ => NirType::Unknown,
    }
}

/// IEEE floating-point [`NirType`] for supported scalar float byte widths.
pub(super) fn float_type(bytes: u32) -> NirType {
    match bytes {
        2 => NirType::Float { bits: 16 },
        4 => NirType::Float { bits: 32 },
        8 => NirType::Float { bits: 64 },
        10 | 12 => NirType::Float { bits: 80 },
        16 => NirType::Float { bits: 128 },
        _ => NirType::Unknown,
    }
}

pub(super) fn is_float_producing_op(opcode: PcodeOpcode) -> bool {
    matches!(
        opcode,
        PcodeOpcode::FloatAdd
            | PcodeOpcode::FloatSub
            | PcodeOpcode::FloatMult
            | PcodeOpcode::FloatDiv
            | PcodeOpcode::FloatNeg
            | PcodeOpcode::FloatAbs
            | PcodeOpcode::FloatSqrt
            | PcodeOpcode::FloatCeil
            | PcodeOpcode::FloatFloor
            | PcodeOpcode::FloatRound
            | PcodeOpcode::FloatInt2Float
            | PcodeOpcode::FloatFloat2Float
    )
}

fn is_float_consuming_op(opcode: PcodeOpcode) -> bool {
    matches!(
        opcode,
        PcodeOpcode::FloatAdd
            | PcodeOpcode::FloatSub
            | PcodeOpcode::FloatMult
            | PcodeOpcode::FloatDiv
            | PcodeOpcode::FloatEqual
            | PcodeOpcode::FloatNotEqual
            | PcodeOpcode::FloatLess
            | PcodeOpcode::FloatLessEqual
            | PcodeOpcode::FloatNeg
            | PcodeOpcode::FloatAbs
            | PcodeOpcode::FloatSqrt
            | PcodeOpcode::FloatCeil
            | PcodeOpcode::FloatFloor
            | PcodeOpcode::FloatRound
            | PcodeOpcode::FloatFloat2Float
            | PcodeOpcode::FloatTrunc
            | PcodeOpcode::FloatNan
    )
}

fn can_carry_float_value(pcode: &PcodeFunction, ssa: &NirScalarSsa, val_id: SsaValueId) -> bool {
    let Some(value) = ssa.value(val_id) else {
        return false;
    };
    if matches!(float_type(value.storage.size), NirType::Unknown) {
        return false;
    }
    match value.definition {
        SsaValueDefinition::Input | SsaValueDefinition::Phi { .. } => true,
        SsaValueDefinition::Operation(def_site) => pcode
            .blocks
            .get(def_site.block as usize)
            .and_then(|b| b.ops.get(def_site.op as usize))
            .is_some_and(|op| {
                is_float_producing_op(op.opcode)
                    || matches!(
                        op.opcode,
                        PcodeOpcode::Load
                            | PcodeOpcode::Copy
                            | PcodeOpcode::Cast
                            | PcodeOpcode::Call
                            | PcodeOpcode::CallInd
                            | PcodeOpcode::CallOther
                            | PcodeOpcode::ValueUserOp
                    )
                    || (op.opcode == PcodeOpcode::SubPiece
                        && op
                            .inputs
                            .get(1)
                            .is_some_and(|v| v.is_constant && super::pieces::const_u64(v) == 0))
            }),
    }
}

/// Build an [`AbiState`](fission_midend_core::AbiState) when floating-point
/// argument registers are counted independently of integer argument slots.
pub(super) fn float_bank_abi(
    options: &MlilPreviewOptions,
) -> Option<fission_midend_core::AbiState> {
    if options.cspec_float_shares_int_slots {
        return None;
    }
    Some(
        fission_midend_core::AbiState::new(
            options.calling_convention,
            options.is_64bit,
            options.pointer_size,
            0,
        )
        .with_float_params(
            options.cspec_float_param_offsets.clone(),
            options.cspec_float_shares_int_slots,
        )
        .with_float_param_regs(options.cspec_float_param_regs.clone()),
    )
}

fn is_only_self_cancelling_entry_use(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    liveness: &LiveSlice,
    val_id: SsaValueId,
) -> bool {
    if ssa
        .phis
        .values()
        .flatten()
        .any(|phi| phi.operands.iter().any(|op| op.value == val_id))
    {
        return false;
    }
    let mut saw_consumer = false;
    for &site in &liveness.live_ops {
        let Some(op) = pcode
            .blocks
            .get(site.block as usize)
            .and_then(|b| b.ops.get(site.op as usize))
        else {
            continue;
        };
        let mut reads_val = false;
        for in_idx in 0..op.inputs.len() {
            let use_site = SsaUseSite {
                block: site.block,
                op: site.op,
                input: in_idx as u32,
            };
            if ssa
                .operation_inputs
                .get(&use_site)
                .is_some_and(|pieces| pieces.iter().any(|p| p.value == val_id))
            {
                reads_val = true;
                break;
            }
        }
        if !reads_val {
            continue;
        }
        saw_consumer = true;
        if !matches!(
            op.opcode,
            PcodeOpcode::IntXor | PcodeOpcode::IntSub | PcodeOpcode::FloatSub
        ) || op.inputs.len() < 2
        {
            return false;
        }
        let in0 = SsaUseSite {
            block: site.block,
            op: site.op,
            input: 0,
        };
        let in1 = SsaUseSite {
            block: site.block,
            op: site.op,
            input: 1,
        };
        let same_single = |use_site: SsaUseSite| {
            ssa.operation_inputs
                .get(&use_site)
                .is_some_and(|pieces| pieces.len() == 1 && pieces[0].value == val_id)
        };
        if !same_single(in0) || !same_single(in1) {
            return false;
        }
    }
    saw_consumer
}

fn input_value_used_as_int_bits(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    liveness: &LiveSlice,
    float_values: &BTreeSet<SsaValueId>,
    abi: &fission_midend_core::AbiState,
    register_namer: &RegisterNamer,
    val_id: SsaValueId,
) -> bool {
    if float_values.contains(&val_id) {
        return false;
    }
    let mut visited = BTreeSet::new();
    let mut stack = vec![(val_id, 0u32, false)];
    while let Some((cur_id, depth, from_non_float_reg)) = stack.pop() {
        if !visited.insert(cur_id) {
            continue;
        }
        let mut saw_consumer = false;
        for &site in &liveness.live_ops {
            let Some(op) = pcode
                .blocks
                .get(site.block as usize)
                .and_then(|b| b.ops.get(site.op as usize))
            else {
                continue;
            };
            let mut matched_input_idx = None;
            for in_idx in 0..op.inputs.len() {
                let use_site = SsaUseSite {
                    block: site.block,
                    op: site.op,
                    input: in_idx as u32,
                };
                if ssa
                    .operation_inputs
                    .get(&use_site)
                    .is_some_and(|pieces| pieces.iter().any(|p| p.value == cur_id))
                {
                    matched_input_idx = Some(in_idx);
                    break;
                }
            }
            let Some(in_idx) = matched_input_idx else {
                continue;
            };
            saw_consumer = true;
            match op.opcode {
                PcodeOpcode::Copy | PcodeOpcode::Cast => {
                    if let Some(out) = op.output.as_ref() {
                        let out_is_reg = is_register_space_id(out.space_id);
                        let out_is_float_reg = out_is_reg
                            && register_namer
                                .hw_name_at(out.offset, out.size)
                                .is_some_and(|name| abi.is_float_register(&name));
                        if out_is_float_reg {
                            continue;
                        }
                        if depth < 4
                            && let Some(pieces) = ssa.operation_outputs.get(&site)
                            && pieces.len() == 1
                        {
                            stack.push((pieces[0].value, depth + 1, out_is_reg));
                        } else if out_is_reg {
                            return true;
                        }
                    }
                }
                PcodeOpcode::Store => {
                    if in_idx + 1 != op.inputs.len() {
                        return true;
                    }
                }
                PcodeOpcode::Call
                | PcodeOpcode::CallInd
                | PcodeOpcode::CallOther
                | PcodeOpcode::ValueUserOp
                | PcodeOpcode::Return
                | PcodeOpcode::MultiEqual
                | PcodeOpcode::Indirect => {}
                opcode if is_float_producing_op(opcode) || is_float_consuming_op(opcode) => {}
                _ => return true,
            }
        }
        if from_non_float_reg && !saw_consumer {
            return true;
        }
    }
    false
}

fn infer_float_values(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    liveness: &LiveSlice,
    options: &MlilPreviewOptions,
    float_abi: Option<&fission_midend_core::AbiState>,
    register_namer: &RegisterNamer,
) -> BTreeSet<SsaValueId> {
    let mut float_vals = BTreeSet::new();
    let mut worklist = Vec::new();
    let seed =
        |vid: SsaValueId, float_vals: &mut BTreeSet<SsaValueId>, worklist: &mut Vec<SsaValueId>| {
            if liveness.live_values.contains(&vid)
                && can_carry_float_value(pcode, ssa, vid)
                && float_vals.insert(vid)
            {
                worklist.push(vid);
            }
        };

    for &site in &liveness.live_ops {
        let Some(op) = pcode
            .blocks
            .get(site.block as usize)
            .and_then(|b| b.ops.get(site.op as usize))
        else {
            continue;
        };
        if (is_float_producing_op(op.opcode)
            || super::semantics::userop_produces_float(op, options))
            && let Some(pieces) = ssa.operation_outputs.get(&site)
            && pieces.len() == 1
        {
            seed(pieces[0].value, &mut float_vals, &mut worklist);
        }
        if is_float_consuming_op(op.opcode) {
            for in_idx in 0..op.inputs.len() {
                let use_site = SsaUseSite {
                    block: site.block,
                    op: site.op,
                    input: in_idx as u32,
                };
                if let Some(pieces) = ssa.operation_inputs.get(&use_site)
                    && pieces.len() == 1
                {
                    seed(pieces[0].value, &mut float_vals, &mut worklist);
                }
            }
        }
    }

    // Build reverse copy/cast/phi adjacency across live values for one-pass fixpoint.
    let mut copy_edges: BTreeMap<SsaValueId, Vec<SsaValueId>> = BTreeMap::new();
    for &val_id in &liveness.live_values {
        let Some(value) = ssa.value(val_id) else {
            continue;
        };
        match value.definition {
            SsaValueDefinition::Input => {}
            SsaValueDefinition::Phi { block } => {
                if let Some(phis) = ssa.phis.get(&block)
                    && let Some(phi) = phis.iter().find(|p| p.output == val_id)
                {
                    for operand in &phi.operands {
                        if let Some(op_val) = ssa.value(operand.value)
                            && op_val.storage.size == value.storage.size
                        {
                            copy_edges.entry(val_id).or_default().push(operand.value);
                            copy_edges.entry(operand.value).or_default().push(val_id);
                        }
                    }
                }
            }
            SsaValueDefinition::Operation(def_site) => {
                let Some(op) = pcode
                    .blocks
                    .get(def_site.block as usize)
                    .and_then(|b| b.ops.get(def_site.op as usize))
                else {
                    continue;
                };
                if matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::Cast)
                    || (op.opcode == PcodeOpcode::SubPiece
                        && op
                            .inputs
                            .get(1)
                            .is_some_and(|v| v.is_constant && super::pieces::const_u64(v) == 0))
                {
                    let use_site = SsaUseSite {
                        block: def_site.block,
                        op: def_site.op,
                        input: 0,
                    };
                    if let Some(pieces) = ssa.operation_inputs.get(&use_site)
                        && pieces.len() == 1
                        && let Some(src_val) = ssa.value(pieces[0].value)
                        && src_val.storage.size == value.storage.size
                    {
                        copy_edges.entry(val_id).or_default().push(pieces[0].value);
                        copy_edges.entry(pieces[0].value).or_default().push(val_id);
                    }
                }
            }
        }
    }

    while let Some(vid) = worklist.pop() {
        if let Some(neighbors) = copy_edges.get(&vid) {
            for &next in neighbors {
                seed(next, &mut float_vals, &mut worklist);
            }
        }
    }
    if let Some(abi) = float_abi {
        let mut entry_float_seeds = Vec::new();
        for &val_id in &liveness.live_values {
            let Some(value) = ssa.value(val_id) else {
                continue;
            };
            if value.definition != SsaValueDefinition::Input
                || !is_register_space_id(value.storage.space_id)
                || !matches!(value.storage.size, 2 | 4 | 8)
                || float_vals.contains(&val_id)
            {
                continue;
            }
            let Some(hw) = register_namer.hw_name_at(value.storage.offset, value.storage.size)
            else {
                continue;
            };
            let Some(carrier) = abi.independent_float_param_carrier_for_name(&hw) else {
                continue;
            };
            if carrier.bits == value.storage.size * 8
                && !is_only_self_cancelling_entry_use(pcode, ssa, liveness, val_id)
                && !input_value_used_as_int_bits(
                    pcode,
                    ssa,
                    liveness,
                    &float_vals,
                    abi,
                    register_namer,
                    val_id,
                )
            {
                entry_float_seeds.push(val_id);
            }
        }
        for vid in entry_float_seeds {
            seed(vid, &mut float_vals, &mut worklist);
        }
        while let Some(vid) = worklist.pop() {
            if let Some(neighbors) = copy_edges.get(&vid) {
                for &next in neighbors {
                    seed(next, &mut float_vals, &mut worklist);
                }
            }
        }
    }
    float_vals
}

fn stack_slot_is_float(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    liveness: &LiveSlice,
    float_values: &BTreeSet<SsaValueId>,
    offset: i64,
    size: u32,
) -> bool {
    if matches!(float_type(size), NirType::Unknown) {
        return false;
    }
    let mut store_count = 0usize;
    let mut float_stores = 0usize;
    for (&site, &(off, sz)) in &liveness.exact_stack_mem {
        if off != offset || sz != size || !liveness.live_ops.contains(&site) {
            continue;
        }
        let Some(op) = pcode
            .blocks
            .get(site.block as usize)
            .and_then(|b| b.ops.get(site.op as usize))
        else {
            continue;
        };
        match op.opcode {
            PcodeOpcode::Load => {
                if ssa.operation_outputs.get(&site).is_some_and(|pieces| {
                    pieces.len() == 1 && float_values.contains(&pieces[0].value)
                }) {
                    return true;
                }
            }
            PcodeOpcode::Store => {
                let val_idx = op.inputs.len().saturating_sub(1);
                let use_site = SsaUseSite {
                    block: site.block,
                    op: site.op,
                    input: val_idx as u32,
                };
                store_count += 1;
                if ssa.operation_inputs.get(&use_site).is_some_and(|pieces| {
                    pieces.len() == 1 && float_values.contains(&pieces[0].value)
                }) {
                    float_stores += 1;
                }
            }
            _ => {}
        }
    }
    store_count > 0 && float_stores == store_count
}

/// Canonical register width at `offset` from `options.sla_register_map`.
pub(super) fn register_width_at(offset: u64, options: &MlilPreviewOptions) -> u32 {
    let pointer_size = options.pointer_size.max(1);
    if let Some(map) = options.sla_register_map.as_ref() {
        if map.contains_key(&(offset, pointer_size)) {
            return pointer_size;
        }
        let mut best_le: Option<u32> = None;
        let mut smallest: Option<u32> = None;
        for &(reg_offset, reg_size) in map.keys() {
            if reg_offset != offset || reg_size == 0 {
                continue;
            }
            if reg_size <= pointer_size {
                best_le = Some(best_le.map_or(reg_size, |prev| prev.max(reg_size)));
            }
            smallest = Some(smallest.map_or(reg_size, |prev| prev.min(reg_size)));
        }
        if let Some(width) = best_le.or(smallest) {
            return width;
        }
    }
    pointer_size
}

fn names_matching_offsets(options: &MlilPreviewOptions, offsets: &[u64], word: u32) -> Vec<String> {
    let Some(map) = options.sla_register_map.as_ref() else {
        return Vec::new();
    };
    let mut out = BTreeSet::new();
    for (&(offset, size), name) in map.iter() {
        let end = offset.saturating_add(u64::from(size.max(1)));
        if offsets
            .iter()
            .any(|&base| offset < base.saturating_add(u64::from(word)) && base < end)
        {
            out.insert(name.to_ascii_lowercase());
        }
    }
    out.into_iter().collect()
}

/// Suppress register parameter discovery for compiler runtime/TLS startup
/// helpers, cspec alloca probe targets, and the binary entry point.
pub(super) fn should_suppress_entry_register_params(
    name: &str,
    address: u64,
    options: &MlilPreviewOptions,
    binary: Option<&LoadedBinary>,
) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.contains("crtstartup") || lower.contains("__dyn_tls_") {
        return true;
    }
    let normalized_name = name.trim_start_matches('_');
    let is_cspec_alloca_probe_target = options.cspec_alloca_probe_targets.iter().any(|target| {
        target
            .trim_start_matches('_')
            .eq_ignore_ascii_case(normalized_name)
    });
    if is_cspec_alloca_probe_target {
        return true;
    }
    binary.is_some_and(|b| b.entry_point != 0 && b.entry_point == address)
}

pub(super) fn build_abi_contract(
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
    type_context: Option<&PreviewTypeContext>,
    suppress_entry_register_params: bool,
) -> FlatAbiContract {
    let word = options.pointer_size.max(1);
    let mut preserved = names_matching_offsets(options, &options.cspec_unaffected_offsets, word);
    let stack_pointer: Vec<String> = register_namer
        .stack_pointer_names()
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let frame_pointer: Vec<String> = register_namer
        .frame_pointer_names()
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if let Some((lr_off, lr_sz)) = register_namer.return_target {
        for name in names_matching_offsets(options, &[lr_off], lr_sz.max(1)) {
            if !preserved.contains(&name) {
                preserved.push(name);
            }
        }
    }
    preserved.sort();
    preserved.dedup();
    let mut return_values = Vec::new();
    if let Some(ret_off) = super::returns::primary_return_offset(options, register_namer) {
        return_values = names_matching_offsets(options, &[ret_off], word);
    }
    let thread_pointer: Vec<String> = register_namer
        .thread_pointer_base_names()
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    FlatAbiContract {
        calling_convention: options.calling_convention,
        int_param_offsets: options
            .cspec_param_offsets
            .clone()
            .unwrap_or_else(|| register_namer.int_param_offsets.clone()),
        float_param_offsets: options
            .cspec_float_param_offsets
            .clone()
            .unwrap_or_default(),
        float_param_regs: options.cspec_float_param_regs.clone().unwrap_or_default(),
        float_shares_int_slots: options.cspec_float_shares_int_slots,
        abi_register_names: AbiRegisterNames {
            preserved,
            stack_pointer,
            frame_pointer,
            return_values,
            thread_pointer,
        },
        is_64bit: options.is_64bit,
        is_big_endian: options.is_big_endian,
        suppress_entry_register_params,
        variadic_fixed_arity: type_context
            .and_then(|ctx| ctx.function_hints.as_ref())
            .and_then(|h| h.variadic_fixed_arity),
        debug_cfa_stack_offset_bias: Some(cfa_stack_offset_bias(options)),
    }
}

/// Offset converting builder frame coordinates (`entry_SP`-relative) to CFA
/// coordinates: on call-pushes-return-address ISAs `entry_SP = CFA - word`.
pub(super) fn cfa_stack_offset_bias(options: &MlilPreviewOptions) -> i64 {
    let word = options.pointer_size.max(1);
    if options.calling_convention.call_pushes_return_address() {
        i64::from(word)
    } else {
        0
    }
}

/// Whole-width binding allocated for a contiguous multi-piece operation or call
/// output so downstream reads can reuse the full value without `|`/`<<` splits.
#[derive(Clone, Debug)]
pub(super) struct WholeOutput {
    pub space_id: u64,
    pub base_offset: u64,
    pub total_bytes: u32,
    pub binding: BindingId,
    pub piece_values: Vec<SsaValueId>,
}

/// Names mapped to fixed constant values from `.pspec` `<context_data><tracked_set>`.
pub(super) struct ControlRegs {
    active_reg_space: u64,
    pc_ranges: Vec<(u64, u32)>,
    hidden_ranges: Vec<(u64, u32)>,
    tracked_constants: Vec<(u64, u32, u64)>,
}

impl ControlRegs {
    pub(super) fn from_options(options: &MlilPreviewOptions, active_reg_space: u64) -> Self {
        let mut pc_ranges = Vec::new();
        let mut hidden_ranges = Vec::new();
        let mut tracked_constants = Vec::new();
        if let Some(map) = options.sla_register_map.as_ref() {
            let pc_name = options.pspec_programcounter.as_deref();
            let hidden: BTreeSet<String> = options
                .pspec_hidden_registers
                .iter()
                .map(|n| n.to_ascii_lowercase())
                .collect();
            let tracked: BTreeMap<String, u64> = options
                .pspec_tracked_context
                .iter()
                .map(|(n, v)| (n.to_ascii_lowercase(), *v))
                .collect();
            for (&(offset, size), name) in map.iter() {
                if size == 0 {
                    continue;
                }
                let lower = name.to_ascii_lowercase();
                if pc_name.is_some_and(|pc| pc.eq_ignore_ascii_case(name)) {
                    pc_ranges.push((offset, size));
                }
                if hidden.contains(&lower) {
                    hidden_ranges.push((offset, size));
                }
                if let Some(&val) = tracked.get(&lower) {
                    tracked_constants.push((offset, size, val));
                }
            }
        }
        Self {
            active_reg_space,
            pc_ranges,
            hidden_ranges,
            tracked_constants,
        }
    }

    fn matches_reg_space(&self, space_id: u64) -> bool {
        if self.active_reg_space != 0 {
            space_id == self.active_reg_space
        } else {
            is_register_space_id(space_id)
        }
    }

    fn overlaps_ranges(ranges: &[(u64, u32)], offset: u64, size: u32) -> bool {
        let end = offset.saturating_add(u64::from(size.max(1)));
        ranges.iter().any(|&(off, sz)| {
            let rend = off.saturating_add(u64::from(sz.max(1)));
            offset < rend && off < end
        })
    }

    pub(super) fn tracked_constant_for(&self, vn: &Varnode) -> Option<u64> {
        if vn.is_constant || !self.matches_reg_space(vn.space_id) {
            return None;
        }
        self.tracked_constants
            .iter()
            .find(|&&(off, sz, _)| off == vn.offset && sz == vn.size)
            .map(|&(_, _, val)| val)
    }

    pub(super) fn is_tracked_constant_storage(&self, storage: SsaStorageKey) -> bool {
        self.matches_reg_space(storage.space_id)
            && self
                .tracked_constants
                .iter()
                .any(|&(off, sz, _)| off == storage.offset && sz == storage.size)
    }

    pub(super) fn is_pc_varnode(&self, vn: &Varnode) -> bool {
        !vn.is_constant
            && self.matches_reg_space(vn.space_id)
            && Self::overlaps_ranges(&self.pc_ranges, vn.offset, vn.size)
    }

    pub(super) fn is_hidden_varnode(&self, vn: &Varnode) -> bool {
        !vn.is_constant
            && self.matches_reg_space(vn.space_id)
            && Self::overlaps_ranges(&self.hidden_ranges, vn.offset, vn.size)
    }

    /// Registers replaced unconditionally by fixed constants (`.pspec` tracked context).
    /// PC, hidden shadow registers, and return-target registers remain lowerable when
    /// demand-live (e.g. x86-16 `ret` popping `IP`, Hexagon `R*.new`, TILEGX/Blackfin temps).
    pub(super) fn is_hard_control_varnode(&self, vn: &Varnode) -> bool {
        self.tracked_constant_for(vn).is_some()
    }

    pub(super) fn is_hard_control_storage(&self, storage: SsaStorageKey) -> bool {
        self.is_tracked_constant_storage(storage)
    }

    pub(super) fn is_non_sp_control_varnode(
        &self,
        vn: &Varnode,
        register_namer: &RegisterNamer,
    ) -> bool {
        self.is_pc_varnode(vn)
            || self.tracked_constant_for(vn).is_some()
            || register_namer.is_return_target_register(vn)
    }

    pub(super) fn is_control_varnode(&self, vn: &Varnode, register_namer: &RegisterNamer) -> bool {
        self.is_non_sp_control_varnode(vn, register_namer)
            || self.is_hidden_varnode(vn)
            || register_namer.is_stack_pointer_varnode(vn)
    }

    pub(super) fn is_non_sp_control_storage(
        &self,
        storage: SsaStorageKey,
        register_namer: &RegisterNamer,
    ) -> bool {
        let vn = Varnode {
            space_id: storage.space_id,
            offset: storage.offset,
            size: storage.size,
            is_constant: false,
            constant_val: 0,
        };
        self.is_non_sp_control_varnode(&vn, register_namer)
    }

    pub(super) fn is_control_storage(
        &self,
        storage: SsaStorageKey,
        register_namer: &RegisterNamer,
    ) -> bool {
        let vn = Varnode {
            space_id: storage.space_id,
            offset: storage.offset,
            size: storage.size,
            is_constant: false,
            constant_val: 0,
        };
        self.is_control_varnode(&vn, register_namer)
    }
}

/// Stack offset separating caller-passed stack arguments (`>= base`) from the
/// function's private stack frame (`< base`).
pub(super) fn stack_arg_base(options: &MlilPreviewOptions) -> i64 {
    let word = options.pointer_size.max(1);
    options.cspec_stack_arg_base.unwrap_or_else(|| {
        options.cspec_extrapop.unwrap_or_else(|| {
            if options.calling_convention.call_pushes_return_address() {
                i64::from(word)
            } else {
                0
            }
        })
    })
}

/// True iff every memory-SSA input piece of `load_site` is the function-entry
/// memory state (`Input`).
pub(super) fn is_entry_memory_load(ssa: &NirScalarSsa, load_site: SsaOpSite) -> bool {
    ssa.memory_operation_inputs
        .get(&load_site)
        .is_some_and(|pieces| {
            !pieces.is_empty()
                && pieces.iter().all(|piece| {
                    ssa.memory_value(piece.value)
                        .is_some_and(|v| v.definition == SsaValueDefinition::Input)
                })
        })
}

/// True iff any memory-SSA state reachable from `load_site`'s inputs (through
/// `memory_phis`) is the function-entry memory state (`Input`).
fn memory_load_may_read_input(ssa: &NirScalarSsa, load_site: SsaOpSite) -> bool {
    let Some(mem_inputs) = ssa.memory_operation_inputs.get(&load_site) else {
        return false;
    };
    if mem_inputs.is_empty() {
        return false;
    }
    let mut visited = BTreeSet::new();
    let mut stack: Vec<_> = mem_inputs.iter().map(|p| p.value).collect();
    while let Some(mem_id) = stack.pop() {
        if !visited.insert(mem_id) {
            continue;
        }
        let Some(mem_val) = ssa.memory_value(mem_id) else {
            continue;
        };
        match mem_val.definition {
            SsaValueDefinition::Input => return true,
            SsaValueDefinition::Operation(_) => {}
            SsaValueDefinition::Phi { block } => {
                if let Some(phis) = ssa.memory_phis.get(&block)
                    && let Some(phi) = phis.iter().find(|p| p.output == mem_id)
                {
                    for operand in &phi.operands {
                        stack.push(operand.value);
                    }
                }
            }
        }
    }
    false
}

pub(super) fn is_bool_producing_op(opcode: PcodeOpcode) -> bool {
    matches!(
        opcode,
        PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual
            | PcodeOpcode::IntCarry
            | PcodeOpcode::IntSCarry
            | PcodeOpcode::IntSBorrow
            | PcodeOpcode::BoolNegate
            | PcodeOpcode::BoolAnd
            | PcodeOpcode::BoolOr
            | PcodeOpcode::BoolXor
            | PcodeOpcode::FloatEqual
            | PcodeOpcode::FloatNotEqual
            | PcodeOpcode::FloatLess
            | PcodeOpcode::FloatLessEqual
            | PcodeOpcode::FloatNan
    )
}

fn parse_hint_scalar_type(surface: &str, pointer_size: u32) -> Option<NirType> {
    let words = surface
        .split_whitespace()
        .filter(|word| {
            !matches!(
                word.to_ascii_lowercase().as_str(),
                "const" | "volatile" | "restrict"
            )
        })
        .collect::<Vec<_>>();
    let name = words.join(" ").to_ascii_lowercase();
    match name.as_str() {
        "char" | "signed char" | "int8_t" => Some(sint_type(1)),
        "unsigned char" | "uint8_t" | "uchar" => Some(uint_type(1)),
        "short" | "signed short" | "signed short int" | "int16_t" => Some(sint_type(2)),
        "unsigned short" | "unsigned short int" | "uint16_t" | "ushort" => Some(uint_type(2)),
        "int" | "signed" | "signed int" | "int32_t" => Some(sint_type(4)),
        "unsigned" | "unsigned int" | "uint32_t" | "uint" => Some(uint_type(4)),
        "long long" | "signed long long" | "signed long long int" | "int64_t" => Some(sint_type(8)),
        "unsigned long long" | "unsigned long long int" | "uint64_t" => Some(uint_type(8)),
        "long" | "signed long" | "signed long int" | "ssize_t" | "intptr_t" | "ptrdiff_t" => {
            Some(sint_type(pointer_size))
        }
        "unsigned long" | "unsigned long int" | "size_t" | "uintptr_t" => {
            Some(uint_type(pointer_size))
        }
        "float" => Some(NirType::Float { bits: 32 }),
        "double" | "long double" => Some(NirType::Float { bits: 64 }),
        "bool" | "_bool" => Some(NirType::Bool),
        _ => None,
    }
}

fn declared_param_index_for_int_slot(
    hints: &PreviewFunctionHints,
    float_shares_int_slots: bool,
    pointer_size: u32,
    slot_idx: usize,
) -> usize {
    if float_shares_int_slots {
        return slot_idx;
    }
    let declared = hints.param_names.len().max(hints.param_type_names.len());
    (0..declared)
        .filter(|idx| {
            !matches!(
                hints
                    .param_type_names
                    .get(idx)
                    .and_then(|s| parse_hint_scalar_type(s, pointer_size)),
                Some(NirType::Float { .. })
            )
        })
        .nth(slot_idx)
        .unwrap_or(slot_idx)
}

fn param_hint_implies_wide(type_name: Option<&str>) -> bool {
    let Some(raw) = type_name.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let lower = raw.to_ascii_lowercase();
    lower.contains('*')
        || lower.contains("64")
        || lower.contains("long")
        || lower.contains("size_t")
        || lower.contains("ptr")
        || lower.contains("struct")
        || lower == "void"
}

fn is_valid_c_ident(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit())
}

fn smallest_enclosing_sla_register(
    options: &MlilPreviewOptions,
    control: &ControlRegs,
    register_namer: &RegisterNamer,
    active_reg_space: u64,
    offset: u64,
    size: u32,
) -> Option<(u64, u32, String)> {
    let map = options.sla_register_map.as_ref()?;
    let end = offset.saturating_add(u64::from(size));
    map.iter()
        .filter_map(|(&(r_off, r_sz), name)| {
            if r_sz <= size || r_sz > 16 {
                return None;
            }
            let r_end = r_off.saturating_add(u64::from(r_sz));
            if offset < r_off || end > r_end {
                return None;
            }
            if control.is_control_storage(
                SsaStorageKey {
                    space_id: active_reg_space,
                    offset: r_off,
                    size: r_sz,
                },
                register_namer,
            ) {
                return None;
            }
            let lower = name.to_ascii_lowercase();
            is_valid_c_ident(&lower).then_some((r_off, r_sz, lower))
        })
        .min_by(|a, b| (a.1, a.0, &a.2).cmp(&(b.1, b.0, &b.2)))
}

/// Owned storage, binding, parameter, and stack-slot tables for one function.
pub(super) struct V2Tables {
    pub storages: Vec<FlatStorageEntry>,
    storage_lookup: BTreeMap<FlatStorage, StorageId>,
    pub bindings: Vec<FlatBinding>,
    ssa_value_binding: Vec<Option<BindingId>>,
    pub param_ids: Vec<BindingId>,
    pub active_reg_space: u64,
    pub reg_param_bindings: Vec<(usize, u64, u32, BindingId)>,
    pub enclosing_hw_inputs: Vec<(u64, u32, BindingId)>,
    pub whole_op_outputs: BTreeMap<SsaOpSite, WholeOutput>,
    pub pure_piece_extract_vars: BTreeSet<String>,
    pub stack_slot_bindings: BTreeMap<(i64, u32), BindingId>,
    pub stack_offset_lookup: BTreeMap<i64, (u32, BindingId)>,
    pub mutated_entry_stack_params: BTreeMap<(i64, u32), BindingId>,
    pub entry_inits: Vec<PreHirStmt>,
    next_temp_index: u32,
}

impl V2Tables {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn build(
        pcode: &PcodeFunction,
        ssa: &NirScalarSsa,
        selected_call_returns: &super::calls::SelectedCallReturns,
        liveness: &LiveSlice,
        options: &MlilPreviewOptions,
        type_context: Option<&PreviewTypeContext>,
        register_namer: &RegisterNamer,
        control: &ControlRegs,
        min_reg_param_arity: usize,
        suppress_entry_register_params: bool,
    ) -> Self {
        let mut tables = Self {
            storages: Vec::new(),
            storage_lookup: BTreeMap::new(),
            bindings: Vec::new(),
            ssa_value_binding: vec![None; ssa.values.len()],
            param_ids: Vec::new(),
            active_reg_space: 0,
            reg_param_bindings: Vec::new(),
            enclosing_hw_inputs: Vec::new(),
            whole_op_outputs: BTreeMap::new(),
            pure_piece_extract_vars: BTreeSet::new(),
            stack_slot_bindings: BTreeMap::new(),
            stack_offset_lookup: BTreeMap::new(),
            mutated_entry_stack_params: BTreeMap::new(),
            entry_inits: Vec::new(),
            next_temp_index: 0,
        };

        let reachable: BTreeSet<usize> = (0..pcode.blocks.len()).collect();
        let active_reg_space = active_register_space(pcode, &reachable);
        tables.active_reg_space = active_reg_space;
        let word = options.pointer_size.max(1);
        let int_param_offsets: &[u64] = options
            .cspec_param_offsets
            .as_deref()
            .unwrap_or(&register_namer.int_param_offsets);
        let mut used_names = BTreeSet::<String>::new();

        // Discover register parameter slots solely from demand-live `Input` values.
        // Skip unread leading slots while preserving each slot's ABI `ParamIndex`.
        // Under `suppress_entry_register_params`, keep only proven pass-through
        // tail-call argument slots.
        let mut reg_param_bindings: Vec<(usize, u64, u32, BindingId)> = Vec::new();
        let mut active_reg_slots = BTreeSet::<usize>::new();
        if !suppress_entry_register_params {
            for &val_id in &liveness.live_values {
                let Some(value) = ssa.value(val_id) else {
                    continue;
                };
                if value.definition != SsaValueDefinition::Input
                    || !is_register_space_id(value.storage.space_id)
                    || control.is_control_storage(value.storage, register_namer)
                {
                    continue;
                }
                let val_end = value
                    .storage
                    .offset
                    .saturating_add(u64::from(value.storage.size));
                for (slot_idx, &param_off) in int_param_offsets.iter().enumerate() {
                    let param_width = register_width_at(param_off, options);
                    let param_end = param_off.saturating_add(u64::from(param_width));
                    if value.storage.offset >= param_off && val_end <= param_end {
                        active_reg_slots.insert(slot_idx);
                        break;
                    }
                }
            }
            // Respect debug/type-context fixed arity hint only when it stays within modeled slots.
            if let Some(hints) = type_context.and_then(|ctx| ctx.function_hints.as_ref()) {
                let hint_count = hints.param_names.len().max(hints.param_type_names.len());
                if hint_count > 0 && hint_count <= int_param_offsets.len() {
                    active_reg_slots.extend(0..hint_count);
                }
            }
        }
        // Keep formal bindings for pass-through tail-call argument slots even when
        // entry register params are otherwise suppressed.
        if min_reg_param_arity > 0 {
            let capped = min_reg_param_arity.min(int_param_offsets.len());
            active_reg_slots.extend(0..capped);
        }

        if !active_reg_slots.is_empty() {
            let hints = (!suppress_entry_register_params)
                .then(|| type_context.and_then(|ctx| ctx.function_hints.as_ref()))
                .flatten();
            for slot_idx in active_reg_slots {
                let param_off = int_param_offsets[slot_idx];
                let full_width = register_width_at(param_off, options);
                let full_end = param_off.saturating_add(u64::from(full_width));
                let declared_idx = hints.map_or(slot_idx, |h| {
                    declared_param_index_for_int_slot(
                        h,
                        options.cspec_float_shares_int_slots,
                        options.pointer_size,
                        slot_idx,
                    )
                });
                let hint_type_name = hints
                    .and_then(|h| h.param_type_names.get(&declared_idx))
                    .map(String::as_str);
                let hint_is_wide = param_hint_implies_wide(hint_type_name);
                let mut effective_off = param_off;
                let mut param_width = full_width;
                if slot_idx >= min_reg_param_arity && !hint_is_wide {
                    let mut all_low = true;
                    let mut saw_any = false;
                    let mut max_used = 0u32;
                    for &val_id in &liveness.live_values {
                        let Some(value) = ssa.value(val_id) else {
                            continue;
                        };
                        if value.definition != SsaValueDefinition::Input
                            || !is_register_space_id(value.storage.space_id)
                        {
                            continue;
                        }
                        let val_end = value
                            .storage
                            .offset
                            .saturating_add(u64::from(value.storage.size));
                        if value.storage.offset < param_off || val_end > full_end {
                            continue;
                        }
                        saw_any = true;
                        let at_low_end = if options.is_big_endian {
                            val_end == full_end
                        } else {
                            value.storage.offset == param_off
                        };
                        if !at_low_end {
                            all_low = false;
                            break;
                        }
                        max_used = max_used.max(value.storage.size);
                    }
                    if saw_any && all_low && matches!(max_used, 1 | 2 | 4) && max_used < full_width
                    {
                        param_width = max_used;
                        effective_off = if options.is_big_endian {
                            param_off.saturating_add(u64::from(full_width - max_used))
                        } else {
                            param_off
                        };
                    }
                }
                let storage = tables.intern_storage(FlatStorage::Register {
                    space_id: active_reg_space,
                    offset: effective_off,
                    size: param_width,
                });
                let param_ty = hint_type_name
                    .and_then(|name| parse_hint_scalar_type(name, options.pointer_size))
                    .filter(|ty| {
                        matches!(ty, NirType::Int { bits, .. } if *bits == param_width.saturating_mul(8))
                    })
                    .unwrap_or_else(|| uint_type(param_width));
                let param_name = format!("param_{}", slot_idx + 1);
                used_names.insert(param_name.clone());
                let id = tables.alloc_binding(
                    param_name,
                    param_ty,
                    storage,
                    Some(NirBindingOrigin::ParamIndex(slot_idx)),
                    Some((effective_off, param_width)),
                    Vec::new(),
                );
                tables.param_ids.push(id);
                reg_param_bindings.push((slot_idx, effective_off, param_width, id));
            }
        }

        let float_abi = float_bank_abi(options);
        let float_values = infer_float_values(
            pcode,
            ssa,
            liveness,
            options,
            float_abi.as_ref(),
            register_namer,
        );

        // Coalesce split independent-bank float entry parameters (e.g. an 8-byte
        // `double` register refined into two 4-byte `Input` pieces) into one
        // `EntryFloatRegister` binding before general enclosing-register recovery.
        if !suppress_entry_register_params && let Some(abi) = float_abi.as_ref() {
            let mut full_span_reads: BTreeMap<(u64, u32), Vec<Vec<SsaValueId>>> = BTreeMap::new();
            let mut narrow_piece_reads = BTreeSet::<SsaValueId>::new();
            let mut float_span_reads = BTreeSet::<(u64, u32)>::new();
            for &site in &liveness.live_ops {
                let Some(op) = pcode
                    .blocks
                    .get(site.block as usize)
                    .and_then(|b| b.ops.get(site.op as usize))
                else {
                    continue;
                };
                for in_idx in 0..op.inputs.len() {
                    let use_site = SsaUseSite {
                        block: site.block,
                        op: site.op,
                        input: in_idx as u32,
                    };
                    let Some(pieces) = ssa.operation_inputs.get(&use_site) else {
                        continue;
                    };
                    if pieces.len() == 1 {
                        if ssa
                            .value(pieces[0].value)
                            .is_some_and(|v| v.definition == SsaValueDefinition::Input)
                        {
                            narrow_piece_reads.insert(pieces[0].value);
                        }
                        continue;
                    }
                    let mut parts = Vec::with_capacity(pieces.len());
                    let mut all_entry_reg = true;
                    for p in pieces {
                        let Some(val) = ssa.value(p.value) else {
                            all_entry_reg = false;
                            break;
                        };
                        if val.definition != SsaValueDefinition::Input
                            || val.storage.space_id != active_reg_space
                            || control.is_hard_control_storage(val.storage)
                        {
                            all_entry_reg = false;
                            break;
                        }
                        parts.push((val.storage.offset, val.storage.size, p.value));
                    }
                    if !all_entry_reg || parts.is_empty() {
                        continue;
                    }
                    parts.sort_by_key(|&(off, sz, _)| (off, sz));
                    let span_off = parts[0].0;
                    let mut cursor = span_off;
                    let mut span_sz = 0u32;
                    let mut contiguous = true;
                    for &(off, sz, _) in &parts {
                        if sz == 0 || off != cursor {
                            contiguous = false;
                            break;
                        }
                        cursor = cursor.saturating_add(u64::from(sz));
                        span_sz = span_sz.saturating_add(sz);
                    }
                    if contiguous && matches!(span_sz, 4 | 8) {
                        if is_float_consuming_op(op.opcode) {
                            float_span_reads.insert((span_off, span_sz));
                        }
                        let ids: Vec<SsaValueId> = parts.into_iter().map(|(_, _, id)| id).collect();
                        full_span_reads
                            .entry((span_off, span_sz))
                            .or_default()
                            .push(ids);
                    }
                }
            }
            for ((span_off, span_sz), reads) in full_span_reads {
                let span_end = span_off.saturating_add(u64::from(span_sz));
                let overlaps_param = reg_param_bindings.iter().any(|&(_, off, sz, _)| {
                    span_off < off.saturating_add(u64::from(sz)) && off < span_end
                });
                if overlaps_param {
                    continue;
                }
                let mut piece_ids = BTreeSet::new();
                for read in &reads {
                    piece_ids.extend(read.iter().copied());
                }
                if piece_ids.iter().any(|id| narrow_piece_reads.contains(id)) {
                    continue;
                }
                if piece_ids
                    .iter()
                    .any(|&id| is_only_self_cancelling_entry_use(pcode, ssa, liveness, id))
                {
                    continue;
                }
                let Some(hw) = options
                    .sla_register_map
                    .as_ref()
                    .and_then(|m| m.get(&(span_off, span_sz)))
                    .cloned()
                    .or_else(|| register_namer.hw_name_at(span_off, span_sz))
                else {
                    continue;
                };
                let Some(carrier) = abi.independent_float_param_carrier_for_name(&hw) else {
                    continue;
                };
                let Some(positions) = abi.independent_float_bank_positions(&hw) else {
                    continue;
                };
                if carrier.bits != span_sz * 8 {
                    continue;
                }
                let as_bits = !float_span_reads.contains(&(span_off, span_sz))
                    && piece_ids.iter().all(|&id| !float_values.contains(&id))
                    && piece_ids.iter().all(|&id| {
                        input_value_used_as_int_bits(
                            pcode,
                            ssa,
                            liveness,
                            &float_values,
                            abi,
                            register_namer,
                            id,
                        )
                    });
                let hw_lower = hw.to_ascii_lowercase();
                let base = if as_bits {
                    format!("in_{hw_lower}_bits")
                } else {
                    format!("in_{hw_lower}")
                };
                let name = if used_names.insert(base.clone()) {
                    base
                } else {
                    let mut suffix = 1u32;
                    loop {
                        let cand = format!("{base}_{suffix}");
                        if used_names.insert(cand.clone()) {
                            break cand;
                        }
                        suffix += 1;
                    }
                };
                let ty = if as_bits {
                    uint_type(span_sz)
                } else {
                    float_type(span_sz)
                };
                let storage = tables.intern_storage(FlatStorage::Register {
                    space_id: active_reg_space,
                    offset: span_off,
                    size: span_sz,
                });
                let bid = tables.alloc_binding(
                    name,
                    ty,
                    storage,
                    Some(NirBindingOrigin::EntryFloatRegister {
                        position: positions.start,
                        bits: carrier.bits,
                    }),
                    Some((span_off, span_sz)),
                    Vec::new(),
                );
                tables.enclosing_hw_inputs.push((span_off, span_sz, bid));
            }
        }

        // Recover one enclosing canonical SLA register binding whenever a
        // demand-live non-parameter register `Input` is split into an unnamed
        // sub-piece (e.g. the upper half of a 64-bit register under
        // `suppress_entry_register_params`), so verifiers and downstream reads
        // bind the real hardware register name instead of an anonymous `v_N`.
        let mut enclosing_candidates: BTreeMap<(u64, u32), String> = BTreeMap::new();
        for value in &ssa.values {
            if !liveness.live_values.contains(&value.id)
                || value.definition != SsaValueDefinition::Input
                || !is_register_space_id(value.storage.space_id)
                || control.is_hard_control_storage(value.storage)
            {
                continue;
            }
            let val_end = value
                .storage
                .offset
                .saturating_add(u64::from(value.storage.size));
            let in_reg_param = reg_param_bindings.iter().any(|&(_, off, sz, _)| {
                value.storage.offset >= off && val_end <= off.saturating_add(u64::from(sz))
            });
            if in_reg_param {
                continue;
            }
            if options
                .sla_register_map
                .as_ref()
                .and_then(|m| m.get(&(value.storage.offset, value.storage.size)))
                .is_some_and(|n| is_valid_c_ident(&n.to_ascii_lowercase()))
            {
                continue;
            }
            let Some((r_off, r_sz, lower)) = smallest_enclosing_sla_register(
                options,
                control,
                register_namer,
                active_reg_space,
                value.storage.offset,
                value.storage.size,
            ) else {
                continue;
            };
            let r_end = r_off.saturating_add(u64::from(r_sz));
            let overlaps_param = reg_param_bindings
                .iter()
                .any(|&(_, off, sz, _)| r_off < off.saturating_add(u64::from(sz)) && off < r_end);
            let overlaps_existing_hw = tables
                .enclosing_hw_inputs
                .iter()
                .any(|&(off, sz, _)| r_off < off.saturating_add(u64::from(sz)) && off < r_end);
            if !overlaps_param && !overlaps_existing_hw {
                enclosing_candidates.entry((r_off, r_sz)).or_insert(lower);
            }
        }
        let candidate_spans: Vec<(u64, u32)> = enclosing_candidates.keys().copied().collect();
        enclosing_candidates.retain(|&(off_a, sz_a), _| {
            let end_a = off_a.saturating_add(u64::from(sz_a));
            !candidate_spans.iter().any(|&(off_b, sz_b)| {
                let end_b = off_b.saturating_add(u64::from(sz_b));
                (off_a, sz_a) != (off_b, sz_b) && off_a >= off_b && end_a <= end_b
            })
        });
        for ((r_off, r_sz), lower) in enclosing_candidates {
            let r_end = r_off.saturating_add(u64::from(r_sz));
            let contained_inputs: Vec<_> = ssa
                .values
                .iter()
                .filter(|v| {
                    liveness.live_values.contains(&v.id)
                        && v.definition == SsaValueDefinition::Input
                        && v.storage.space_id == active_reg_space
                        && !control.is_hard_control_storage(v.storage)
                        && v.storage.offset >= r_off
                        && v.storage.offset.saturating_add(u64::from(v.storage.size)) <= r_end
                })
                .collect();
            if contained_inputs.len() == 1 {
                let only = contained_inputs[0];
                let at_low_lane = if options.is_big_endian {
                    only.storage
                        .offset
                        .saturating_add(u64::from(only.storage.size))
                        == r_end
                } else {
                    only.storage.offset == r_off
                };
                if at_low_lane
                    && float_values.contains(&only.id)
                    && !matches!(float_type(only.storage.size), NirType::Unknown)
                {
                    let entry_float_meta = if !suppress_entry_register_params
                        && let Some(abi) = float_abi.as_ref()
                        && let Some(positions) = abi.independent_float_bank_positions(&lower)
                        && !is_only_self_cancelling_entry_use(pcode, ssa, liveness, only.id)
                    {
                        let as_bits = input_value_used_as_int_bits(
                            pcode,
                            ssa,
                            liveness,
                            &float_values,
                            abi,
                            register_namer,
                            only.id,
                        );
                        Some((positions.start, as_bits))
                    } else {
                        None
                    };
                    let (name, ty, origin) = if let Some((position, as_bits)) = entry_float_meta {
                        let base = if as_bits {
                            format!("in_{lower}_bits")
                        } else {
                            format!("in_{lower}")
                        };
                        let unique = if used_names.insert(base.clone()) {
                            base
                        } else {
                            let mut suffix = 1u32;
                            loop {
                                let cand = format!("{base}_{suffix}");
                                if used_names.insert(cand.clone()) {
                                    break cand;
                                }
                                suffix += 1;
                            }
                        };
                        let ty = if as_bits {
                            uint_type(only.storage.size)
                        } else {
                            float_type(only.storage.size)
                        };
                        (
                            unique,
                            ty,
                            Some(NirBindingOrigin::EntryFloatRegister {
                                position,
                                bits: only.storage.size * 8,
                            }),
                        )
                    } else {
                        if !used_names.insert(lower.clone()) {
                            continue;
                        }
                        (
                            lower,
                            float_type(only.storage.size),
                            Some(NirBindingOrigin::Temp),
                        )
                    };
                    let storage = tables.intern_storage(FlatStorage::Register {
                        space_id: active_reg_space,
                        offset: only.storage.offset,
                        size: only.storage.size,
                    });
                    let bid = tables.alloc_binding(
                        name,
                        ty,
                        storage,
                        origin,
                        Some((only.storage.offset, only.storage.size)),
                        Vec::new(),
                    );
                    tables
                        .enclosing_hw_inputs
                        .push((only.storage.offset, only.storage.size, bid));
                    continue;
                }
            }
            if !used_names.insert(lower.clone()) {
                continue;
            }
            let storage = tables.intern_storage(FlatStorage::Register {
                space_id: active_reg_space,
                offset: r_off,
                size: r_sz,
            });
            let bid = tables.alloc_binding(
                lower,
                uint_type(r_sz),
                storage,
                Some(NirBindingOrigin::Temp),
                Some((r_off, r_sz)),
                Vec::new(),
            );
            tables.enclosing_hw_inputs.push((r_off, r_sz, bid));
        }

        // Allocate bindings for all demand-live non-tracked-constant SSA values.
        // PC, hidden shadow, and return-target registers remain lowerable when
        // demand-live (e.g. x86-16 `ret` popping `IP`, Hexagon `R*.new`, LR spills).
        for value in &ssa.values {
            if !liveness.live_values.contains(&value.id)
                || control.is_hard_control_storage(value.storage)
            {
                continue;
            }
            // Bind exact-width parameter Input values directly to `param_{i+1}`.
            if value.definition == SsaValueDefinition::Input
                && is_register_space_id(value.storage.space_id)
                && let Some(&(_, _, _, param_id)) =
                    reg_param_bindings.iter().find(|&&(_, off, sz, _)| {
                        off == value.storage.offset && sz == value.storage.size
                    })
            {
                tables.ssa_value_binding[value.id.0 as usize] = Some(param_id);
                continue;
            }
            // Bind exact-width split-input root values directly to their enclosing SLA register.
            if value.definition == SsaValueDefinition::Input
                && is_register_space_id(value.storage.space_id)
                && let Some(&(_, _, hw_bid)) = tables
                    .enclosing_hw_inputs
                    .iter()
                    .find(|&&(off, sz, _)| off == value.storage.offset && sz == value.storage.size)
            {
                tables.ssa_value_binding[value.id.0 as usize] = Some(hw_bid);
                continue;
            }

            let is_reg = is_register_space_id(value.storage.space_id);
            let containing_param = if value.definition == SsaValueDefinition::Input && is_reg {
                reg_param_bindings.iter().find(|&&(_, off, sz, _)| {
                    value.storage.offset >= off
                        && value
                            .storage
                            .offset
                            .saturating_add(u64::from(value.storage.size))
                            <= off.saturating_add(u64::from(sz))
                })
            } else {
                None
            };
            let containing_hw_input = if containing_param.is_none()
                && value.definition == SsaValueDefinition::Input
                && is_reg
            {
                tables
                    .enclosing_hw_inputs
                    .iter()
                    .find(|&&(off, sz, _)| {
                        value.storage.offset >= off
                            && value
                                .storage
                                .offset
                                .saturating_add(u64::from(value.storage.size))
                                <= off.saturating_add(u64::from(sz))
                    })
                    .copied()
            } else {
                None
            };

            let flat_storage = if is_reg {
                FlatStorage::Register {
                    space_id: value.storage.space_id,
                    offset: value.storage.offset,
                    size: value.storage.size,
                }
            } else {
                FlatStorage::Temp {
                    size: value.storage.size,
                }
            };
            let storage = tables.intern_storage(flat_storage);
            let register_origin = is_reg.then_some((value.storage.offset, value.storage.size));
            let instr_addrs = match value.definition {
                SsaValueDefinition::Operation(site) => pcode
                    .blocks
                    .get(site.block as usize)
                    .and_then(|b| b.ops.get(site.op as usize))
                    .map(|op| vec![op.address])
                    .unwrap_or_default(),
                SsaValueDefinition::Input | SsaValueDefinition::Phi { .. } => Vec::new(),
            };

            let entry_float_info = if !suppress_entry_register_params
                && value.definition == SsaValueDefinition::Input
                && is_reg
                && containing_param.is_none()
                && containing_hw_input.is_none()
                && matches!(value.storage.size, 2 | 4 | 8)
                && let Some(abi) = float_abi.as_ref()
                && let Some(hw) =
                    register_namer.hw_name_at(value.storage.offset, value.storage.size)
                && let Some(carrier) = abi.independent_float_param_carrier_for_name(&hw)
                && let Some(positions) = abi.independent_float_bank_positions(&hw)
                && carrier.bits == value.storage.size * 8
                && !is_only_self_cancelling_entry_use(pcode, ssa, liveness, value.id)
            {
                let as_bits = input_value_used_as_int_bits(
                    pcode,
                    ssa,
                    liveness,
                    &float_values,
                    abi,
                    register_namer,
                    value.id,
                );
                Some((
                    hw.to_ascii_lowercase(),
                    positions.start,
                    carrier.bits,
                    as_bits,
                ))
            } else {
                None
            };

            // Preserve canonical SLA names for non-parameter register `Input`
            // bindings (e.g. `xer_so`, `fs_offset`) so machine-state verifiers
            // bind them to the entry register instead of failing as undeclared.
            // Independent-bank float parameters get `in_{reg}` / `in_{reg}_bits`
            // with `NirBindingOrigin::EntryFloatRegister` for promotion.
            let name = if let Some((ref hw_lower, _, _, as_bits)) = entry_float_info {
                let base = if as_bits {
                    format!("in_{hw_lower}_bits")
                } else {
                    format!("in_{hw_lower}")
                };
                if used_names.insert(base.clone()) {
                    base
                } else {
                    let mut suffix = 1u32;
                    loop {
                        let cand = format!("{base}_{suffix}");
                        if used_names.insert(cand.clone()) {
                            break cand;
                        }
                        suffix += 1;
                    }
                }
            } else if value.definition == SsaValueDefinition::Input
                && is_reg
                && containing_param.is_none()
                && containing_hw_input.is_none()
                && let Some(hw) = register_namer
                    .hw_name_at(value.storage.offset, value.storage.size)
                    .map(|n| n.to_ascii_lowercase())
                && is_valid_c_ident(&hw)
                && used_names.insert(hw.clone())
            {
                hw
            } else {
                let fallback = format!("v_{}", value.id.0);
                used_names.insert(fallback.clone());
                fallback
            };

            let (val_ty, origin) = if let Some((_, position, bits, as_bits)) = entry_float_info {
                let ty = if as_bits {
                    uint_type(value.storage.size)
                } else {
                    float_type(value.storage.size)
                };
                (
                    ty,
                    Some(NirBindingOrigin::EntryFloatRegister { position, bits }),
                )
            } else {
                let is_bool_op = value.storage.size == 1
                    && match value.definition {
                        SsaValueDefinition::Operation(def_site) => pcode
                            .blocks
                            .get(def_site.block as usize)
                            .and_then(|b| b.ops.get(def_site.op as usize))
                            .is_some_and(|op| is_bool_producing_op(op.opcode)),
                        SsaValueDefinition::Input | SsaValueDefinition::Phi { .. } => false,
                    };
                let ty = if float_values.contains(&value.id)
                    && !matches!(float_type(value.storage.size), NirType::Unknown)
                {
                    float_type(value.storage.size)
                } else if is_bool_op {
                    NirType::Bool
                } else {
                    uint_type(value.storage.size)
                };
                (ty, Some(NirBindingOrigin::Temp))
            };
            let id =
                tables.alloc_binding(name, val_ty, storage, origin, register_origin, instr_addrs);
            tables.ssa_value_binding[value.id.0 as usize] = Some(id);

            // If this Input value is a sub-piece of a formal parameter register
            // or enclosing canonical SLA register, extract it at entry honoring
            // target endianness.
            if let Some((parent_off, parent_width, parent_id)) = containing_param
                .map(|&(_, o, w, b)| (o, w, b))
                .or(containing_hw_input)
                && !matches!(tables.binding_type(parent_id), NirType::Float { .. })
            {
                let byte_off = value.storage.offset - parent_off;
                let shift_bytes = if options.is_big_endian {
                    u64::from(parent_width)
                        .saturating_sub(byte_off)
                        .saturating_sub(u64::from(value.storage.size))
                } else {
                    byte_off
                };
                let parent_ty = uint_type(parent_width);
                let parent_expr = PreHirExpr::Var(tables.binding_name(parent_id).to_string());
                let shifted = if shift_bytes > 0 {
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shr,
                        lhs: Box::new(parent_expr),
                        rhs: Box::new(PreHirExpr::Const(
                            (shift_bytes * 8) as i64,
                            parent_ty.clone(),
                        )),
                        ty: parent_ty,
                    }
                } else {
                    parent_expr
                };
                let rhs = if value.storage.size < parent_width {
                    PreHirExpr::Cast {
                        ty: uint_type(value.storage.size),
                        expr: Box::new(shifted),
                    }
                } else {
                    shifted
                };
                let extract_name = tables.binding_name(id).to_string();
                tables.pure_piece_extract_vars.insert(extract_name.clone());
                tables.entry_inits.push(PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(extract_name),
                    rhs,
                    origin: StmtOrigin::NONE,
                });
            }
        }

        tables.reg_param_bindings = reg_param_bindings;

        // Pre-allocate one whole-width binding for every live multi-piece op or
        // primary call return output whose pieces contiguously cover a single space.
        for &site in &liveness.live_ops {
            let candidate = ssa
                .operation_outputs
                .get(&site)
                .map(Vec::as_slice)
                .filter(|pieces| pieces.len() >= 2)
                .or_else(|| {
                    selected_call_returns
                        .get(&site)
                        .map(Vec::as_slice)
                        .filter(|pieces| pieces.len() >= 2)
                });
            let Some(pieces) = candidate else {
                continue;
            };
            if !pieces
                .iter()
                .any(|p| tables.binding_for_value(p.value).is_some())
            {
                continue;
            }
            let mut resolved = Vec::with_capacity(pieces.len());
            let mut valid = true;
            for p in pieces {
                let Some(val) = ssa.value(p.value) else {
                    valid = false;
                    break;
                };
                if val.definition != SsaValueDefinition::Operation(site) {
                    valid = false;
                    break;
                }
                resolved.push((val.storage, p.value));
            }
            if !valid {
                continue;
            }
            let space_id = resolved[0].0.space_id;
            if resolved.iter().any(|(s, _)| s.space_id != space_id) {
                continue;
            }
            resolved.sort_by_key(|(s, _)| s.offset);
            let base_offset = resolved[0].0.offset;
            let mut cursor = base_offset;
            let mut total_bytes = 0u32;
            let mut contiguous = true;
            for &(s, _) in &resolved {
                if s.size == 0 || s.offset != cursor {
                    contiguous = false;
                    break;
                }
                cursor = cursor.saturating_add(u64::from(s.size));
                total_bytes = total_bytes.saturating_add(s.size);
            }
            if !contiguous || total_bytes == 0 || total_bytes > 16 {
                continue;
            }
            let is_reg = is_register_space_id(space_id);
            let flat_storage = if is_reg {
                FlatStorage::Register {
                    space_id,
                    offset: base_offset,
                    size: total_bytes,
                }
            } else {
                FlatStorage::Temp { size: total_bytes }
            };
            let storage = tables.intern_storage(flat_storage);
            let all_float = resolved.iter().all(|&(_, vid)| float_values.contains(&vid));
            let ty = if all_float && !matches!(float_type(total_bytes), NirType::Unknown) {
                float_type(total_bytes)
            } else {
                uint_type(total_bytes)
            };
            let base_name = format!("w_{}_{}", site.block, site.op);
            let name = if used_names.insert(base_name.clone()) {
                base_name
            } else {
                let mut suffix = 1u32;
                loop {
                    let cand = format!("w_{}_{}_{suffix}", site.block, site.op);
                    if used_names.insert(cand.clone()) {
                        break cand;
                    }
                    suffix += 1;
                }
            };
            let instr_addrs = pcode
                .blocks
                .get(site.block as usize)
                .and_then(|b| b.ops.get(site.op as usize))
                .map(|op| vec![op.address])
                .unwrap_or_default();
            let register_origin = is_reg.then_some((base_offset, total_bytes));
            let binding = tables.alloc_binding(
                name,
                ty,
                storage,
                Some(NirBindingOrigin::Temp),
                register_origin,
                instr_addrs,
            );
            let piece_values = resolved.into_iter().map(|(_, vid)| vid).collect();
            tables.whole_op_outputs.insert(
                site,
                WholeOutput {
                    space_id,
                    base_offset,
                    total_bytes,
                    binding,
                    piece_values,
                },
            );
        }

        // Discover exact stack slots solely from live stack ops and escaped addresses.
        const MAX_CONTIGUOUS_STACK_PARAM_SLOTS: usize = 32;
        let stack_arg_base = stack_arg_base(options);
        let cfa_bias = cfa_stack_offset_bias(options);
        let word_i64 = i64::from(word.max(1));
        let mut stack_param_by_offset = BTreeMap::<i64, u32>::new();
        let mut stack_local_slots = BTreeSet::<(i64, u32)>::new();
        let mut written_stack_ranges = Vec::<(i64, u32)>::new();
        let mut non_entry_input_loads = Vec::<(i64, u32)>::new();

        for (&site, &(offset, size)) in &liveness.exact_stack_mem {
            if size == 0 || !liveness.live_ops.contains(&site) {
                continue;
            }
            let Some(op) = pcode
                .blocks
                .get(site.block as usize)
                .and_then(|b| b.ops.get(site.op as usize))
            else {
                continue;
            };
            if op.opcode == PcodeOpcode::Store {
                written_stack_ranges.push((offset, size));
            }
            let is_entry_read = op.opcode == PcodeOpcode::Load && is_entry_memory_load(ssa, site);
            if op.opcode == PcodeOpcode::Load
                && !is_entry_read
                && memory_load_may_read_input(ssa, site)
            {
                non_entry_input_loads.push((offset, size));
            }
            let rel = offset.saturating_sub(stack_arg_base);
            let slot_delta = rel / word_i64;
            let slot_start = stack_arg_base.saturating_add(slot_delta.saturating_mul(word_i64));
            let fits_single_slot =
                i128::from(offset - slot_start) + i128::from(size) <= i128::from(word_i64);
            let is_aligned_multiword =
                offset == slot_start && size > word && size <= 8 && size % word == 0;
            if offset >= stack_arg_base
                && is_entry_read
                && rel >= 0
                && usize::try_from(slot_delta).is_ok_and(|d| d < MAX_CONTIGUOUS_STACK_PARAM_SLOTS)
                && (fits_single_slot || is_aligned_multiword)
            {
                let cover_sz = if offset == slot_start { size } else { word };
                stack_param_by_offset
                    .entry(slot_start)
                    .and_modify(|max_sz| *max_sz = (*max_sz).max(cover_sz))
                    .or_insert(cover_sz);
            } else {
                stack_local_slots.insert((offset, size));
            }
        }

        let overlaps_range = |ranges: &[(i64, u32)], slot_off: i64, slot_sz: u32| -> bool {
            let slot_end = i128::from(slot_off) + i128::from(slot_sz);
            ranges.iter().any(|&(r_off, r_sz)| {
                let r_end = i128::from(r_off) + i128::from(r_sz);
                i128::from(r_off) < slot_end && i128::from(slot_off) < r_end
            })
        };
        let overlaps_stack_store =
            |slot_off: i64, slot_sz: u32| overlaps_range(&written_stack_ranges, slot_off, slot_sz);
        let overlaps_non_entry_input_load =
            |slot_off: i64, slot_sz: u32| overlaps_range(&non_entry_input_loads, slot_off, slot_sz);

        let stack_param_sizes = stack_param_by_offset.clone();
        let stack_param_slots: BTreeSet<(i64, u32)> = stack_param_by_offset.into_iter().collect();

        for &offset in &liveness.escaped_stack_offsets {
            if offset != 0
                && !stack_param_slots.iter().any(|&(o, _)| o == offset)
                && !stack_local_slots.iter().any(|&(o, _)| o == offset)
            {
                stack_local_slots.insert((offset, word));
            }
        }

        // Remove only read-only stack params from locals so mutated stack
        // params keep exact-width local slots for their stores/post-store loads.
        for &(off, sz) in &stack_param_slots {
            if !overlaps_stack_store(off, sz) {
                stack_local_slots.remove(&(off, sz));
            }
        }

        // Collapse narrow non-escaped views strictly contained inside a wider
        // scalar slot so partial-overlap reads/writes share one storage slot.
        // Exclude mutated stack params so narrow stores keep their exact width.
        let all_scalar_slots: Vec<(i64, u32)> = stack_param_slots
            .iter()
            .copied()
            .filter(|&(off, sz)| !overlaps_stack_store(off, sz))
            .chain(stack_local_slots.iter().copied())
            .filter(|&(_, sz)| sz <= 8)
            .collect();
        stack_local_slots.retain(|&(off, sz)| {
            !all_scalar_slots.iter().any(|&(w_off, w_sz)| {
                sz < w_sz
                    && i128::from(w_off) <= i128::from(off)
                    && i128::from(off) + i128::from(sz) <= i128::from(w_off) + i128::from(w_sz)
                    && !(liveness.escaped_stack_offsets.contains(&off) && off != w_off)
            })
        });

        let mut used_param_slots: BTreeSet<usize> = tables
            .param_ids
            .iter()
            .filter_map(|&bid| match tables.bindings.get(bid.0 as usize)?.origin {
                Some(NirBindingOrigin::ParamIndex(i)) => Some(i),
                _ => None,
            })
            .collect();
        let mut fallback_param_locals = Vec::new();
        let mut mutated_stack_param_inits = BTreeMap::<(i64, u32), BindingId>::new();
        if !stack_param_slots.is_empty() {
            // Ensure all register parameter slots exist before stack parameters so
            // ABI argument indices stay contiguous without gaps.
            if !suppress_entry_register_params {
                for (slot_idx, &param_off) in int_param_offsets.iter().enumerate() {
                    if used_param_slots.contains(&slot_idx) {
                        continue;
                    }
                    let param_name = format!("param_{}", slot_idx + 1);
                    if used_names.contains(&param_name) {
                        continue;
                    }
                    let param_width = register_width_at(param_off, options);
                    let storage = tables.intern_storage(FlatStorage::Register {
                        space_id: active_reg_space,
                        offset: param_off,
                        size: param_width,
                    });
                    used_param_slots.insert(slot_idx);
                    used_names.insert(param_name.clone());
                    let id = tables.alloc_binding(
                        param_name,
                        uint_type(param_width),
                        storage,
                        Some(NirBindingOrigin::ParamIndex(slot_idx)),
                        Some((param_off, param_width)),
                        Vec::new(),
                    );
                    tables.param_ids.push(id);
                    tables
                        .reg_param_bindings
                        .push((slot_idx, param_off, param_width, id));
                }
            }
            let max_stack_delta = stack_param_slots
                .iter()
                .filter_map(|&(offset, _)| {
                    usize::try_from(offset.saturating_sub(stack_arg_base) / word_i64).ok()
                })
                .max();
            if let Some(max_delta) = max_stack_delta {
                let mut covered_until_offset = stack_arg_base;
                let mut next_abi_slot = int_param_offsets.len();
                for slot_delta in 0..=max_delta {
                    let offset =
                        stack_arg_base.saturating_add((slot_delta as i64).saturating_mul(word_i64));
                    if offset < covered_until_offset {
                        continue;
                    }
                    let entry_read_size = stack_param_sizes.get(&offset).copied();
                    let size = entry_read_size.unwrap_or(word);
                    let abi_slot = next_abi_slot;
                    next_abi_slot = next_abi_slot.saturating_add(1);
                    covered_until_offset = offset.saturating_add(i64::from(size.max(word)));
                    let param_name = format!("param_{}", abi_slot + 1);
                    if used_param_slots.contains(&abi_slot) || used_names.contains(&param_name) {
                        if entry_read_size.is_some() {
                            fallback_param_locals.push((offset, size));
                        }
                        continue;
                    }
                    used_param_slots.insert(abi_slot);
                    used_names.insert(param_name.clone());
                    let storage = tables.intern_storage(FlatStorage::Stack {
                        offset,
                        size,
                        cfa_offset: offset.checked_sub(cfa_bias),
                    });
                    let slot_ty =
                        if stack_slot_is_float(pcode, ssa, liveness, &float_values, offset, size) {
                            float_type(size)
                        } else {
                            uint_type(size)
                        };
                    let id = tables.alloc_binding(
                        param_name,
                        slot_ty,
                        storage,
                        Some(NirBindingOrigin::ParamIndex(abi_slot)),
                        None,
                        Vec::new(),
                    );
                    tables.param_ids.push(id);
                    if entry_read_size.is_some() {
                        if overlaps_stack_store(offset, size) {
                            tables.mutated_entry_stack_params.insert((offset, size), id);
                            if overlaps_non_entry_input_load(offset, size) {
                                mutated_stack_param_inits.insert((offset, size), id);
                                fallback_param_locals.push((offset, size));
                            }
                        } else {
                            stack_local_slots.remove(&(offset, size));
                            tables.stack_slot_bindings.insert((offset, size), id);
                            tables
                                .stack_offset_lookup
                                .entry(offset)
                                .or_insert((size, id));
                        }
                    }
                }
            }
            tables.param_ids.sort_by_key(|&bid| {
                match tables.bindings.get(bid.0 as usize).and_then(|b| b.origin) {
                    Some(NirBindingOrigin::ParamIndex(i)) => i,
                    _ => usize::MAX,
                }
            });
            tables.reg_param_bindings.sort_by_key(|&(slot, ..)| slot);
        }
        stack_local_slots.extend(fallback_param_locals);

        // Avoid duplicate names when two differently sized views share one offset.
        for (offset, size) in stack_local_slots {
            let base = if offset < 0 {
                format!("local_m{}", offset.unsigned_abs())
            } else {
                format!("local_{offset}")
            };
            let name = if used_names.insert(base.clone()) {
                base
            } else {
                let suffixed = format!("{base}_{size}");
                used_names.insert(suffixed.clone());
                suffixed
            };
            let storage = tables.intern_storage(FlatStorage::Stack {
                offset,
                size,
                cfa_offset: offset.checked_sub(cfa_bias),
            });
            let slot_ty = if stack_slot_is_float(pcode, ssa, liveness, &float_values, offset, size)
            {
                float_type(size)
            } else {
                uint_type(size)
            };
            let id = tables.alloc_binding(
                name.clone(),
                slot_ty,
                storage,
                Some(NirBindingOrigin::StackOffset(offset)),
                None,
                Vec::new(),
            );
            if let Some(&param_id) = mutated_stack_param_inits.get(&(offset, size)) {
                let param_name = tables.binding_name(param_id).to_string();
                tables.entry_inits.push(PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    rhs: PreHirExpr::Var(param_name),
                    origin: StmtOrigin::NONE,
                });
            }
            tables.stack_slot_bindings.insert((offset, size), id);
            tables
                .stack_offset_lookup
                .entry(offset)
                .or_insert((size, id));
        }

        tables
    }

    fn intern_storage(&mut self, storage: FlatStorage) -> StorageId {
        if let Some(&id) = self.storage_lookup.get(&storage) {
            return id;
        }
        let id = StorageId(self.storages.len() as u32);
        self.storages.push(FlatStorageEntry {
            id,
            storage: storage.clone(),
        });
        self.storage_lookup.insert(storage, id);
        id
    }

    fn alloc_binding(
        &mut self,
        name: String,
        ty: NirType,
        storage: StorageId,
        origin: Option<NirBindingOrigin>,
        register_origin: Option<(u64, u32)>,
        instruction_addresses: Vec<u64>,
    ) -> BindingId {
        let id = BindingId(self.bindings.len() as u32);
        self.bindings.push(FlatBinding {
            id,
            name,
            ty,
            surface_type_name: None,
            storage,
            origin,
            initializer: None,
            register_origin,
            instruction_addresses,
        });
        id
    }

    pub(super) fn alloc_temp(&mut self, size: u32, ty: NirType) -> BindingId {
        let size = size.max(1);
        let storage = self.intern_storage(FlatStorage::Temp { size });
        let idx = self.next_temp_index;
        self.next_temp_index += 1;
        self.alloc_binding(
            format!("t_{idx}"),
            ty,
            storage,
            Some(NirBindingOrigin::Temp),
            None,
            Vec::new(),
        )
    }

    pub(super) fn lookup_whole_op_output(&self, site: SsaOpSite) -> Option<&WholeOutput> {
        self.whole_op_outputs.get(&site)
    }

    pub(super) fn binding_for_value(&self, id: SsaValueId) -> Option<BindingId> {
        self.ssa_value_binding.get(id.0 as usize).copied().flatten()
    }

    pub(super) fn binding_name(&self, id: BindingId) -> &str {
        &self.bindings[id.0 as usize].name
    }

    pub(super) fn binding_type(&self, id: BindingId) -> &NirType {
        &self.bindings[id.0 as usize].ty
    }

    pub(super) fn value_is_float(&self, id: SsaValueId) -> bool {
        self.binding_for_value(id)
            .is_some_and(|bid| matches!(self.binding_type(bid), NirType::Float { .. }))
    }

    pub(super) fn value_is_bool(&self, id: SsaValueId) -> bool {
        self.binding_for_value(id)
            .is_some_and(|bid| matches!(self.binding_type(bid), NirType::Bool))
    }

    pub(super) fn stack_slot_binding(&self, offset: i64, size: u32) -> Option<BindingId> {
        self.stack_slot_bindings.get(&(offset, size)).copied()
    }

    pub(super) fn mutated_entry_stack_param_for(
        &self,
        offset: i64,
        size: u32,
    ) -> Option<(i64, u32, BindingId)> {
        let access_end = i128::from(offset) + i128::from(size);
        self.mutated_entry_stack_params
            .iter()
            .filter_map(|(&(s_off, s_sz), &bid)| {
                let s_end = i128::from(s_off) + i128::from(s_sz);
                (s_sz <= 8
                    && s_sz >= size
                    && i128::from(s_off) <= i128::from(offset)
                    && access_end <= s_end)
                    .then_some((s_off, s_sz, bid))
            })
            .min_by_key(|&(_, s_sz, _)| s_sz)
    }

    pub(super) fn containing_stack_slot(
        &self,
        offset: i64,
        size: u32,
    ) -> Option<(i64, u32, BindingId)> {
        let access_end = i128::from(offset) + i128::from(size);
        self.stack_slot_bindings
            .iter()
            .filter_map(|(&(s_off, s_sz), &bid)| {
                let s_end = i128::from(s_off) + i128::from(s_sz);
                (s_sz <= 8
                    && s_sz >= size
                    && i128::from(s_off) <= i128::from(offset)
                    && access_end <= s_end)
                    .then_some((s_off, s_sz, bid))
            })
            .min_by_key(|&(_, s_sz, _)| s_sz)
    }

    pub(super) fn stack_slot_by_offset(&self, offset: i64) -> Option<BindingId> {
        self.stack_offset_lookup.get(&offset).map(|&(_, id)| id)
    }

    pub(super) fn param_binding_for_slot(&self, slot_idx: usize) -> Option<BindingId> {
        self.param_ids.iter().copied().find(|&bid| {
            self.bindings
                .get(bid.0 as usize)
                .is_some_and(|b| b.origin == Some(NirBindingOrigin::ParamIndex(slot_idx)))
        })
    }
}
