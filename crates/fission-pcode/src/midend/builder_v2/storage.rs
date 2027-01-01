//! Deterministic storage/binding tables, universal ABI parameter discovery
//! (register and stack arguments, LE and BE), and stack-slot recovery.

use std::collections::{BTreeMap, BTreeSet};

use fission_cspec::RegisterNamer;
use fission_midend_core::AbiRegisterNames;
use fission_midend_core::ir::{
    BindingId, MlilPreviewOptions, NirBindingOrigin, NirScalarSsa, NirType, PreviewTypeContext,
    SsaStorageKey, SsaValueDefinition, SsaValueId, StmtOrigin,
};
use fission_midend_prehir::{
    FlatAbiContract, FlatBinding, FlatStorage, FlatStorageEntry, PreHirBinaryOp, PreHirExpr,
    PreHirLValue, PreHirStmt, StorageId,
};
use fission_midend_ssa::call_effects::active_register_space;
use fission_pcode_ir::space::is_register_space_id;
use fission_pcode_ir::{PcodeFunction, PcodeOpcode, Varnode};

use super::liveness::LiveSlice;

/// Unsigned integer [`NirType`] for `bytes` byte width (`1..=16`).
pub(super) fn uint_type(bytes: u32) -> NirType {
    match bytes {
        1..=16 => NirType::Int {
            bits: bytes * 8,
            signed: false,
        },
        _ => NirType::Unknown,
    }
}

/// Signed integer [`NirType`] for `bytes` byte width (`1..=16`).
pub(super) fn sint_type(bytes: u32) -> NirType {
    match bytes {
        1..=16 => NirType::Int {
            bits: bytes * 8,
            signed: true,
        },
        _ => NirType::Unknown,
    }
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

pub(super) fn build_abi_contract(
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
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
    if let Some(ret_off) = options.cspec_return_offset.or(register_namer.return_offset) {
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
        suppress_entry_register_params: false,
        variadic_fixed_arity: None,
        debug_cfa_stack_offset_bias: None,
    }
}

/// Names mapped to fixed constant values from `.pspec` `<context_data><tracked_set>`.
pub(super) struct ControlRegs {
    pc_ranges: Vec<(u64, u32)>,
    hidden_ranges: Vec<(u64, u32)>,
    tracked_constants: Vec<(u64, u32, u64)>,
}

impl ControlRegs {
    pub(super) fn from_options(options: &MlilPreviewOptions) -> Self {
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
            pc_ranges,
            hidden_ranges,
            tracked_constants,
        }
    }

    pub(super) fn tracked_constant_for(&self, vn: &Varnode) -> Option<u64> {
        if vn.is_constant || !is_register_space_id(vn.space_id) {
            return None;
        }
        self.tracked_constants
            .iter()
            .find(|&&(off, sz, _)| off == vn.offset && sz == vn.size)
            .map(|&(_, _, val)| val)
    }

    pub(super) fn is_tracked_constant_storage(&self, storage: SsaStorageKey) -> bool {
        is_register_space_id(storage.space_id)
            && self
                .tracked_constants
                .iter()
                .any(|&(off, sz, _)| off == storage.offset && sz == storage.size)
    }

    pub(super) fn is_control_varnode(&self, vn: &Varnode, register_namer: &RegisterNamer) -> bool {
        if vn.is_constant || !is_register_space_id(vn.space_id) {
            return false;
        }
        let end = vn.offset.saturating_add(u64::from(vn.size.max(1)));
        let overlaps = |ranges: &[(u64, u32)]| {
            ranges.iter().any(|&(off, sz)| {
                let rend = off.saturating_add(u64::from(sz.max(1)));
                vn.offset < rend && off < end
            })
        };
        overlaps(&self.pc_ranges)
            || overlaps(&self.hidden_ranges)
            || self.tracked_constant_for(vn).is_some()
            || register_namer.is_stack_pointer_varnode(vn)
            || register_namer.is_return_target_register(vn)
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

/// Owned storage, binding, parameter, and stack-slot tables for one function.
pub(super) struct V2Tables {
    pub storages: Vec<FlatStorageEntry>,
    storage_lookup: BTreeMap<FlatStorage, StorageId>,
    pub bindings: Vec<FlatBinding>,
    ssa_value_binding: Vec<Option<BindingId>>,
    pub param_ids: Vec<BindingId>,
    pub stack_slot_bindings: BTreeMap<(i64, u32), BindingId>,
    pub stack_offset_lookup: BTreeMap<i64, (u32, BindingId)>,
    pub entry_inits: Vec<PreHirStmt>,
    next_temp_index: u32,
}

impl V2Tables {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn build(
        pcode: &PcodeFunction,
        ssa: &NirScalarSsa,
        liveness: &LiveSlice,
        options: &MlilPreviewOptions,
        type_context: Option<&PreviewTypeContext>,
        register_namer: &RegisterNamer,
        control: &ControlRegs,
        min_reg_param_arity: usize,
    ) -> Self {
        let mut tables = Self {
            storages: Vec::new(),
            storage_lookup: BTreeMap::new(),
            bindings: Vec::new(),
            ssa_value_binding: vec![None; ssa.values.len()],
            param_ids: Vec::new(),
            stack_slot_bindings: BTreeMap::new(),
            stack_offset_lookup: BTreeMap::new(),
            entry_inits: Vec::new(),
            next_temp_index: 0,
        };

        let reachable: BTreeSet<usize> = (0..pcode.blocks.len()).collect();
        let active_reg_space = active_register_space(pcode, &reachable);
        let word = options.pointer_size.max(1);
        let int_param_offsets: &[u64] = options
            .cspec_param_offsets
            .as_deref()
            .unwrap_or(&register_namer.int_param_offsets);
        let mut used_names = BTreeSet::<String>::new();

        // Discover register parameter slots solely from demand-live `Input` values.
        let mut max_param_slot: Option<usize> = None;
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
                    max_param_slot = Some(max_param_slot.map_or(slot_idx, |m| m.max(slot_idx)));
                    break;
                }
            }
        }
        // Respect debug/type-context fixed arity hint only when it stays within modeled slots.
        if let Some(hints) = type_context.and_then(|ctx| ctx.function_hints.as_ref()) {
            let hint_count = hints.param_names.len().max(hints.param_type_names.len());
            if hint_count > 0 && hint_count <= int_param_offsets.len() {
                let hint_max = hint_count - 1;
                max_param_slot = Some(max_param_slot.map_or(hint_max, |m| m.max(hint_max)));
            }
        }
        // Keep formal bindings for pass-through tail-call argument slots.
        if min_reg_param_arity > 0 {
            let capped = min_reg_param_arity.min(int_param_offsets.len());
            if capped > 0 {
                let tail_max = capped - 1;
                max_param_slot = Some(max_param_slot.map_or(tail_max, |m| m.max(tail_max)));
            }
        }

        let mut reg_param_bindings: Vec<(usize, u64, u32, BindingId)> = Vec::new();
        if let Some(max_slot) = max_param_slot {
            for (slot_idx, &param_off) in int_param_offsets.iter().enumerate().take(max_slot + 1) {
                let param_width = register_width_at(param_off, options);
                let storage = tables.intern_storage(FlatStorage::Register {
                    space_id: active_reg_space,
                    offset: param_off,
                    size: param_width,
                });
                let param_name = format!("param_{}", slot_idx + 1);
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
                reg_param_bindings.push((slot_idx, param_off, param_width, id));
            }
        }

        // Allocate bindings only for demand-live, non-control SSA values.
        for value in &ssa.values {
            if !liveness.live_values.contains(&value.id)
                || control.is_control_storage(value.storage, register_namer)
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

            // Preserve canonical SLA names for non-parameter register `Input`
            // bindings (e.g. `xer_so`, `fs_offset`) so machine-state verifiers
            // bind them to the entry register instead of failing as undeclared.
            let name = if value.definition == SsaValueDefinition::Input
                && is_reg
                && containing_param.is_none()
                && let Some(hw) = register_namer
                    .hw_name_at(value.storage.offset, value.storage.size)
                    .map(|n| n.to_ascii_lowercase())
                && !hw.is_empty()
                && hw.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !hw.starts_with(|c: char| c.is_ascii_digit())
                && used_names.insert(hw.clone())
            {
                hw
            } else {
                let fallback = format!("v_{}", value.id.0);
                used_names.insert(fallback.clone());
                fallback
            };

            let id = tables.alloc_binding(
                name,
                uint_type(value.storage.size),
                storage,
                Some(NirBindingOrigin::Temp),
                register_origin,
                instr_addrs,
            );
            tables.ssa_value_binding[value.id.0 as usize] = Some(id);

            // If this Input value is a sub-piece of a formal parameter register,
            // extract it at entry honoring target endianness.
            if let Some(&(_, param_off, param_width, param_id)) = containing_param {
                let byte_off = value.storage.offset - param_off;
                let shift_bytes = if options.is_big_endian {
                    u64::from(param_width)
                        .saturating_sub(byte_off)
                        .saturating_sub(u64::from(value.storage.size))
                } else {
                    byte_off
                };
                let param_ty = uint_type(param_width);
                let param_expr = PreHirExpr::Var(tables.binding_name(param_id).to_string());
                let shifted = if shift_bytes > 0 {
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shr,
                        lhs: Box::new(param_expr),
                        rhs: Box::new(PreHirExpr::Const(
                            (shift_bytes * 8) as i64,
                            param_ty.clone(),
                        )),
                        ty: param_ty,
                    }
                } else {
                    param_expr
                };
                let rhs = if value.storage.size < param_width {
                    PreHirExpr::Cast {
                        ty: uint_type(value.storage.size),
                        expr: Box::new(shifted),
                    }
                } else {
                    shifted
                };
                tables.entry_inits.push(PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(tables.binding_name(id).to_string()),
                    rhs,
                    origin: StmtOrigin::NONE,
                });
            }
        }

        // Discover exact stack slots solely from live stack ops and escaped addresses.
        let stack_arg_base = stack_arg_base(options);
        let mut stack_param_slots = BTreeSet::<(i64, u32)>::new();
        let mut stack_local_slots = BTreeSet::<(i64, u32)>::new();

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
            let is_entry_read = op.opcode == PcodeOpcode::Load
                && ssa
                    .memory_operation_inputs
                    .get(&site)
                    .is_some_and(|pieces| {
                        pieces.iter().all(|piece| {
                            ssa.memory_value(piece.value)
                                .is_some_and(|v| v.definition == SsaValueDefinition::Input)
                        })
                    });
            if offset >= stack_arg_base && is_entry_read {
                stack_param_slots.insert((offset, size));
            } else {
                stack_local_slots.insert((offset, size));
            }
        }

        for &offset in &liveness.escaped_stack_offsets {
            if offset != 0
                && offset < stack_arg_base
                && !stack_local_slots.iter().any(|&(o, _)| o == offset)
            {
                stack_local_slots.insert((offset, word));
            }
        }

        // Remove any slot that was classified as both param and local from locals.
        for slot in &stack_param_slots {
            stack_local_slots.remove(slot);
        }

        let reg_param_count = tables.param_ids.len();
        for (idx, (offset, size)) in stack_param_slots.into_iter().enumerate() {
            let storage = tables.intern_storage(FlatStorage::Stack {
                offset,
                size,
                cfa_offset: Some(offset),
            });
            let param_name = format!("param_{}", reg_param_count + idx + 1);
            used_names.insert(param_name.clone());
            let id = tables.alloc_binding(
                param_name,
                uint_type(size),
                storage,
                Some(NirBindingOrigin::ParamIndex(reg_param_count + idx)),
                None,
                Vec::new(),
            );
            tables.param_ids.push(id);
            tables.stack_slot_bindings.insert((offset, size), id);
            tables
                .stack_offset_lookup
                .entry(offset)
                .or_insert((size, id));
        }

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
                cfa_offset: Some(offset),
            });
            let id = tables.alloc_binding(
                name,
                uint_type(size),
                storage,
                Some(NirBindingOrigin::StackOffset(offset)),
                None,
                Vec::new(),
            );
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

    pub(super) fn binding_for_value(&self, id: SsaValueId) -> Option<BindingId> {
        self.ssa_value_binding.get(id.0 as usize).copied().flatten()
    }

    pub(super) fn binding_name(&self, id: BindingId) -> &str {
        &self.bindings[id.0 as usize].name
    }

    pub(super) fn binding_type(&self, id: BindingId) -> &NirType {
        &self.bindings[id.0 as usize].ty
    }

    pub(super) fn stack_slot_binding(&self, offset: i64, size: u32) -> Option<BindingId> {
        self.stack_slot_bindings.get(&(offset, size)).copied()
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
