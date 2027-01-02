//! Universal SSA-driven jump-table and constant-target `BranchInd` recovery
//! for `builder_v2`.
//!
//! Strictly ISA-agnostic (ADR 0009): inspects only P-code opcodes, scalar SSA
//! definitions, `PcodeSpaceNumbering`, `fission-cspec` control register roles,
//! `MlilPreviewOptions::is_big_endian`, and `LoadedBinary::view_bytes_exact`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fission_cspec::RegisterNamer;
use fission_loader::loader::LoadedBinary;
use fission_midend_core::ir::{
    MlilPreviewOptions, NirScalarSsa, SsaOpSite, SsaUseSite, SsaValueDefinition, SsaValueId,
};
use fission_pcode_ir::space::PcodeSpaceNumbering;
use fission_pcode_ir::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

use super::cfg_split::{SplitCfg, SplitTermTarget};
use super::liveness::{eval_const_varnode, is_ram_mem_op, mask_to_bytes, sign_extend_bytes};
use super::storage::ControlRegs;

const MAX_WALK_DEPTH: usize = 16;
const MAX_SWITCH_CASES: u64 = 512;

/// Recovered closed switch table for one `BranchInd` block.
#[derive(Debug, Clone)]
pub(super) struct RecoveredSwitch {
    pub selector_value: SsaValueId,
    pub cases: Vec<(Vec<i64>, usize)>,
    pub default: Option<usize>,
}

/// Resolution of a block terminating in `BranchInd`.
#[derive(Debug, Clone)]
pub(super) enum ResolvedBranchInd {
    Jump(usize),
    TailCall { addr: u64 },
    Switch(RecoveredSwitch),
}

#[derive(Debug, Clone, Copy)]
enum UnsignedCmp {
    Lt(SsaValueId, u64),
    Le(SsaValueId, u64),
    Gt(SsaValueId, u64),
    Ge(SsaValueId, u64),
    Eq(SsaValueId, u64),
    Ne(SsaValueId, u64),
}

impl UnsignedCmp {
    fn negate(self) -> Self {
        match self {
            Self::Lt(v, k) => Self::Ge(v, k),
            Self::Le(v, k) => Self::Gt(v, k),
            Self::Gt(v, k) => Self::Le(v, k),
            Self::Ge(v, k) => Self::Lt(v, k),
            Self::Eq(v, k) => Self::Ne(v, k),
            Self::Ne(v, k) => Self::Eq(v, k),
        }
    }
}

struct LoadChain {
    load_site: SsaOpSite,
    entry_size: u32,
    ptr_idx: usize,
    relative_base: Option<u64>,
    entry_scale: u64,
    sign_extend_entry: bool,
}

struct TablePointer {
    table_base: u64,
    index_val: SsaValueId,
    stride: u64,
}

fn single_input_value(ssa: &NirScalarSsa, site: SsaOpSite, input_idx: usize) -> Option<SsaValueId> {
    let use_site = SsaUseSite {
        block: site.block,
        op: site.op,
        input: input_idx as u32,
    };
    let pieces = ssa.operation_inputs.get(&use_site)?;
    if pieces.len() == 1 {
        return Some(pieces[0].value);
    }
    if pieces.is_empty() {
        return None;
    }
    // Wide registers split by an earlier sub-register write (e.g. `ecx` before
    // `IntZExt rcx <- ecx`) still share one defining operation across all lanes.
    let first_def = ssa.value(pieces[0].value)?.definition;
    if matches!(first_def, SsaValueDefinition::Operation(_))
        && pieces.iter().all(|p| {
            ssa.value(p.value)
                .is_some_and(|v| v.definition == first_def)
        })
    {
        return Some(pieces[0].value);
    }
    None
}

fn op_at(pcode: &PcodeFunction, site: SsaOpSite) -> Option<&PcodeOp> {
    pcode
        .blocks
        .get(site.block as usize)?
        .ops
        .get(site.op as usize)
}

fn eval_u64_input(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    site: SsaOpSite,
    input_idx: usize,
    vn: &Varnode,
) -> Option<u64> {
    let raw = eval_const_varnode(pcode, ssa, site, input_idx, vn, 0, &mut BTreeSet::new())?;
    Some(mask_to_bytes(raw as u64, vn.size))
}

fn eval_i64_input(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    site: SsaOpSite,
    input_idx: usize,
    vn: &Varnode,
) -> Option<i64> {
    eval_const_varnode(pcode, ssa, site, input_idx, vn, 0, &mut BTreeSet::new())
}

fn is_alignment_mask(val: u64, size: u32) -> bool {
    size > 0 && (val == mask_to_bytes(!1u64, size) || val == mask_to_bytes(!3u64, size))
}

fn is_low_width_mask(val: u64) -> bool {
    matches!(val, 0xff | 0xffff | 0xffff_ffff)
}

#[derive(Clone, Copy)]
struct SwitchCtx<'a> {
    pcode: &'a PcodeFunction,
    ssa: &'a NirScalarSsa,
    numbering: PcodeSpaceNumbering,
    is_big_endian: bool,
}

impl SwitchCtx<'_> {
    fn input_val(self, site: SsaOpSite, input_idx: usize) -> Option<SsaValueId> {
        single_zero_extended_input(
            self.pcode,
            self.ssa,
            self.numbering,
            self.is_big_endian,
            site,
            input_idx,
        )
    }
}

fn single_zero_extended_input(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    numbering: PcodeSpaceNumbering,
    is_big_endian: bool,
    site: SsaOpSite,
    input_idx: usize,
) -> Option<SsaValueId> {
    if let Some(val) = single_input_value(ssa, site, input_idx) {
        return Some(val);
    }
    let use_site = SsaUseSite {
        block: site.block,
        op: site.op,
        input: input_idx as u32,
    };
    let pieces = ssa.operation_inputs.get(&use_site)?;
    if pieces.len() < 2 {
        return None;
    }
    let first_space = ssa.value(pieces[0].value)?.storage.space_id;
    let mut ordered: Vec<(u32, u32, SsaValueId)> = Vec::with_capacity(pieces.len());
    for p in pieces {
        let val = ssa.value(p.value)?;
        if val.storage.space_id != first_space || val.storage.size == 0 {
            return None;
        }
        ordered.push((p.byte_offset, val.storage.size, p.value));
    }
    ordered.sort_by_key(|&(off, _, _)| off);
    let mut cursor = ordered[0].0;
    for &(off, sz, _) in &ordered {
        if off != cursor {
            return None;
        }
        cursor = cursor.checked_add(sz)?;
    }
    let (low, upper) = if is_big_endian {
        let (last, rest) = ordered.split_last()?;
        (last.2, rest)
    } else {
        let (first, rest) = ordered.split_first()?;
        (first.2, rest)
    };
    upper
        .iter()
        .all(|&(_, _, vid)| {
            super::returns::value_is_provably_zero(
                pcode,
                ssa,
                numbering,
                vid,
                is_big_endian,
                0,
                &mut BTreeSet::new(),
            )
        })
        .then_some(low)
}

fn is_pure_widening_of(ctx: SwitchCtx<'_>, from: SsaValueId, target: SsaValueId) -> bool {
    let mut cur = from;
    let mut visiting = BTreeSet::new();
    for _ in 0..MAX_WALK_DEPTH {
        if cur == target {
            return true;
        }
        if !visiting.insert(cur) {
            return false;
        }
        let Some(SsaValueDefinition::Operation(def_site)) =
            ctx.ssa.value(cur).map(|v| v.definition)
        else {
            return false;
        };
        let Some(op) = op_at(ctx.pcode, def_site) else {
            return false;
        };
        if !matches!(
            op.opcode,
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
        ) {
            return false;
        }
        let Some(next) = ctx.input_val(def_site, 0) else {
            return false;
        };
        cur = next;
    }
    false
}

fn peel_to_load(ctx: SwitchCtx<'_>, start_val: SsaValueId) -> Option<LoadChain> {
    let mut cur = start_val;
    let mut relative_base: Option<u64> = None;
    let mut entry_scale: u64 = 1;
    let mut sign_extend_entry = false;
    let mut seen_ext = false;
    let mut visiting = BTreeSet::new();

    for _ in 0..MAX_WALK_DEPTH {
        if !visiting.insert(cur) {
            return None;
        }
        let SsaValueDefinition::Operation(def_site) = ctx.ssa.value(cur)?.definition else {
            return None;
        };
        let op = op_at(ctx.pcode, def_site)?;
        match op.opcode {
            PcodeOpcode::Load if is_ram_mem_op(ctx.numbering, op) => {
                let entry_size = op.output.as_ref()?.size;
                if !matches!(entry_size, 1 | 2 | 4 | 8) {
                    return None;
                }
                let ptr_idx = if op.inputs.len() >= 2 { 1 } else { 0 };
                return Some(LoadChain {
                    load_site: def_site,
                    entry_size,
                    ptr_idx,
                    relative_base,
                    entry_scale,
                    sign_extend_entry,
                });
            }
            PcodeOpcode::Copy | PcodeOpcode::Cast => {
                cur = ctx.input_val(def_site, 0)?;
            }
            PcodeOpcode::IntZExt => {
                if !seen_ext {
                    sign_extend_entry = false;
                    seen_ext = true;
                }
                cur = ctx.input_val(def_site, 0)?;
            }
            PcodeOpcode::IntSExt => {
                if !seen_ext {
                    sign_extend_entry = true;
                    seen_ext = true;
                }
                cur = ctx.input_val(def_site, 0)?;
            }
            PcodeOpcode::IntOr => {
                let idx = op.identity_copy_input()?;
                cur = ctx.input_val(def_site, idx)?;
            }
            PcodeOpcode::IntAnd if op.inputs.len() >= 2 => {
                let c0 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 0, &op.inputs[0]);
                let c1 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
                if c1.is_some_and(|m| is_alignment_mask(m, op.inputs[1].size)) {
                    cur = ctx.input_val(def_site, 0)?;
                } else if c0.is_some_and(|m| is_alignment_mask(m, op.inputs[0].size)) {
                    cur = ctx.input_val(def_site, 1)?;
                } else {
                    return None;
                }
            }
            PcodeOpcode::IntAdd if op.inputs.len() >= 2 => {
                let out_size = op.output.as_ref()?.size;
                let c0 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 0, &op.inputs[0]);
                let c1 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
                if let Some(c) = c0 {
                    relative_base = Some(mask_to_bytes(
                        relative_base.unwrap_or(0).wrapping_add(c),
                        out_size,
                    ));
                    cur = ctx.input_val(def_site, 1)?;
                } else if let Some(c) = c1 {
                    relative_base = Some(mask_to_bytes(
                        relative_base.unwrap_or(0).wrapping_add(c),
                        out_size,
                    ));
                    cur = ctx.input_val(def_site, 0)?;
                } else {
                    return None;
                }
            }
            PcodeOpcode::IntMult if op.inputs.len() >= 2 => {
                let c0 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 0, &op.inputs[0]);
                let c1 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
                if let Some(c) = c1.filter(|&c| matches!(c, 1 | 2 | 4 | 8 | 16)) {
                    entry_scale = entry_scale.checked_mul(c)?;
                    cur = ctx.input_val(def_site, 0)?;
                } else if let Some(c) = c0.filter(|&c| matches!(c, 1 | 2 | 4 | 8 | 16)) {
                    entry_scale = entry_scale.checked_mul(c)?;
                    cur = ctx.input_val(def_site, 1)?;
                } else {
                    return None;
                }
            }
            PcodeOpcode::IntLeft if op.inputs.len() >= 2 => {
                let k = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1])?;
                if k > 4 {
                    return None;
                }
                entry_scale = entry_scale.checked_mul(1u64 << k)?;
                cur = ctx.input_val(def_site, 0)?;
            }
            _ => return None,
        }
    }
    None
}

fn unwrap_index_value(ctx: SwitchCtx<'_>, start_val: SsaValueId) -> SsaValueId {
    let mut cur = start_val;
    let mut visiting = BTreeSet::new();
    for _ in 0..MAX_WALK_DEPTH {
        if !visiting.insert(cur) {
            break;
        }
        let Some(SsaValueDefinition::Operation(def_site)) =
            ctx.ssa.value(cur).map(|v| v.definition)
        else {
            break;
        };
        let Some(op) = op_at(ctx.pcode, def_site) else {
            break;
        };
        let next = match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                ctx.input_val(def_site, 0)
            }
            PcodeOpcode::IntOr => op
                .identity_copy_input()
                .and_then(|idx| ctx.input_val(def_site, idx)),
            PcodeOpcode::IntRight if op.inputs.len() >= 2 => {
                let sh = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
                if sh == Some(0) {
                    ctx.input_val(def_site, 0)
                } else {
                    None
                }
            }
            PcodeOpcode::SubPiece if op.inputs.len() >= 2 => {
                let drop_bytes = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
                if drop_bytes == Some(0) {
                    ctx.input_val(def_site, 0)
                } else {
                    None
                }
            }
            PcodeOpcode::IntAnd if op.inputs.len() >= 2 => {
                let c0 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 0, &op.inputs[0]);
                let c1 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
                if c1.is_some_and(is_low_width_mask) {
                    ctx.input_val(def_site, 0)
                } else if c0.is_some_and(is_low_width_mask) {
                    ctx.input_val(def_site, 1)
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(n) = next {
            cur = n;
        } else {
            break;
        }
    }
    cur
}

fn decompose_table_ptr(
    ctx: SwitchCtx<'_>,
    val_id: SsaValueId,
    depth: usize,
    visiting: &mut BTreeSet<SsaValueId>,
) -> Option<(u64, SsaValueId, u64)> {
    if depth >= MAX_WALK_DEPTH || !visiting.insert(val_id) {
        return None;
    }
    let res = (|| {
        let SsaValueDefinition::Operation(def_site) = ctx.ssa.value(val_id)?.definition else {
            return None;
        };
        let op = op_at(ctx.pcode, def_site)?;
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                let inner = ctx.input_val(def_site, 0)?;
                decompose_table_ptr(ctx, inner, depth + 1, visiting)
            }
            PcodeOpcode::IntOr => {
                let idx = op.identity_copy_input()?;
                let inner = ctx.input_val(def_site, idx)?;
                decompose_table_ptr(ctx, inner, depth + 1, visiting)
            }
            PcodeOpcode::IntAdd if op.inputs.len() >= 2 => {
                let c0 = eval_i64_input(ctx.pcode, ctx.ssa, def_site, 0, &op.inputs[0]);
                let c1 = eval_i64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
                if let Some(c) = c0 {
                    let inner = ctx.input_val(def_site, 1)?;
                    let (base, idx, stride) = decompose_table_ptr(ctx, inner, depth + 1, visiting)
                        .unwrap_or((0, inner, 1));
                    Some((base.wrapping_add(c as u64), idx, stride))
                } else if let Some(c) = c1 {
                    let inner = ctx.input_val(def_site, 0)?;
                    let (base, idx, stride) = decompose_table_ptr(ctx, inner, depth + 1, visiting)
                        .unwrap_or((0, inner, 1));
                    Some((base.wrapping_add(c as u64), idx, stride))
                } else {
                    let v0 = ctx.input_val(def_site, 0)?;
                    let v1 = ctx.input_val(def_site, 1)?;
                    let (base0, idx0, stride0) =
                        decompose_table_ptr(ctx, v0, depth + 1, visiting).unwrap_or((0, v0, 1));
                    let (base1, idx1, stride1) =
                        decompose_table_ptr(ctx, v1, depth + 1, visiting).unwrap_or((0, v1, 1));
                    if base0 != 0 && base1 == 0 {
                        Some((base0, idx1, stride1))
                    } else if base1 != 0 && base0 == 0 {
                        Some((base1, idx0, stride0))
                    } else {
                        None
                    }
                }
            }
            PcodeOpcode::IntSub if op.inputs.len() >= 2 => {
                let c1 = eval_i64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1])?;
                let inner = ctx.input_val(def_site, 0)?;
                let (base, idx, stride) =
                    decompose_table_ptr(ctx, inner, depth + 1, visiting).unwrap_or((0, inner, 1));
                Some((base.wrapping_sub(c1 as u64), idx, stride))
            }
            PcodeOpcode::IntMult if op.inputs.len() >= 2 => {
                let c0 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 0, &op.inputs[0]);
                let c1 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
                if let Some(c) = c1.filter(|&c| (1..=16).contains(&c)) {
                    let inner = ctx.input_val(def_site, 0)?;
                    Some((0, inner, c))
                } else if let Some(c) = c0.filter(|&c| (1..=16).contains(&c)) {
                    let inner = ctx.input_val(def_site, 1)?;
                    Some((0, inner, c))
                } else {
                    None
                }
            }
            PcodeOpcode::IntLeft if op.inputs.len() >= 2 => {
                let k = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1])?;
                if k > 4 {
                    return None;
                }
                let inner = ctx.input_val(def_site, 0)?;
                Some((0, inner, 1u64 << k))
            }
            _ => None,
        }
    })();
    visiting.remove(&val_id);
    res
}

fn resolve_table_pointer(
    ctx: SwitchCtx<'_>,
    load_site: SsaOpSite,
    ptr_idx: usize,
    register_namer: &RegisterNamer,
    control: &ControlRegs,
) -> Option<TablePointer> {
    let load_op = op_at(ctx.pcode, load_site)?;
    let ptr_vn = load_op.inputs.get(ptr_idx)?;
    let ptr_val = ctx.input_val(load_site, ptr_idx)?;
    let (raw_base, raw_idx, raw_stride) =
        decompose_table_ptr(ctx, ptr_val, 0, &mut BTreeSet::new())?;
    let table_base = mask_to_bytes(raw_base, ptr_vn.size);
    if table_base == 0 {
        return None;
    }
    let (index_val, stride) = match ctx.ssa.value(raw_idx)?.definition {
        SsaValueDefinition::Operation(def_site) if raw_stride == 1 => {
            if let Some(op) = op_at(ctx.pcode, def_site) {
                if op.opcode == PcodeOpcode::IntMult && op.inputs.len() >= 2 {
                    let c0 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 0, &op.inputs[0]);
                    let c1 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
                    if let Some(c) = c1.filter(|&c| (1..=16).contains(&c)) {
                        (ctx.input_val(def_site, 0)?, c)
                    } else if let Some(c) = c0.filter(|&c| (1..=16).contains(&c)) {
                        (ctx.input_val(def_site, 1)?, c)
                    } else {
                        (raw_idx, raw_stride)
                    }
                } else if op.opcode == PcodeOpcode::IntLeft
                    && op.inputs.len() >= 2
                    && let Some(k) = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1])
                        .filter(|&k| k <= 4)
                {
                    (ctx.input_val(def_site, 0)?, 1u64 << k)
                } else {
                    (raw_idx, raw_stride)
                }
            } else {
                (raw_idx, raw_stride)
            }
        }
        _ => (raw_idx, raw_stride),
    };
    let index_val = unwrap_index_value(ctx, index_val);
    let idx_storage = ctx.ssa.value(index_val)?.storage;
    if control.is_control_storage(idx_storage, register_namer) {
        return None;
    }
    Some(TablePointer {
        table_base,
        index_val,
        stride,
    })
}

fn canonical_selector(ctx: SwitchCtx<'_>, val_id: SsaValueId) -> SsaValueId {
    unwrap_index_value(ctx, val_id)
}

fn is_zero_const(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    site: SsaOpSite,
    idx: usize,
    vn: &Varnode,
) -> bool {
    eval_u64_input(pcode, ssa, site, idx, vn) == Some(0)
}

fn unwrap_int_sub_const(ctx: SwitchCtx<'_>, val_id: SsaValueId) -> Option<(SsaValueId, u64)> {
    let cur = unwrap_index_value(ctx, val_id);
    let SsaValueDefinition::Operation(def_site) = ctx.ssa.value(cur)?.definition else {
        return None;
    };
    let op = op_at(ctx.pcode, def_site)?;
    match op.opcode {
        PcodeOpcode::IntSub if op.inputs.len() >= 2 => {
            let k = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1])?;
            let lhs = ctx.input_val(def_site, 0)?;
            Some((lhs, k))
        }
        PcodeOpcode::IntAdd if op.inputs.len() >= 2 => {
            let c1 = eval_i64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
            let c0 = eval_i64_input(ctx.pcode, ctx.ssa, def_site, 0, &op.inputs[0]);
            if let Some(c) = c1.filter(|&c| c < 0) {
                let k = mask_to_bytes(c.unsigned_abs(), op.inputs[1].size);
                let lhs = ctx.input_val(def_site, 0)?;
                Some((lhs, k))
            } else if let Some(c) = c0.filter(|&c| c < 0) {
                let k = mask_to_bytes(c.unsigned_abs(), op.inputs[0].size);
                let rhs = ctx.input_val(def_site, 1)?;
                Some((rhs, k))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_boolean_producing_value(ctx: SwitchCtx<'_>, val_id: SsaValueId, depth: usize) -> bool {
    if depth >= MAX_WALK_DEPTH {
        return false;
    }
    let Some(SsaValueDefinition::Operation(def_site)) = ctx.ssa.value(val_id).map(|v| v.definition)
    else {
        return false;
    };
    let Some(op) = op_at(ctx.pcode, def_site) else {
        return false;
    };
    match op.opcode {
        PcodeOpcode::IntLess
        | PcodeOpcode::IntLessEqual
        | PcodeOpcode::IntEqual
        | PcodeOpcode::IntNotEqual
        | PcodeOpcode::BoolOr
        | PcodeOpcode::BoolAnd
        | PcodeOpcode::BoolNegate
        | PcodeOpcode::BoolXor => true,
        PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt => ctx
            .input_val(def_site, 0)
            .is_some_and(|inner| is_boolean_producing_value(ctx, inner, depth + 1)),
        _ => false,
    }
}

fn classify_unsigned_cmp(
    ctx: SwitchCtx<'_>,
    val_id: SsaValueId,
    depth: usize,
    visiting: &mut BTreeSet<SsaValueId>,
) -> Option<UnsignedCmp> {
    if depth >= MAX_WALK_DEPTH || !visiting.insert(val_id) {
        return None;
    }
    let res = (|| {
        let SsaValueDefinition::Operation(def_site) = ctx.ssa.value(val_id)?.definition else {
            return None;
        };
        let op = op_at(ctx.pcode, def_site)?;
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt => {
                let inner = ctx.input_val(def_site, 0)?;
                classify_unsigned_cmp(ctx, inner, depth + 1, visiting)
            }
            PcodeOpcode::BoolNegate => {
                let inner = ctx.input_val(def_site, 0)?;
                Some(classify_unsigned_cmp(ctx, inner, depth + 1, visiting)?.negate())
            }
            PcodeOpcode::IntEqual if op.inputs.len() >= 2 => {
                let c0 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 0, &op.inputs[0]);
                let c1 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
                if c1 == Some(0) {
                    let x = ctx.input_val(def_site, 0)?;
                    if let Some((v, k)) = unwrap_int_sub_const(ctx, x) {
                        Some(UnsignedCmp::Eq(v, k))
                    } else if let Some(inner) = classify_unsigned_cmp(ctx, x, depth + 1, visiting) {
                        Some(inner.negate())
                    } else {
                        Some(UnsignedCmp::Eq(x, 0))
                    }
                } else if c0 == Some(0) {
                    let x = ctx.input_val(def_site, 1)?;
                    if let Some((v, k)) = unwrap_int_sub_const(ctx, x) {
                        Some(UnsignedCmp::Eq(v, k))
                    } else if let Some(inner) = classify_unsigned_cmp(ctx, x, depth + 1, visiting) {
                        Some(inner.negate())
                    } else {
                        Some(UnsignedCmp::Eq(x, 0))
                    }
                } else if let Some(k) = c1 {
                    Some(UnsignedCmp::Eq(ctx.input_val(def_site, 0)?, k))
                } else if let Some(k) = c0 {
                    Some(UnsignedCmp::Eq(ctx.input_val(def_site, 1)?, k))
                } else {
                    None
                }
            }
            PcodeOpcode::IntNotEqual if op.inputs.len() >= 2 => {
                let c0 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 0, &op.inputs[0]);
                let c1 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
                if c1 == Some(0) {
                    let x = ctx.input_val(def_site, 0)?;
                    if let Some((v, k)) = unwrap_int_sub_const(ctx, x) {
                        Some(UnsignedCmp::Ne(v, k))
                    } else if let Some(inner) = classify_unsigned_cmp(ctx, x, depth + 1, visiting) {
                        Some(inner)
                    } else {
                        Some(UnsignedCmp::Ne(x, 0))
                    }
                } else if c0 == Some(0) {
                    let x = ctx.input_val(def_site, 1)?;
                    if let Some((v, k)) = unwrap_int_sub_const(ctx, x) {
                        Some(UnsignedCmp::Ne(v, k))
                    } else if let Some(inner) = classify_unsigned_cmp(ctx, x, depth + 1, visiting) {
                        Some(inner)
                    } else {
                        Some(UnsignedCmp::Ne(x, 0))
                    }
                } else if let Some(k) = c1 {
                    Some(UnsignedCmp::Ne(ctx.input_val(def_site, 0)?, k))
                } else if let Some(k) = c0 {
                    Some(UnsignedCmp::Ne(ctx.input_val(def_site, 1)?, k))
                } else {
                    None
                }
            }
            PcodeOpcode::IntLess if op.inputs.len() >= 2 => {
                let c0 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 0, &op.inputs[0]);
                let c1 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
                if let Some(k) = c1 {
                    Some(UnsignedCmp::Lt(ctx.input_val(def_site, 0)?, k))
                } else if let Some(k) = c0 {
                    Some(UnsignedCmp::Gt(ctx.input_val(def_site, 1)?, k))
                } else {
                    None
                }
            }
            PcodeOpcode::IntLessEqual if op.inputs.len() >= 2 => {
                let c0 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 0, &op.inputs[0]);
                let c1 = eval_u64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
                if let Some(k) = c1 {
                    Some(UnsignedCmp::Le(ctx.input_val(def_site, 0)?, k))
                } else if let Some(k) = c0 {
                    Some(UnsignedCmp::Ge(ctx.input_val(def_site, 1)?, k))
                } else {
                    None
                }
            }
            _ => None,
        }
    })();
    visiting.remove(&val_id);
    res
}

fn match_lt_or_eq(ctx: SwitchCtx<'_>, a: UnsignedCmp, b: UnsignedCmp) -> Option<(SsaValueId, u64)> {
    let pair = match (a, b) {
        (UnsignedCmp::Lt(v1, k1), UnsignedCmp::Eq(v2, k2))
        | (UnsignedCmp::Eq(v2, k2), UnsignedCmp::Lt(v1, k1)) => Some((v1, k1, v2, k2)),
        _ => None,
    }?;
    let (v1, k1, v2, k2) = pair;
    if k1 == k2 && canonical_selector(ctx, v1) == canonical_selector(ctx, v2) {
        Some((v1, k1))
    } else {
        None
    }
}

fn extract_upper_bound(
    ctx: SwitchCtx<'_>,
    val_id: SsaValueId,
    mut want_true: bool,
    depth: usize,
    visiting: &mut BTreeSet<SsaValueId>,
) -> Option<(SsaValueId, u64)> {
    let mut cur = val_id;
    for step in 0..MAX_WALK_DEPTH {
        if depth + step >= MAX_WALK_DEPTH || !visiting.insert(cur) {
            return None;
        }
        let Some(SsaValueDefinition::Operation(def_site)) =
            ctx.ssa.value(cur).map(|v| v.definition)
        else {
            visiting.remove(&cur);
            return None;
        };
        let Some(op) = op_at(ctx.pcode, def_site) else {
            visiting.remove(&cur);
            return None;
        };
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt => {
                let Some(inner) = ctx.input_val(def_site, 0) else {
                    visiting.remove(&cur);
                    return None;
                };
                cur = inner;
                continue;
            }
            PcodeOpcode::BoolNegate => {
                let Some(inner) = ctx.input_val(def_site, 0) else {
                    visiting.remove(&cur);
                    return None;
                };
                want_true = !want_true;
                cur = inner;
                continue;
            }
            PcodeOpcode::IntEqual if op.inputs.len() >= 2 => {
                let zero_rhs = is_zero_const(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
                let zero_lhs = is_zero_const(ctx.pcode, ctx.ssa, def_site, 0, &op.inputs[0]);
                if (zero_rhs || zero_lhs)
                    && let Some(inner) = ctx.input_val(def_site, if zero_rhs { 0 } else { 1 })
                    && is_boolean_producing_value(ctx, inner, 0)
                {
                    want_true = !want_true;
                    cur = inner;
                    continue;
                }
            }
            PcodeOpcode::IntNotEqual if op.inputs.len() >= 2 => {
                let zero_rhs = is_zero_const(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
                let zero_lhs = is_zero_const(ctx.pcode, ctx.ssa, def_site, 0, &op.inputs[0]);
                if (zero_rhs || zero_lhs)
                    && let Some(inner) = ctx.input_val(def_site, if zero_rhs { 0 } else { 1 })
                    && is_boolean_producing_value(ctx, inner, 0)
                {
                    cur = inner;
                    continue;
                }
            }
            PcodeOpcode::BoolOr if op.inputs.len() >= 2 && want_true => {
                let (Some(a), Some(b)) = (ctx.input_val(def_site, 0), ctx.input_val(def_site, 1))
                else {
                    visiting.remove(&cur);
                    return None;
                };
                let ca = classify_unsigned_cmp(ctx, a, 0, &mut BTreeSet::new());
                let cb = classify_unsigned_cmp(ctx, b, 0, &mut BTreeSet::new());
                let out = ca.zip(cb).and_then(|(ca, cb)| match_lt_or_eq(ctx, ca, cb));
                visiting.remove(&cur);
                return out;
            }
            PcodeOpcode::BoolAnd if op.inputs.len() >= 2 => {
                let (Some(a), Some(b)) = (ctx.input_val(def_site, 0), ctx.input_val(def_site, 1))
                else {
                    visiting.remove(&cur);
                    return None;
                };
                let out = if !want_true {
                    let ca = classify_unsigned_cmp(ctx, a, 0, &mut BTreeSet::new())
                        .map(UnsignedCmp::negate);
                    let cb = classify_unsigned_cmp(ctx, b, 0, &mut BTreeSet::new())
                        .map(UnsignedCmp::negate);
                    ca.zip(cb).and_then(|(ca, cb)| match_lt_or_eq(ctx, ca, cb))
                } else {
                    extract_upper_bound(ctx, a, true, depth + step + 1, visiting)
                        .or_else(|| extract_upper_bound(ctx, b, true, depth + step + 1, visiting))
                };
                visiting.remove(&cur);
                return out;
            }
            _ => {}
        }

        let cmp = classify_unsigned_cmp(ctx, cur, 0, &mut BTreeSet::new())
            .map(|c| if want_true { c } else { c.negate() });
        visiting.remove(&cur);
        return match cmp {
            Some(UnsignedCmp::Le(v, k)) => Some((v, k)),
            Some(UnsignedCmp::Lt(v, k)) if k > 0 => Some((v, k - 1)),
            _ => None,
        };
    }
    None
}

fn detect_index_bias(
    ctx: SwitchCtx<'_>,
    idx_canon: SsaValueId,
    register_namer: &RegisterNamer,
    control: &ControlRegs,
) -> Option<(SsaValueId, i64)> {
    let SsaValueDefinition::Operation(def_site) = ctx.ssa.value(idx_canon)?.definition else {
        return None;
    };
    let op = op_at(ctx.pcode, def_site)?;
    match op.opcode {
        PcodeOpcode::IntSub if op.inputs.len() >= 2 => {
            let c = eval_i64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1])?;
            let raw = canonical_selector(ctx, ctx.input_val(def_site, 0)?);
            let storage = ctx.ssa.value(raw)?.storage;
            (!control.is_control_storage(storage, register_namer)).then_some((raw, c))
        }
        PcodeOpcode::IntAdd if op.inputs.len() >= 2 => {
            let c0 = eval_i64_input(ctx.pcode, ctx.ssa, def_site, 0, &op.inputs[0]);
            let c1 = eval_i64_input(ctx.pcode, ctx.ssa, def_site, 1, &op.inputs[1]);
            let (raw_in, c) = if let Some(c) = c1 {
                (ctx.input_val(def_site, 0)?, c.checked_neg()?)
            } else if let Some(c) = c0 {
                (ctx.input_val(def_site, 1)?, c.checked_neg()?)
            } else {
                return None;
            };
            let raw = canonical_selector(ctx, raw_in);
            let storage = ctx.ssa.value(raw)?.storage;
            (!control.is_control_storage(storage, register_namer)).then_some((raw, c))
        }
        _ => None,
    }
}

fn find_guard_bound(
    split: &SplitCfg,
    ctx: SwitchCtx<'_>,
    block_idx: usize,
    index_val: SsaValueId,
    register_namer: &RegisterNamer,
    control: &ControlRegs,
) -> Option<(SsaValueId, u64, i64)> {
    let idx_canon = canonical_selector(ctx, index_val);
    let bias_alt = detect_index_bias(ctx, idx_canon, register_namer, control);

    for &pred in &split.predecessors[block_idx] {
        let mut candidates = vec![(pred, block_idx)];
        if split.predecessors[pred].len() == 1
            && matches!(
                split.term_targets[pred],
                SplitTermTarget::Jump(_) | SplitTermTarget::Fallthrough(Some(_))
            )
        {
            candidates.push((split.predecessors[pred][0], pred));
        }
        for (guard_block, arm_to_block) in candidates {
            let SplitTermTarget::Branch { taken, fallthrough } = split.term_targets[guard_block]
            else {
                continue;
            };
            if taken == fallthrough {
                continue;
            }
            let want_true = if arm_to_block == taken {
                true
            } else if arm_to_block == fallthrough {
                false
            } else {
                continue;
            };
            let Some(op_idx) = split.pcode.blocks[guard_block].ops.len().checked_sub(1) else {
                continue;
            };
            let cond_site = SsaOpSite {
                block: guard_block as u32,
                op: op_idx as u32,
            };
            let Some(cond_val) = ctx.input_val(cond_site, 1) else {
                continue;
            };
            let Some((guarded_var, bound)) =
                extract_upper_bound(ctx, cond_val, want_true, 0, &mut BTreeSet::new())
            else {
                continue;
            };
            let guarded_canon = canonical_selector(ctx, guarded_var);
            if guarded_canon == idx_canon && bound <= MAX_SWITCH_CASES {
                if guarded_var != idx_canon
                    && ctx
                        .ssa
                        .value(guarded_var)
                        .is_some_and(|v| !control.is_control_storage(v.storage, register_namer))
                    && is_pure_widening_of(ctx, guarded_var, idx_canon)
                {
                    return Some((guarded_var, bound, 0));
                }
                return Some((idx_canon, bound, 0));
            }
            if let Some((raw_sel, bias)) = bias_alt
                && guarded_canon == raw_sel
                && bias >= 0
                && bound >= bias as u64
            {
                let max_case = bound - bias as u64;
                if max_case <= MAX_SWITCH_CASES {
                    return Some((raw_sel, max_case, bias));
                }
            }
        }
    }
    None
}

fn decode_entry(bytes: &[u8], entry_size: u32, is_big_endian: bool) -> Option<u64> {
    Some(match (entry_size, is_big_endian) {
        (1, _) => u64::from(bytes[0]),
        (2, false) => u64::from(u16::from_le_bytes(bytes.try_into().ok()?)),
        (2, true) => u64::from(u16::from_be_bytes(bytes.try_into().ok()?)),
        (4, false) => u64::from(u32::from_le_bytes(bytes.try_into().ok()?)),
        (4, true) => u64::from(u32::from_be_bytes(bytes.try_into().ok()?)),
        (8, false) => u64::from_le_bytes(bytes.try_into().ok()?),
        (8, true) => u64::from_be_bytes(bytes.try_into().ok()?),
        _ => return None,
    })
}

fn preserves_full_reachability(
    split: &SplitCfg,
    replaced_block: usize,
    new_targets: &[usize],
) -> bool {
    let n = split.pcode.blocks.len();
    let mut visited = vec![false; n];
    let mut queue = VecDeque::new();
    if n > 0 {
        visited[0] = true;
        queue.push_back(0usize);
    }
    for &pad in &split.landing_pads {
        if pad < n && !visited[pad] {
            visited[pad] = true;
            queue.push_back(pad);
        }
    }
    while let Some(b) = queue.pop_front() {
        let succs: &[usize] = if b == replaced_block {
            new_targets
        } else {
            &split.successors[b]
        };
        for &s in succs {
            if s < n && !visited[s] {
                visited[s] = true;
                queue.push_back(s);
            }
        }
    }
    visited.into_iter().all(|v| v)
}

fn resolve_entry_target(
    chain: &LoadChain,
    table_base: u64,
    bin: &LoadedBinary,
    options: &MlilPreviewOptions,
    ptr_size: u32,
    entry_idx: u64,
    stride: u64,
    targets: &[usize],
    lookup_block: &impl Fn(u64) -> Option<usize>,
) -> Option<usize> {
    let entry_addr = table_base.wrapping_add(entry_idx.wrapping_mul(stride));
    let bytes = bin.view_bytes_exact(entry_addr, chain.entry_size as usize)?;
    let raw_u = decode_entry(bytes, chain.entry_size, options.is_big_endian)?;
    let raw_s = sign_extend_bytes(raw_u, chain.entry_size);
    let scale_i64 = i64::try_from(chain.entry_scale).ok()?;

    let mut candidates = Vec::with_capacity(3);
    if let Some(rel_base) = chain.relative_base {
        let primary = if chain.sign_extend_entry {
            raw_s
        } else {
            raw_u as i64
        };
        candidates.push(mask_to_bytes(
            rel_base.wrapping_add(primary.wrapping_mul(scale_i64) as u64),
            ptr_size,
        ));
        if chain.entry_size < ptr_size {
            let alt = if chain.sign_extend_entry {
                raw_u as i64
            } else {
                raw_s
            };
            candidates.push(mask_to_bytes(
                rel_base.wrapping_add(alt.wrapping_mul(scale_i64) as u64),
                ptr_size,
            ));
        }
    } else {
        candidates.push(mask_to_bytes(raw_u, ptr_size));
        candidates.push(mask_to_bytes(
            table_base.wrapping_add(raw_s.wrapping_mul(scale_i64) as u64),
            ptr_size,
        ));
        candidates.push(mask_to_bytes(bin.image_base.wrapping_add(raw_u), ptr_size));
    }

    candidates
        .into_iter()
        .find_map(|addr| lookup_block(addr).filter(|d| targets.contains(d)))
}

/// Choose the `default:` target of a closed jump-table switch using universal
/// CFG rules (guard-exit in table, then fallthrough block in table).
fn infer_switch_default_block(
    split: &SplitCfg,
    block_idx: usize,
    all_targets: &[usize],
) -> Option<usize> {
    if all_targets.len() < 2 {
        return None;
    }
    // Rule 1: every predecessor guards entry into `block_idx` and sends the
    // rejected arm to the same block, which also appears in the table.
    let preds = &split.predecessors[block_idx];
    if !preds.is_empty() {
        let mut exit: Option<usize> = None;
        let mut all_match = true;
        for &pred in preds {
            if pred == block_idx {
                all_match = false;
                break;
            }
            let SplitTermTarget::Branch { taken, fallthrough } = split.term_targets[pred] else {
                all_match = false;
                break;
            };
            let other = match (taken == block_idx, fallthrough == block_idx) {
                (true, false) => fallthrough,
                (false, true) => taken,
                _ => {
                    all_match = false;
                    break;
                }
            };
            if other == block_idx || exit.is_some_and(|known| known != other) {
                all_match = false;
                break;
            }
            exit = Some(other);
        }
        if all_match
            && let Some(def) = exit
            && all_targets.contains(&def)
        {
            return Some(def);
        }
    }
    // Rule 2: fallthrough block immediately after `block_idx` in address order.
    let cur_addr = split.pcode.blocks[block_idx].start_address;
    let fallthrough = split
        .pcode
        .blocks
        .iter()
        .enumerate()
        .filter(|&(idx, b)| idx != block_idx && b.start_address > cur_addr)
        .min_by_key(|&(_, b)| b.start_address)
        .map(|(idx, _)| idx);
    fallthrough.filter(|ft| all_targets.contains(ft))
}

#[allow(clippy::too_many_arguments)]
fn recover_successor_bounded_cases(
    ctx: SwitchCtx<'_>,
    chain: &LoadChain,
    ptr: &TablePointer,
    bin: &LoadedBinary,
    options: &MlilPreviewOptions,
    targets: &[usize],
    lookup_block: &impl Fn(u64) -> Option<usize>,
) -> Option<(SsaValueId, Vec<(usize, i64)>)> {
    let idx_canon = canonical_selector(ctx, ptr.index_val);
    let ptr_size = options.pointer_size.max(1);
    let mut entries = Vec::new();
    for i in 0..=MAX_SWITCH_CASES {
        let Some(dst) = resolve_entry_target(
            chain,
            ptr.table_base,
            bin,
            options,
            ptr_size,
            i,
            ptr.stride,
            targets,
            lookup_block,
        ) else {
            break;
        };
        entries.push((dst, i64::try_from(i).ok()?));
    }
    (entries.len() >= 2).then_some((idx_canon, entries))
}

/// Whether every other indirect branch in the unpruned CFG owns a disjoint
/// non-empty successor set from `dispatch`, guaranteeing no unresolved indirect
/// branch hides a path that could overwrite a hoisted jump-table base.
pub(super) fn indirect_branches_own_their_successors(split: &SplitCfg, dispatch: usize) -> bool {
    if let Some(&owns) = split.indirect_dispatch_owns_successors.get(dispatch) {
        return owns;
    }
    let own: BTreeSet<usize> = match split.term_targets.get(dispatch) {
        Some(SplitTermTarget::IndirectBranch { targets }) if !targets.is_empty() => {
            targets.iter().copied().collect()
        }
        _ => return false,
    };
    split
        .term_targets
        .iter()
        .enumerate()
        .filter(|(idx, term)| {
            *idx != dispatch
                && (matches!(term, SplitTermTarget::IndirectBranch { .. })
                    || split.pcode.blocks.get(*idx).is_some_and(|b| {
                        b.ops.iter().any(|op| op.opcode == PcodeOpcode::BranchInd)
                    }))
        })
        .all(|(_, term)| {
            let other: BTreeSet<usize> = match term {
                SplitTermTarget::IndirectBranch { targets } => targets.iter().copied().collect(),
                _ => BTreeSet::new(),
            };
            !other.is_empty() && !other.is_superset(&own) && !own.is_superset(&other)
        })
}

#[allow(clippy::too_many_arguments)]
fn try_recover_switch(
    split: &SplitCfg,
    ctx: SwitchCtx<'_>,
    options: &MlilPreviewOptions,
    bin: &LoadedBinary,
    register_namer: &RegisterNamer,
    control: &ControlRegs,
    block_idx: usize,
    targets: &[usize],
    target_val: SsaValueId,
    lookup_block: &impl Fn(u64) -> Option<usize>,
) -> Option<RecoveredSwitch> {
    if !indirect_branches_own_their_successors(split, block_idx) {
        return None;
    }
    let chain = peel_to_load(ctx, target_val)?;
    let ptr = resolve_table_pointer(ctx, chain.load_site, chain.ptr_idx, register_namer, control)?;
    let ptr_size = options.pointer_size.max(1);
    let (selector_value, raw_entries) = if let Some((sel, max_case, bias)) = find_guard_bound(
        split,
        ctx,
        block_idx,
        ptr.index_val,
        register_namer,
        control,
    ) {
        let mut entries = Vec::with_capacity((max_case + 1) as usize);
        for i in 0..=max_case {
            let dst = resolve_entry_target(
                &chain,
                ptr.table_base,
                bin,
                options,
                ptr_size,
                i,
                ptr.stride,
                targets,
                lookup_block,
            )?;
            let case_val = i64::try_from(i).ok()?.checked_add(bias)?;
            entries.push((dst, case_val));
        }
        (sel, entries)
    } else {
        recover_successor_bounded_cases(ctx, &chain, &ptr, bin, options, targets, lookup_block)?
    };

    let mut target_to_values: BTreeMap<usize, Vec<i64>> = BTreeMap::new();
    let mut target_order: Vec<usize> = Vec::new();
    let mut all_targets: Vec<usize> = Vec::new();
    for (dst, case_val) in raw_entries {
        let entry = target_to_values.entry(dst).or_insert_with(|| {
            target_order.push(dst);
            all_targets.push(dst);
            Vec::new()
        });
        entry.push(case_val);
    }

    if target_order.is_empty() || !preserves_full_reachability(split, block_idx, &all_targets) {
        return None;
    }

    let mut default = infer_switch_default_block(split, block_idx, &all_targets);
    let mut cases = target_order
        .iter()
        .copied()
        .filter(|&dst| Some(dst) != default)
        .filter_map(|dst| {
            let mut values = target_to_values.get(&dst)?.clone();
            values.sort_unstable();
            values.dedup();
            (!values.is_empty()).then_some((values, dst))
        })
        .collect::<Vec<_>>();
    if cases.is_empty() {
        default = None;
        cases = target_order
            .into_iter()
            .filter_map(|dst| {
                let mut values = target_to_values.remove(&dst)?;
                values.sort_unstable();
                values.dedup();
                (!values.is_empty()).then_some((values, dst))
            })
            .collect();
    }
    if cases.is_empty() {
        return None;
    }

    Some(RecoveredSwitch {
        selector_value,
        cases,
        default,
    })
}

/// Resolve every `IndirectBranch` terminator that folds to a constant target,
/// a constant tail call, or a bounded jump table backed by `binary`.
pub(super) fn resolve_indirect_branches(
    split: &SplitCfg,
    ssa: &NirScalarSsa,
    numbering: PcodeSpaceNumbering,
    options: &MlilPreviewOptions,
    binary: Option<&LoadedBinary>,
    register_namer: &RegisterNamer,
    control: &ControlRegs,
) -> BTreeMap<usize, ResolvedBranchInd> {
    let mut addr_to_block = BTreeMap::new();
    for (idx, block) in split.pcode.blocks.iter().enumerate() {
        addr_to_block.entry(block.start_address).or_insert(idx);
    }
    let lookup_block = |addr: u64| {
        addr_to_block.get(&addr).copied().or_else(|| {
            (addr & 1 == 1)
                .then(|| addr_to_block.get(&(addr & !1)).copied())
                .flatten()
        })
    };

    let mut resolved = BTreeMap::new();
    for (block_idx, term) in split.term_targets.iter().enumerate() {
        let SplitTermTarget::IndirectBranch { targets } = term else {
            continue;
        };
        let Some(op_idx) = split.pcode.blocks[block_idx].ops.len().checked_sub(1) else {
            continue;
        };
        let op = &split.pcode.blocks[block_idx].ops[op_idx];
        if op.opcode != PcodeOpcode::BranchInd {
            continue;
        }
        let Some(target_vn) = op.inputs.first() else {
            continue;
        };
        let site = SsaOpSite {
            block: block_idx as u32,
            op: op_idx as u32,
        };

        if let Some(raw) = eval_const_varnode(
            &split.pcode,
            ssa,
            site,
            0,
            target_vn,
            0,
            &mut BTreeSet::new(),
        ) {
            let addr = mask_to_bytes(raw as u64, target_vn.size);
            if let Some(dst) = lookup_block(addr)
                && targets.contains(&dst)
                && preserves_full_reachability(split, block_idx, &[dst])
            {
                resolved.insert(block_idx, ResolvedBranchInd::Jump(dst));
            } else if targets.is_empty() {
                resolved.insert(block_idx, ResolvedBranchInd::TailCall { addr });
            }
            continue;
        }

        let Some(bin) = binary else {
            continue;
        };
        if targets.is_empty() {
            continue;
        }
        let ctx = SwitchCtx {
            pcode: &split.pcode,
            ssa,
            numbering,
            is_big_endian: options.is_big_endian,
        };
        let Some(target_val) = ctx.input_val(site, 0) else {
            continue;
        };
        if let Some(sw) = try_recover_switch(
            split,
            ctx,
            options,
            bin,
            register_namer,
            control,
            block_idx,
            targets,
            target_val,
            &lookup_block,
        ) {
            resolved.insert(block_idx, ResolvedBranchInd::Switch(sw));
        }
    }
    resolved
}
