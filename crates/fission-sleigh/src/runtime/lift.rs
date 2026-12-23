use super::*;
use std::collections::{BTreeMap, HashMap, VecDeque};

fn template_source_evidence_key(source: crate::compiler::CompiledTemplateSource) -> &'static str {
    match source {
        crate::compiler::CompiledTemplateSource::SpecDerived => "sla_construct_tpl",
    }
}

fn internal_byte_offset(entry_address: u64, bytes_len: usize, address: u64) -> Option<usize> {
    let rel = address.checked_sub(entry_address)?;
    let offset = usize_from_u64(rel)?;
    (offset < bytes_len).then_some(offset)
}

fn usize_from_u64(value: u64) -> Option<usize> {
    match usize::try_from(value) {
        Ok(value) => Some(value),
        Err(_) => None,
    }
}

fn u64_from_usize(value: usize) -> Option<u64> {
    match u64::try_from(value) {
        Ok(value) => Some(value),
        Err(_) => None,
    }
}

fn checked_shift_amount(value: u64) -> Option<u32> {
    match u32::try_from(value) {
        Ok(value) => Some(value),
        Err(_) => None,
    }
}

fn checked_slice_end(offset: usize, width: usize, len: usize) -> Option<usize> {
    let end = offset.checked_add(width)?;
    (end <= len).then_some(end)
}

fn direct_pcode_branch_target(op: &PcodeOp) -> Option<u64> {
    match op.opcode {
        PcodeOpcode::Branch | PcodeOpcode::CBranch => {
            let target = op.inputs.first()?;
            if target.is_constant || target.space_id == 0 || target.offset == 0 {
                None
            } else {
                Some(target.offset)
            }
        }
        _ => None,
    }
}

fn relative_pcode_target_seq(op: &PcodeOp, vn: &Varnode) -> Option<u32> {
    if vn.space_id != 0 || !vn.is_constant {
        return None;
    }
    let raw = if vn.offset != 0 {
        vn.offset as u32
    } else {
        vn.constant_val as u32
    };
    let delta = i32::from_le_bytes(raw.to_le_bytes());
    if delta == 0 {
        return None;
    }
    if delta > 0 {
        op.seq_num.checked_add(delta as u32)
    } else {
        op.seq_num.checked_sub(delta.unsigned_abs())
    }
}

fn instruction_cbranch_exits_to_fallthrough(ops: &[PcodeOp], fallthrough: u64) -> bool {
    let Some(last) = ops.last() else {
        return false;
    };
    if !matches!(
        last.opcode,
        PcodeOpcode::Return | PcodeOpcode::BranchInd | PcodeOpcode::Branch
    ) {
        return false;
    }
    ops[..ops.len() - 1]
        .iter()
        .filter(|op| op.opcode == PcodeOpcode::CBranch)
        .any(|op| {
            if direct_pcode_branch_target(op) == Some(fallthrough) {
                return true;
            }
            let Some(target) = op.inputs.first() else {
                return false;
            };
            let Some(target_seq) = relative_pcode_target_seq(op, target) else {
                return false;
            };
            !ops.iter().any(|candidate| candidate.seq_num == target_seq)
        })
}

fn enqueue_internal_target(
    queue: &mut VecDeque<u64>,
    entry_address: u64,
    bytes_len: usize,
    target: u64,
) {
    if internal_byte_offset(entry_address, bytes_len, target).is_some() && !queue.contains(&target)
    {
        queue.push_back(target);
    }
}

fn const_value(vn: &Varnode) -> Option<u64> {
    if !vn.is_constant {
        return None;
    }
    if vn.offset != 0 {
        return Some(vn.offset);
    }
    (vn.constant_val >= 0).then_some(vn.constant_val as u64)
}

fn clears_only_low_pointer_bit(vn: &Varnode) -> bool {
    let width_bits = vn.size.saturating_mul(8).min(64);
    let width_mask = if width_bits == 64 {
        u64::MAX
    } else {
        (1u64 << width_bits) - 1
    };
    const_value(vn).is_some_and(|value| (value & width_mask) | 1 == width_mask)
        || (vn.is_constant && vn.constant_val == -2)
}

fn collect_defs<'a>(
    decoded: &'a BTreeMap<u64, Vec<PcodeOp>>,
    current: &'a [PcodeOp],
) -> HashMap<Varnode, &'a PcodeOp> {
    let mut defs = HashMap::new();
    for op in decoded
        .values()
        .flat_map(|ops| ops.iter())
        .chain(current.iter())
    {
        if let Some(output) = &op.output {
            defs.insert(output.clone(), op);
        }
    }
    defs
}

fn eval_const_expr(vn: &Varnode, defs: &HashMap<Varnode, &PcodeOp>, depth: usize) -> Option<u64> {
    if depth > 12 {
        return None;
    }
    if let Some(value) = const_value(vn) {
        return Some(value);
    }
    let op = defs.get(vn)?;
    match op.opcode {
        PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
            eval_const_expr(op.inputs.first()?, defs, depth + 1)
        }
        PcodeOpcode::IntAdd if op.inputs.len() == 2 => eval_const_expr(
            &op.inputs[0],
            defs,
            depth + 1,
        )?
        .checked_add(eval_const_expr(&op.inputs[1], defs, depth + 1)?),
        PcodeOpcode::IntSub if op.inputs.len() == 2 => eval_const_expr(
            &op.inputs[0],
            defs,
            depth + 1,
        )?
        .checked_sub(eval_const_expr(&op.inputs[1], defs, depth + 1)?),
        PcodeOpcode::IntLeft if op.inputs.len() == 2 => {
            let value = eval_const_expr(&op.inputs[0], defs, depth + 1)?;
            let shift = checked_shift_amount(eval_const_expr(&op.inputs[1], defs, depth + 1)?)?;
            value.checked_shl(shift)
        }
        PcodeOpcode::IntMult if op.inputs.len() == 2 => eval_const_expr(
            &op.inputs[0],
            defs,
            depth + 1,
        )?
        .checked_mul(eval_const_expr(&op.inputs[1], defs, depth + 1)?),
        PcodeOpcode::IntAnd if op.inputs.len() == 2 => {
            eval_const_expr(&op.inputs[0], defs, depth + 1)
                .zip(eval_const_expr(&op.inputs[1], defs, depth + 1))
                .map(|(lhs, rhs)| lhs & rhs)
        }
        _ => None,
    }
}

fn additive_const_component(
    vn: &Varnode,
    defs: &HashMap<Varnode, &PcodeOp>,
    depth: usize,
) -> Option<u64> {
    if depth > 12 {
        return None;
    }
    if let Some(value) = eval_const_expr(vn, defs, depth + 1) {
        return Some(value);
    }
    let op = defs.get(vn)?;
    match op.opcode {
        PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
            additive_const_component(op.inputs.first()?, defs, depth + 1)
        }
        PcodeOpcode::IntAdd if op.inputs.len() == 2 => {
            let lhs = additive_const_component(&op.inputs[0], defs, depth + 1);
            let rhs = additive_const_component(&op.inputs[1], defs, depth + 1);
            match (lhs, rhs) {
                (Some(lhs), Some(rhs)) => lhs.checked_add(rhs),
                (Some(value), None) | (None, Some(value)) => Some(value),
                (None, None) => None,
            }
        }
        PcodeOpcode::IntSub if op.inputs.len() == 2 => {
            let lhs = additive_const_component(&op.inputs[0], defs, depth + 1);
            let rhs = eval_const_expr(&op.inputs[1], defs, depth + 1);
            match (lhs, rhs) {
                (Some(lhs), Some(rhs)) => lhs.checked_sub(rhs),
                (Some(value), None) => Some(value),
                _ => None,
            }
        }
        _ => None,
    }
}

fn branchind_load_table_base(
    vn: &Varnode,
    defs: &HashMap<Varnode, &PcodeOp>,
    depth: usize,
) -> Option<(u64, usize)> {
    if depth > 12 {
        return None;
    }
    let op = defs.get(vn)?;
    match op.opcode {
        PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
            branchind_load_table_base(op.inputs.first()?, defs, depth + 1)
        }
        PcodeOpcode::IntAnd if op.inputs.len() == 2 => {
            if clears_only_low_pointer_bit(&op.inputs[0]) {
                return branchind_load_table_base(&op.inputs[1], defs, depth + 1);
            }
            if clears_only_low_pointer_bit(&op.inputs[1]) {
                return branchind_load_table_base(&op.inputs[0], defs, depth + 1);
            }
            None
        }
        PcodeOpcode::Load if op.inputs.len() == 2 => {
            let table_base = additive_const_component(&op.inputs[1], defs, depth + 1)?;
            let width = op.output.as_ref().map_or(vn.size, |out| out.size);
            Some((table_base, width.clamp(4, 8) as usize))
        }
        _ => None,
    }
}

/// A jump table whose entries are *scaled offsets from a base*, rather than
/// addresses or plain displacements.
///
/// ARM Thumb-2's `tbb`/`tbh` build one: the table sits immediately after the
/// instruction, an entry is one or two bytes, and the target is
/// `base + 2 * entry` -- halving the entry lets a byte reach 512 bytes and a
/// halfword reach 128KB. `mspProcessInCommand` in betaflight dispatches 240
/// cases this way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScaledOffsetTable {
    /// Where the entries live.
    table_base: u64,
    /// What an entry is an offset from.
    target_base: u64,
    /// Bytes per entry: 1 for `tbb`, 2 for `tbh`.
    entry_width: usize,
    /// What an entry is multiplied by: 2, so the target stays halfword-aligned.
    scale: u64,
}

/// Recognise `target = BASE + SCALE * load_W[TABLE + index * W]` inside one
/// instruction's ops.
///
/// Position-aware on purpose. `collect_defs` keeps the *last* definition of
/// each varnode, and `tbh` writes the same temporary three times in the one
/// instruction -- the table address, the loaded entry, the scaled offset --
/// so a last-write-wins lookup resolves the load's address operand to a
/// definition that comes after it. Every step here asks for the nearest
/// definition *before* the op doing the asking.
fn def_before<'a>(ops: &'a [PcodeOp], index: usize, vn: &Varnode) -> Option<(usize, &'a PcodeOp)> {
    ops[..index.min(ops.len())]
        .iter()
        .enumerate()
        .rev()
        .find(|(_, op)| op.output.as_ref() == Some(vn))
}

fn branchind_scaled_offset_table(
    ops: &[PcodeOp],
    branch_target: &Varnode,
) -> Option<ScaledOffsetTable> {
    let (index, _) = def_before(ops, ops.len(), branch_target)?;
    scaled_offset_target_expr(ops, index, 0)
}

fn scaled_offset_target_expr(
    ops: &[PcodeOp],
    index: usize,
    depth: usize,
) -> Option<ScaledOffsetTable> {
    if depth > 12 {
        return None;
    }
    let op = ops.get(index)?;
    match op.opcode {
        PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
            let (next, _) = def_before(ops, index, op.inputs.first()?)?;
            scaled_offset_target_expr(ops, next, depth + 1)
        }
        PcodeOpcode::IntAnd if op.inputs.len() == 2 => {
            // The Thumb bit is cleared on the way into the PC.
            for (mask_side, value_side) in [(0usize, 1usize), (1, 0)] {
                if clears_only_low_pointer_bit(&op.inputs[mask_side]) {
                    if let Some((next, _)) = def_before(ops, index, &op.inputs[value_side]) {
                        return scaled_offset_target_expr(ops, next, depth + 1);
                    }
                }
            }
            None
        }
        PcodeOpcode::IntAdd if op.inputs.len() == 2 => {
            for (base_side, scaled_side) in [(0usize, 1usize), (1, 0)] {
                let Some(target_base) = const_value(&op.inputs[base_side]) else {
                    continue;
                };
                let Some((next, _)) = def_before(ops, index, &op.inputs[scaled_side]) else {
                    continue;
                };
                if let Some((table_base, entry_width, scale)) =
                    scaled_table_load(ops, next, depth + 1)
                {
                    return Some(ScaledOffsetTable {
                        table_base,
                        target_base,
                        entry_width,
                        scale,
                    });
                }
            }
            None
        }
        _ => None,
    }
}

/// The `SCALE * load_W[TABLE + index * W]` half, as `(table, width, scale)`.
fn scaled_table_load(ops: &[PcodeOp], index: usize, depth: usize) -> Option<(u64, usize, u64)> {
    if depth > 12 {
        return None;
    }
    let op = ops.get(index)?;
    match op.opcode {
        PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
            let (next, _) = def_before(ops, index, op.inputs.first()?)?;
            scaled_table_load(ops, next, depth + 1)
        }
        PcodeOpcode::IntMult if op.inputs.len() == 2 => {
            for (scale_side, value_side) in [(0usize, 1usize), (1, 0)] {
                let Some(scale) = const_value(&op.inputs[scale_side]) else {
                    continue;
                };
                if scale == 0 || scale > 8 {
                    continue;
                }
                let Some((next, _)) = def_before(ops, index, &op.inputs[value_side]) else {
                    continue;
                };
                if let Some((table_base, width)) = table_entry_load(ops, next, depth + 1) {
                    return Some((table_base, width, scale));
                }
            }
            None
        }
        _ => None,
    }
}

/// A `load_W[TABLE + ...]`, as `(table, W)` -- the true load width, not
/// clamped: `tbb` reads a byte and `tbh` a halfword.
fn table_entry_load(ops: &[PcodeOp], index: usize, depth: usize) -> Option<(u64, usize)> {
    if depth > 12 {
        return None;
    }
    let op = ops.get(index)?;
    match op.opcode {
        PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
            let (next, _) = def_before(ops, index, op.inputs.first()?)?;
            table_entry_load(ops, next, depth + 1)
        }
        PcodeOpcode::Load if op.inputs.len() == 2 => {
            let width = op.output.as_ref()?.size as usize;
            if !(width == 1 || width == 2 || width == 4) {
                return None;
            }
            let (addr_index, _) = def_before(ops, index, &op.inputs[1])?;
            let table_base = additive_const_before(ops, addr_index, depth + 1)?;
            Some((table_base, width))
        }
        _ => None,
    }
}

/// The constant part of an address computed by the ops before `index`.
fn additive_const_before(ops: &[PcodeOp], index: usize, depth: usize) -> Option<u64> {
    if depth > 12 {
        return None;
    }
    let op = ops.get(index)?;
    match op.opcode {
        PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
            let (next, _) = def_before(ops, index, op.inputs.first()?)?;
            additive_const_before(ops, next, depth + 1)
        }
        PcodeOpcode::IntAdd if op.inputs.len() == 2 => {
            for side in [0usize, 1] {
                if let Some(value) = const_value(&op.inputs[side]) {
                    return Some(value);
                }
            }
            for side in [0usize, 1] {
                if let Some((next, _)) = def_before(ops, index, &op.inputs[side]) {
                    if let Some(value) = additive_const_before(ops, next, depth + 1) {
                        return Some(value);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// Walk a scaled-offset table, stopping where it stops making sense.
///
/// There is no count in the instruction -- the bound lives in a compare the
/// compiler emitted earlier -- so the table is read until an entry points
/// outside the decode window or back into the table itself, the same rules
/// the address-table walker uses.
fn scaled_offset_table_targets(
    table: ScaledOffsetTable,
    entry_address: u64,
    bytes: &[u8],
    little_endian: bool,
    max_cases: u64,
) -> Vec<u64> {
    let mut targets = Vec::new();
    let width = table.entry_width as u64;
    for ordinal in 0..max_cases {
        let Some(entry_addr) = ordinal
            .checked_mul(width)
            .and_then(|delta| table.table_base.checked_add(delta))
        else {
            break;
        };
        let Some(offset) = internal_byte_offset(entry_address, bytes.len(), entry_addr) else {
            break;
        };
        let Some(end) = checked_slice_end(offset, table.entry_width, bytes.len()) else {
            break;
        };
        let raw = &bytes[offset..end];
        let entry = match (table.entry_width, little_endian) {
            (1, _) => u64::from(raw[0]),
            (2, true) => u64::from(u16::from_le_bytes([raw[0], raw[1]])),
            (2, false) => u64::from(u16::from_be_bytes([raw[0], raw[1]])),
            (4, true) => u64::from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])),
            (4, false) => u64::from(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])),
            _ => break,
        };
        let Some(target) = entry
            .checked_mul(table.scale)
            .and_then(|delta| table.target_base.checked_add(delta))
        else {
            break;
        };
        if internal_byte_offset(entry_address, bytes.len(), target).is_none() {
            break;
        }
        // An entry that lands inside the table is the table running out: the
        // bytes after it are code, and reading them as entries walks off.
        let Some(scan_end) = entry_addr.checked_add(width) else {
            break;
        };
        if (table.table_base..scan_end).contains(&target) {
            break;
        }
        if !targets.contains(&target) {
            targets.push(target);
        }
    }
    targets
}

fn read_unsigned_entry(bytes: &[u8], little_endian: bool) -> Option<u64> {
    match bytes.len() {
        4 => {
            let raw = [bytes[0], bytes[1], bytes[2], bytes[3]];
            Some(if little_endian {
                u32::from_le_bytes(raw) as u64
            } else {
                u32::from_be_bytes(raw) as u64
            })
        }
        8 => {
            let raw = [
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ];
            Some(if little_endian {
                u64::from_le_bytes(raw)
            } else {
                u64::from_be_bytes(raw)
            })
        }
        _ => None,
    }
}

fn read_signed_entry(bytes: &[u8], little_endian: bool) -> Option<i128> {
    match bytes.len() {
        4 => {
            let raw = [bytes[0], bytes[1], bytes[2], bytes[3]];
            Some(i128::from(if little_endian {
                i32::from_le_bytes(raw)
            } else {
                i32::from_be_bytes(raw)
            }))
        }
        8 => {
            let raw = [
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ];
            Some(i128::from(if little_endian {
                i64::from_le_bytes(raw)
            } else {
                i64::from_be_bytes(raw)
            }))
        }
        _ => None,
    }
}

fn add_signed_base(base: u64, displacement: i128) -> Option<u64> {
    let target = i128::from(base) + displacement;
    (0..=i128::from(u64::MAX))
        .contains(&target)
        .then_some(target as u64)
}

/// Bytes at `addr`, from the decoded function's own window or, failing that,
/// from a read-only image window.
///
/// The table a `BranchInd` reads is not necessarily inside the function that
/// reads it -- see `DecodeMemoryContext::readonly_windows`. Targets are still
/// required to land inside the function; only the table itself may be
/// elsewhere.
fn table_bytes_at<'a>(
    entry_address: u64,
    bytes: &'a [u8],
    memory_context: &'a DecodeMemoryContext,
    addr: u64,
    len: usize,
) -> Option<&'a [u8]> {
    if let Some(offset) = internal_byte_offset(entry_address, bytes.len(), addr) {
        let end = checked_slice_end(offset, len, bytes.len())?;
        return Some(&bytes[offset..end]);
    }
    for (base, window) in &memory_context.readonly_windows {
        if addr < *base {
            continue;
        }
        let Ok(offset) = usize::try_from(addr - *base) else {
            continue;
        };
        let Some(end) = offset.checked_add(len) else {
            continue;
        };
        if end <= window.len() {
            return Some(&window[offset..end]);
        }
    }
    None
}

fn infer_branchind_jump_table_targets(
    branch_target: &Varnode,
    decoded: &BTreeMap<u64, Vec<PcodeOp>>,
    current_ops: &[PcodeOp],
    current_address: u64,
    entry_address: u64,
    bytes: &[u8],
    memory_context: &DecodeMemoryContext,
    little_endian: bool,
) -> Vec<u64> {
    let defs = collect_defs(decoded, current_ops);
    let table_targets = jump_table_targets_from(
        branch_target,
        &defs,
        entry_address,
        bytes,
        memory_context,
        little_endian,
        current_ops,
    );
    if !table_targets.is_empty() {
        return table_targets;
    }
    // A computed jump to one fixed address is also an indirect CFG edge:
    // Hexagon's hardware-loop tail branches through SA0, which its `loop0`
    // setup writes from a constant. Only follow constants defined in the
    // current straight-line run (stop at any control transfer in an earlier
    // instruction), so an unrelated block's definition of the same register
    // cannot turn a genuine computed jump into a bogus direct edge.
    let mut local_defs: HashMap<Varnode, &PcodeOp> = HashMap::new();
    for op in current_ops {
        if let Some(output) = &op.output {
            local_defs.insert(output.clone(), op);
        }
    }
    for (_addr, ops) in decoded.range(..current_address).rev() {
        if ops.iter().any(|op| {
            matches!(
                op.opcode,
                PcodeOpcode::Branch
                    | PcodeOpcode::CBranch
                    | PcodeOpcode::BranchInd
                    | PcodeOpcode::Return
                    | PcodeOpcode::Call
                    | PcodeOpcode::CallInd
            )
        }) {
            break;
        }
        for op in ops.iter().rev() {
            if let Some(output) = &op.output {
                local_defs.entry(output.clone()).or_insert(op);
            }
        }
    }
    let Some(target) = eval_const_expr(branch_target, &local_defs, 0) else {
        return Vec::new();
    };
    if target == current_address
        || internal_byte_offset(entry_address, bytes.len(), target).is_none()
        || !decoded.contains_key(&target)
    {
        return Vec::new();
    }
    vec![target]
}

/// Targets a `BranchInd` reads out of a jump table, given the definitions that
/// reach it.
///
/// Split out from [`infer_branchind_jump_table_targets`] so the same reader can
/// run again *after* a function is decoded, against block-local definitions --
/// see [`resolve_indirect_branch_targets`]. During the lift the only
/// definitions available are "the last write to this varnode anywhere decoded
/// so far", which at a dispatch is frequently some other block's write.
fn jump_table_targets_from(
    branch_target: &Varnode,
    defs: &HashMap<Varnode, &PcodeOp>,
    entry_address: u64,
    bytes: &[u8],
    memory_context: &DecodeMemoryContext,
    little_endian: bool,
    current_ops: &[PcodeOp],
) -> Vec<u64> {
    const MAX_JUMP_TABLE_CASES: u64 = 4096;
    // A scaled-offset table first: its shape starts with an `IntAdd`, which
    // the address-table walker below does not descend, so ARM's `tbb`/`tbh`
    // produced no targets at all and the decode stopped at the dispatch --
    // 15 blocks of a 10KB function, and none of its 240 cases.
    if let Some(table) = branchind_scaled_offset_table(current_ops, branch_target) {
        let targets = scaled_offset_table_targets(
            table,
            entry_address,
            bytes,
            little_endian,
            MAX_JUMP_TABLE_CASES,
        );
        if targets.len() >= 2 {
            return targets;
        }
    }

    // Deliberately the single-candidate walk, and deliberately reading only
    // the function's own bytes.
    //
    // This runs *during* the lift, where the only definitions available are
    // "the last write to this varnode anywhere decoded so far" -- at a
    // dispatch that is frequently an unrelated block's write. Letting it
    // descend an `IntAdd` and read `.rodata` on top of that guessed
    // definition finds tables that are not there: `coreutils` `head` `main`
    // decoded 195 lines before, and afterwards failed outright with
    // "no match at 0x4c38", one of 14 functions lost that way on a corpus
    // sweep. The displacement-table shape those changes exist for is
    // recovered by `resolve_indirect_branch_targets` instead, which runs
    // after the decode and has real per-block definitions to work from.
    let Some((table_base, entry_width)) = branchind_load_table_base(branch_target, defs, 0) else {
        return Vec::new();
    };
    if entry_width != 4 && entry_width != 8 {
        return Vec::new();
    }
    if internal_byte_offset(entry_address, bytes.len(), table_base).is_none() {
        return Vec::new();
    }

    let mut mode_targets = Vec::<Vec<u64>>::new();
    let mut mode_bases = vec![None, Some(table_base)];
    for base in &memory_context.relative_address_bases {
        if !mode_bases.contains(&Some(*base)) {
            mode_bases.push(Some(*base));
        }
    }

    for base in mode_bases {
        let mut targets = Vec::new();
        let Some(entry_width_u64) = u64_from_usize(entry_width) else {
            break;
        };
        for ordinal in 0..MAX_JUMP_TABLE_CASES {
            let Some(entry_delta) = ordinal.checked_mul(entry_width_u64) else {
                break;
            };
            let Some(entry_addr) = table_base.checked_add(entry_delta) else {
                break;
            };
            let Some(offset) = internal_byte_offset(entry_address, bytes.len(), entry_addr) else {
                break;
            };
            let Some(end) = checked_slice_end(offset, entry_width, bytes.len()) else {
                break;
            };
            let raw = &bytes[offset..end];
            let target = if let Some(base) = base {
                read_signed_entry(raw, little_endian).and_then(|disp| add_signed_base(base, disp))
            } else {
                read_unsigned_entry(raw, little_endian)
            };
            let Some(target) = target else {
                break;
            };
            if internal_byte_offset(entry_address, bytes.len(), target).is_none() {
                break;
            }
            let Some(table_scan_end) = entry_addr.checked_add(entry_width_u64) else {
                break;
            };
            if (table_base..table_scan_end).contains(&target) {
                break;
            }
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
        if targets.len() >= 2 {
            mode_targets.push(targets);
        }
    }

    mode_targets
        .into_iter()
        .max_by_key(|targets| targets.len())
        .unwrap_or_default()
}

/// Bytes at `addr`, from a read-only image window only.
///
/// A jump table is data, and the post-decode resolver requires it to live in a
/// section that is not executable. Accepting a table inside the function's own
/// bytes sounds harmless and is not: "two 4-byte values that happen to land
/// inside this function" is a test a 764-byte function's own instruction
/// stream passes by accident, and `bash`'s `unwind_frame_discard_internal`
/// did -- the resolver fed the decoder addresses in the middle of
/// instructions, which decoded to more garbage with more indirect branches,
/// and the fixed point never converged.
///
/// Inline tables are read after a dispatch's p-code shape identifies the
/// table, and only when the table ends at a decoded instruction boundary with
/// every target at an instruction start.
fn readonly_bytes_at<'a>(
    memory_context: &'a DecodeMemoryContext,
    addr: u64,
    len: usize,
) -> Option<&'a [u8]> {
    for (base, window) in &memory_context.readonly_windows {
        if addr < *base {
            continue;
        }
        let Ok(offset) = usize::try_from(addr - *base) else {
            continue;
        };
        let Some(end) = offset.checked_add(len) else {
            continue;
        };
        if end <= window.len() {
            return Some(&window[offset..end]);
        }
    }
    None
}

/// What a varnode holds at a point in a block, as far as a jump table needs.
///
/// Two constants, not an expression tree. A tree is the obvious way to write
/// this and it is exponential: every read of a value clones it, so a block
/// with a long chain of adds doubles the term count per link. It survived
/// `BZ2_decompress`'s eight-deep dispatcher and made a 20-function batch of
/// `bash` take longer than two minutes where the whole binary used to take
/// eighty seconds.
///
/// A dispatch only ever needs two facts, and both are constants: which address
/// the table was read from, and what the loaded entry is a displacement from.
/// Carrying just those makes each p-code op O(1) and the whole scan linear.
#[derive(Debug, Clone, Copy, Default)]
struct Dispatch {
    /// Constants added into this value. `None` once anything unknown is mixed
    /// in -- an index, a register the block did not write.
    added_const: Option<u64>,
    /// If this value was loaded from memory, the constant in the address it
    /// was loaded from: the table's own address.
    table: Option<u64>,
    /// What an unknown value was multiplied by on the way into this one -- the
    /// stride of an index.
    index_scale: Option<u64>,
    /// The stride the table load was indexed by, carried past the load so the
    /// reader can insist it matches the entry width.
    table_scale: Option<u64>,
    /// The block input the index came from: the one register this value read
    /// that neither the block nor its entry state fixes. A table read is
    /// bounded by a compare on it, and the reader needs to know which.
    index_source: Option<VarnodeKey>,
    /// Width in bytes of the load that read the table entry.
    entry_width: Option<u32>,
    /// How the loaded entry was widened before use: `Some(true)` sign-,
    /// `Some(false)` zero-extended. A narrow entry means nothing without it.
    entry_signed: Option<bool>,
    /// What the loaded entry was multiplied by before the base was added back
    /// (`add x, base, w, lsl #2` scales a byte entry by four).
    entry_scale: Option<u64>,
    /// The absolute table target has its low (ARM/Thumb mode) bit cleared
    /// before the indirect branch.
    target_clears_low_bit: bool,
    /// Produced by something the reader does not model: an `and`, a partial
    /// read it cannot place, a load from an unknown address. The one supported
    /// mask is the low pointer bit on an absolute table target. As an index it
    /// is still an index -- scaled, it starts a fresh stride -- but as an
    /// *addend* it is an unknown amount, never zero. Without this flag a
    /// default value meant both "nothing was added" and "something was",
    /// and `target = entry + base + (x & 0xf0)` read as `entry + base`.
    opaque: bool,
}

impl Dispatch {
    /// A value nothing is known about.
    fn opaque() -> Self {
        Dispatch {
            opaque: true,
            ..Dispatch::default()
        }
    }

    /// A constant and nothing else: no index, no loaded entry.
    fn is_plain_constant(&self) -> bool {
        self.added_const.is_some()
            && self.table.is_none()
            && self.index_source.is_none()
            && self.index_scale.is_none()
            && !self.target_clears_low_bit
            && !self.opaque
    }
}

/// `(space, offset, size)` of a varnode, small enough to keep `Dispatch` `Copy`.
type VarnodeKey = (u64, u64, u32);

fn varnode_key(vn: &Varnode) -> VarnodeKey {
    (vn.space_id, vn.offset, vn.size)
}

fn overlaps(a: VarnodeKey, b: VarnodeKey) -> bool {
    a.0 == b.0
        && a.1 < b.1.saturating_add(u64::from(b.2))
        && b.1 < a.1.saturating_add(u64::from(a.2))
}

/// Symbolically evaluate a block forward and report what its `BranchInd` jumps
/// through, as `(table address, displacement base)`.
///
/// Forward evaluation rather than a definition map, because a definition map
/// cannot express this: SLEIGH's unique space reuses the same offset many
/// times inside one block, so a map keyed by `(space, offset)` makes an
/// instruction's temporary alias every other instruction's temporary -- on
/// `BZ2_decompress`'s dispatcher the branch target's "definition" was an
/// `IntAdd` whose own input resolved back to itself, and the walk spun until
/// its depth limit. Evaluating in order resolves each temporary at the moment
/// it is written, so the aliasing never arises.
fn dispatch_at_branch(ops: &[PcodeOp]) -> Option<Dispatch> {
    dispatch_at_branch_with(ops, None, &|_| None)
}

/// [`dispatch_at_branch`], with what the block's inputs hold on entry.
///
/// `entry_value` answers for a varnode the block reads before writing any
/// byte of it: the constant it holds on every path into the block, or `None`.
/// A compiler hoists a jump table's address out of the loop that dispatches
/// through it (`lea rdx,[rip+TABLE]` before the loop, `movsxd r,[rdx+i*4];
/// add r,rdx; jmp r` inside), and the block-local evaluation alone then sees
/// an unknown register where the table's address is.
///
/// `little_endian`, when given, also lets a read of the low bytes of a loaded
/// table entry keep the entry: AArch64 widens an `ldrh` into `x2` and then
/// reads `w2`'s low half for `sxth`. Which bytes are the low ones depends on
/// the byte order, so without it a partial read knows nothing.
fn dispatch_at_branch_with(
    ops: &[PcodeOp],
    little_endian: Option<bool>,
    entry_value: &dyn Fn(&Varnode) -> Option<u64>,
) -> Option<Dispatch> {
    let mut env: HashMap<VarnodeKey, Dispatch> = HashMap::new();
    // Every write so far, in order: a read sees the last write that touched
    // any of its bytes, and an entry value is only the value of storage no op
    // before the read has touched.
    let mut written: Vec<VarnodeKey> = Vec::new();
    let read = |env: &HashMap<VarnodeKey, Dispatch>, written: &[VarnodeKey], vn: &Varnode| {
        if let Some(value) = const_value(vn) {
            return Dispatch {
                added_const: Some(value),
                ..Dispatch::default()
            };
        }
        let key = varnode_key(vn);
        let Some(last) = written.iter().rev().find(|w| overlaps(**w, key)).copied() else {
            if let Some(value) = entry_value(vn) {
                return Dispatch {
                    added_const: Some(value),
                    ..Dispatch::default()
                };
            }
            return Dispatch {
                index_source: Some(key),
                ..Dispatch::default()
            };
        };
        let value = env.get(&last).copied().unwrap_or_default();
        if last == key {
            return value;
        }
        // The low bytes of a widened table entry are still the entry, as long
        // as none of its own bytes are cut off. Nothing else survives a
        // partial read: an address cut short is some other number.
        let low_part = match little_endian {
            Some(true) => key.1 == last.1,
            Some(false) => {
                key.1.checked_add(u64::from(key.2)) == last.1.checked_add(u64::from(last.2))
            }
            None => false,
        };
        let contained = key.1 >= last.1
            && key.1.saturating_add(u64::from(key.2)) <= last.1.saturating_add(u64::from(last.2));
        match value.entry_width {
            Some(width)
                if low_part
                    && contained
                    && value.table.is_some()
                    && value.added_const.is_none()
                    && value.entry_scale.is_none()
                    && key.2 >= width =>
            {
                Dispatch {
                    // Cut back to its own width, the entry's earlier widening
                    // no longer says how it will be widened next.
                    entry_signed: (key.2 > width).then_some(value.entry_signed).flatten(),
                    ..value
                }
            }
            _ => Dispatch::opaque(),
        }
    };
    // An unknown with nothing known about it: an index, before any scaling.
    let bare_unknown =
        |d: &Dispatch| d.added_const.is_none() && d.table.is_none() && d.index_scale.is_none();

    for op in ops {
        if op.opcode == PcodeOpcode::BranchInd {
            return op.inputs.first().map(|target| read(&env, &written, target));
        }
        let Some(output) = &op.output else {
            continue;
        };
        let value = match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast => op
                .inputs
                .first()
                .map(|input| read(&env, &written, input))
                .unwrap_or_default(),
            PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                let mut value = op
                    .inputs
                    .first()
                    .map(|input| read(&env, &written, input))
                    .unwrap_or_default();
                // The first widening of a loaded entry, before it is scaled,
                // is how the entry is read: `movsxd` signed, `ldrb` unsigned.
                if value.table.is_some()
                    && value.entry_signed.is_none()
                    && value.entry_scale.is_none()
                {
                    value.entry_signed = Some(op.opcode == PcodeOpcode::IntSExt);
                }
                value
            }
            PcodeOpcode::IntAdd if op.inputs.len() == 2 => {
                let lhs = read(&env, &written, &op.inputs[0]);
                let rhs = read(&env, &written, &op.inputs[1]);
                // The side that carries the loaded entry carries its facts.
                let (entry, other) = if lhs.table.is_some() {
                    (lhs, rhs)
                } else {
                    (rhs, lhs)
                };
                // Once an entry is loaded, the only thing a dispatch adds to
                // it is the constant its displacements are from. Anything
                // else -- an unknown register, a masked value, a second load
                // -- is an amount the table does not say, and the target is
                // unknown.
                if lhs.opaque
                    || rhs.opaque
                    || lhs.target_clears_low_bit
                    || rhs.target_clears_low_bit
                    || entry.table.is_some() && !other.is_plain_constant()
                {
                    Dispatch::opaque()
                } else {
                    Dispatch {
                        added_const: match (lhs.added_const, rhs.added_const) {
                            (Some(a), Some(b)) => Some(a.wrapping_add(b)),
                            (Some(a), None) => Some(a),
                            (None, Some(b)) => Some(b),
                            (None, None) => None,
                        },
                        table: lhs.table.or(rhs.table),
                        // `[base + index]` with no multiply is a stride of one.
                        index_scale: lhs.index_scale.or(rhs.index_scale).or_else(|| {
                            (bare_unknown(&lhs) && lhs.index_source.is_some()
                                || bare_unknown(&rhs) && rhs.index_source.is_some())
                            .then_some(1)
                        }),
                        table_scale: lhs.table_scale.or(rhs.table_scale),
                        index_source: match (lhs.index_source, rhs.index_source) {
                            (Some(a), None) | (None, Some(a)) => Some(a),
                            (Some(a), Some(b)) if a == b => Some(a),
                            _ => None,
                        },
                        entry_width: entry.entry_width,
                        entry_signed: entry.entry_signed,
                        entry_scale: entry.entry_scale,
                        target_clears_low_bit: false,
                        opaque: false,
                    }
                }
            }
            PcodeOpcode::IntAnd if op.inputs.len() == 2 => {
                let lhs = read(&env, &written, &op.inputs[0]);
                let rhs = read(&env, &written, &op.inputs[1]);
                let is_absolute_table_target = |value: Dispatch, mask: &Varnode| {
                    value.table.is_some()
                        && value.added_const.is_none()
                        && value.entry_scale.is_none()
                        && !value.opaque
                        && clears_only_low_pointer_bit(mask)
                };
                if is_absolute_table_target(lhs, &op.inputs[1]) {
                    Dispatch {
                        target_clears_low_bit: true,
                        ..lhs
                    }
                } else if is_absolute_table_target(rhs, &op.inputs[0]) {
                    Dispatch {
                        target_clears_low_bit: true,
                        ..rhs
                    }
                } else {
                    Dispatch::opaque()
                }
            }
            // Scaling appears even when it scales by one: an `[base + index*1]`
            // address lifts to an `IntMult` by the constant 1, and treating
            // that as opaque hid the table's address behind an unknown -- which
            // is what it did on `BZ2_decompress`.
            PcodeOpcode::IntMult | PcodeOpcode::IntLeft if op.inputs.len() == 2 => {
                let lhs = read(&env, &written, &op.inputs[0]);
                let rhs = read(&env, &written, &op.inputs[1]);
                let factor = |value: u64| match op.opcode {
                    PcodeOpcode::IntMult => Some(value),
                    _ => (value <= 6).then(|| 1u64 << value),
                };
                match (lhs.added_const, rhs.added_const) {
                    (Some(a), Some(b)) => Dispatch {
                        added_const: match op.opcode {
                            PcodeOpcode::IntMult => Some(a.wrapping_mul(b)),
                            _ => (b < 64).then(|| a.wrapping_shl(b as u32)),
                        },
                        ..Dispatch::default()
                    },
                    // A loaded value scaled by a constant is one of two
                    // things, and only what follows says which: an entry
                    // scaled before the base is added back
                    // (`add x, BASE, w, lsl #2`), or an index read from memory
                    // and scaled into the next table's address (`movzx eax,
                    // byte [rdi+0x28]; jmp [TABLE + rax*8]`). Carry both; the
                    // next load starts a fresh value from the index stride.
                    (None, Some(k)) if lhs.table.is_some() && lhs.entry_scale.is_none() => {
                        Dispatch {
                            entry_scale: factor(k),
                            index_scale: match op.opcode {
                                PcodeOpcode::IntMult => Some(k),
                                _ => factor(k),
                            },
                            ..lhs
                        }
                    }
                    // An unknown scaled by a constant is an index, and its
                    // stride is what tells a table read apart from a plain
                    // pointer load: `mov rax,[rip+X]; jmp rax` has a constant
                    // address and no index at all, and used to pass as a
                    // two-case table whenever `.rodata` at X happened to hold
                    // two values pointing into the function.
                    (None, Some(k)) => Dispatch {
                        index_scale: match op.opcode {
                            PcodeOpcode::IntMult => Some(k),
                            _ => factor(k).map(|f| lhs.index_scale.unwrap_or(1).wrapping_mul(f)),
                        },
                        index_source: lhs.index_source,
                        ..Dispatch::default()
                    },
                    (Some(k), None) if op.opcode == PcodeOpcode::IntMult => Dispatch {
                        index_scale: Some(k),
                        index_source: rhs.index_source,
                        ..Dispatch::default()
                    },
                    _ => Dispatch::opaque(),
                }
            }
            // `Load`'s first input is the space id, the second the address.
            PcodeOpcode::Load if op.inputs.len() == 2 => {
                let addr = read(&env, &written, &op.inputs[1]);
                if addr.opaque {
                    Dispatch::opaque()
                } else {
                    Dispatch {
                        table: addr.added_const,
                        table_scale: addr.index_scale,
                        index_source: addr.index_source,
                        entry_width: Some(output.size),
                        ..Dispatch::default()
                    }
                }
            }
            _ => Dispatch::opaque(),
        };
        written.push(varnode_key(output));
        env.insert(varnode_key(output), value);
    }
    None
}

/// Indirect-branch targets recoverable from an already-decoded function.
///
/// This is the analysis half of the decode fixpoint. Recursive descent cannot
/// enumerate the successors of a computed jump, so a `switch` dispatch leaves
/// every case unreachable and undecoded -- on `bzip2`'s `BZ2_decompress` that
/// was 232 of ~6,000 instructions, and the emitted C had no control flow at
/// all. The decoder is not wrong about what it reaches; it simply cannot know
/// where to go. Only an analysis over decoded code can say, so the caller
/// feeds what this returns back into `additional_decode_entries` and lifts
/// again, to a fixed point.
///
/// Definitions are taken **per block**, which is what makes this answer
/// trustworthy where the in-lift reader is not: during the lift the only
/// available definition of a varnode is the last write to it anywhere decoded
/// so far, and at a dispatch that is routinely a write from an unrelated
/// block -- on `BZ2_decompress` it resolved the jump register to a stack slot
/// 376 bytes into the frame. A compiler-generated dispatch computes its target
/// inside one basic block, and nothing can branch into the middle of a block,
/// so the block's own writes are exactly the definitions that reach its
/// terminator.
pub fn resolve_indirect_branch_targets(
    function: &PcodeFunction,
    entry_address: u64,
    bytes: &[u8],
    memory_context: &DecodeMemoryContext,
    little_endian: bool,
) -> BTreeMap<u64, Vec<u64>> {
    resolve_indirect_branch_dispatches(
        function,
        entry_address,
        bytes,
        memory_context,
        little_endian,
    )
    .into_iter()
    .map(|(source, dispatch)| (source, dispatch.targets))
    .collect()
}

/// One dispatch whose table [`resolve_indirect_branch_dispatches`] read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDispatch {
    /// The table's distinct in-function targets, in table order.
    pub targets: Vec<u64>,
    /// Whether the table was found with facts about the rest of the CFG --
    /// a constant flowing in from another block, or the bound a predecessor's
    /// range check puts on the index -- rather than from the dispatch block
    /// alone. Such a fact holds for the CFG the resolver was shown, and the
    /// decode loop shows it a CFG that is missing every edge it has not found
    /// yet, so the caller re-checks these once the CFG is complete.
    pub depends_on_cfg: bool,
}

/// [`resolve_indirect_branch_targets`], saying for each dispatch whether its
/// answer rests on facts from outside the dispatch block.
///
/// A dispatch block is read on its own first, exactly as it always was. Only
/// when that finds no table does the reader look further: at the constants
/// every path into the block agrees on (conditional constant propagation over
/// the decoded CFG, `fission_pcode_ir`'s analysis), which is where a table
/// address hoisted out of a loop lives; and, for an entry narrower than four
/// bytes, at the range check that guards the index. A byte entry can only be
/// read against a proven bound: every byte value points somewhere near the
/// base, so "read until a target leaves the function" -- what ends a 4- or
/// 8-byte table -- would never end it.
pub fn resolve_indirect_branch_dispatches(
    function: &PcodeFunction,
    entry_address: u64,
    bytes: &[u8],
    memory_context: &DecodeMemoryContext,
    little_endian: bool,
) -> BTreeMap<u64, ResolvedDispatch> {
    // Keyed by the `BranchInd` instruction's own address, not flattened, so
    // the caller can wire each dispatch's *own* targets as its CFG successors
    // (`attach_inferred_indirect_edges`) rather than only seeding the decode
    // worklist with the union of every table in the function. Seeding the
    // worklist alone decodes the case bodies as bytes but leaves them
    // unreachable: nothing connects the `BranchInd` to them, so reachability
    // pruning (or structuring, walking the CFG) never sees them as anything
    // but dead code after a computed jump -- confirmed on a minimal 12-case
    // `switch` reproduction, where the fixed point decoded all 72 case-body
    // instructions but the emitted C still had 4 blocks and one straight-line
    // concatenation of every case, because the fixed point only ever called
    // this for its *flat* return value, never to attach edges.
    let mut found: BTreeMap<u64, ResolvedDispatch> = BTreeMap::new();
    let mut cfg_facts: Option<Option<DispatchCfgFacts<'_>>> = None;
    let instruction_addresses = function
        .blocks
        .iter()
        .flat_map(|block| block.ops.iter().map(|op| op.address))
        .collect();
    let table = TableWindow {
        entry_address,
        bytes,
        memory_context,
        little_endian,
        instruction_addresses,
    };

    for (block_idx, block) in function.blocks.iter().enumerate() {
        let Some(source) = block
            .ops
            .iter()
            .rev()
            .find(|op| op.opcode == PcodeOpcode::BranchInd)
            .map(|op| op.address)
        else {
            continue;
        };
        let Some(local) = dispatch_at_branch(&block.ops) else {
            continue;
        };
        if let Some(targets) = table.read_address_or_displacement_table(local) {
            found.insert(
                source,
                ResolvedDispatch {
                    targets,
                    depends_on_cfg: false,
                },
            );
            continue;
        }
        let Some(facts) = cfg_facts
            .get_or_insert_with(|| DispatchCfgFacts::new(function, little_endian))
            .as_ref()
        else {
            continue;
        };
        let Some(value) = dispatch_at_branch_with(&block.ops, Some(little_endian), &|vn| {
            facts.constant_at_entry(block_idx, vn)
        }) else {
            continue;
        };
        let targets = table.read_address_or_displacement_table(value).or_else(|| {
            let cases = facts.guard_case_count(block_idx, value.index_source?)?;
            table.read_narrow_scaled_table(value, cases)
        });
        if let Some(targets) = targets {
            found.insert(
                source,
                ResolvedDispatch {
                    targets,
                    depends_on_cfg: true,
                },
            );
        }
    }
    found
}

/// Where a post-decode table read may look.
struct TableWindow<'a> {
    entry_address: u64,
    bytes: &'a [u8],
    memory_context: &'a DecodeMemoryContext,
    little_endian: bool,
    instruction_addresses: std::collections::BTreeSet<u64>,
}

impl TableWindow<'_> {
    fn targets_function(&self, target: u64) -> bool {
        internal_byte_offset(self.entry_address, self.bytes.len(), target).is_some()
    }

    /// A table of 4- or 8-byte absolute addresses, or of displacements from
    /// the constant the dispatch adds back. In read-only data it ends when a
    /// target leaves the function; an inline table ends where decoded
    /// instructions resume.
    fn read_address_or_displacement_table(&self, value: Dispatch) -> Option<Vec<u64>> {
        const MAX_JUMP_TABLE_CASES: u64 = 4096;
        if value.opaque {
            return None;
        }
        // The table's own address, from the load the dispatch reads it with.
        let table_base = value.table?;
        // A scaled entry is the narrow-table shape; this reader adds entries
        // to the base as they are.
        if value.entry_scale.is_some_and(|scale| scale != 1) {
            return None;
        }
        // What entries are displacements *from*: the constant the dispatch adds
        // back, when it adds one. GCC uses the table's own address. Absent
        // means the entries are absolute addresses.
        let displacement_base = value.added_const;

        // The stride the dispatch indexed by *is* the entry width. Trying
        // both widths and keeping whichever produced two plausible targets is
        // how a run of unrelated `.rodata` gets accepted as a table.
        let entry_width = value
            .table_scale
            .filter(|scale| *scale == 4 || *scale == 8)
            .and_then(|scale| usize::try_from(scale).ok())?;
        let entry_width_u64 = u64_from_usize(entry_width)?;
        // A branch can read an inline jump table from executable bytes. The
        // ordinary table reader uses read-only sections only; for an in-function
        // table, accept bytes only at non-instruction addresses and only when
        // every decoded target is an instruction start. This lets the exact
        // post-decode expression recover tables the in-lift reader may have
        // truncated after consulting a stale register definition, without
        // treating arbitrary instruction words as table entries.
        let inline_table = readonly_bytes_at(self.memory_context, table_base, entry_width)
            .is_none()
            && internal_byte_offset(self.entry_address, self.bytes.len(), table_base).is_some();
        let mut targets = Vec::new();
        let mut inline_table_terminated = !inline_table;
        for ordinal in 0..MAX_JUMP_TABLE_CASES {
            let Some(entry_addr) = ordinal
                .checked_mul(entry_width_u64)
                .and_then(|delta| table_base.checked_add(delta))
            else {
                break;
            };
            if inline_table && self.instruction_addresses.contains(&entry_addr) {
                inline_table_terminated = true;
                break;
            }
            let raw =
                readonly_bytes_at(self.memory_context, entry_addr, entry_width).or_else(|| {
                    if !inline_table {
                        return None;
                    }
                    let offset =
                        internal_byte_offset(self.entry_address, self.bytes.len(), entry_addr)?;
                    let end = offset.checked_add(entry_width)?;
                    self.bytes.get(offset..end)
                });
            let Some(raw) = raw else { break };
            let target = match displacement_base {
                Some(base) => read_signed_entry(raw, self.little_endian)
                    .and_then(|disp| add_signed_base(base, disp)),
                None => read_unsigned_entry(raw, self.little_endian),
            };
            let Some(target) = target else {
                break;
            };
            let target = if value.target_clears_low_bit {
                target & !1
            } else {
                target
            };
            if inline_table && !self.instruction_addresses.contains(&target) {
                break;
            }
            // A target outside the function is how a table ends: the bytes
            // after it are some other table, or not a table at all.
            if !self.targets_function(target) {
                break;
            }
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
        // One entry proves nothing -- any four readable bytes that happen
        // to point into the function would pass. An inline table must also
        // end exactly where decoded instructions resume; stopping at an
        // invalid target or exhausting the scan is not enough evidence.
        (inline_table_terminated && targets.len() >= 2).then_some(targets)
    }

    /// A table of 1- or 2-byte entries, each widened as the dispatch widens
    /// it, scaled, and added to the dispatch's base: `cases` entries, the
    /// count the index's range check proves. Every entry must land in the
    /// function; one that does not means this is not the table it looks like.
    fn read_narrow_scaled_table(&self, value: Dispatch, cases: u64) -> Option<Vec<u64>> {
        if value.opaque {
            return None;
        }
        let table_base = value.table?;
        let width = value
            .entry_width
            .filter(|width| *width == 1 || *width == 2)?;
        // Indexed by its own width: entry `i` is at `table + i * width`.
        if value.table_scale != Some(u64::from(width)) {
            return None;
        }
        let signed = value.entry_signed?;
        let base = value.added_const?;
        let scale = i128::from(value.entry_scale.unwrap_or(1));
        let width_usize = usize::try_from(width).ok()?;
        let mut targets = Vec::new();
        for ordinal in 0..cases {
            let entry_addr = table_base.checked_add(ordinal.checked_mul(u64::from(width))?)?;
            let raw = readonly_bytes_at(self.memory_context, entry_addr, width_usize)?;
            let unsigned = match (raw, self.little_endian) {
                ([b], _) => u64::from(*b),
                ([a, b], true) => u64::from(u16::from_le_bytes([*a, *b])),
                ([a, b], false) => u64::from(u16::from_be_bytes([*a, *b])),
                _ => return None,
            };
            let entry = if signed {
                let shift = 64 - 8 * width;
                i128::from(((unsigned << shift) as i64) >> shift)
            } else {
                i128::from(unsigned)
            };
            let target = add_signed_base(base, entry.checked_mul(scale)?)?;
            if !self.targets_function(target) {
                return None;
            }
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
        (targets.len() >= 2).then_some(targets)
    }
}

/// CFG-wide facts a dispatch may need, computed once per resolver pass and
/// only when some dispatch block on its own was not enough.
struct DispatchCfgFacts<'a> {
    function: &'a PcodeFunction,
    analysis: fission_pcode_ir::pcode::optimizer::passes::ConditionalConstantAnalysis,
    constants: fission_pcode_ir::pcode::optimizer::passes::ConditionalConstFacts,
    order: fission_pcode_ir::pcode::optimizer::passes::ByteOrder,
    /// Per block, the block its terminating branch's explicit target names.
    branch_target: Vec<Option<usize>>,
    layout: Vec<Option<usize>>,
    predecessors: Vec<Vec<usize>>,
}

impl<'a> DispatchCfgFacts<'a> {
    fn new(function: &'a PcodeFunction, little_endian: bool) -> Option<Self> {
        use fission_pcode_ir::block_cfg::{
            block_terminator_op, build_address_to_index_map, build_layout_fallthrough_map,
            build_predecessor_index_map, build_successor_index_map, resolve_branch_target_index,
        };
        use fission_pcode_ir::pcode::optimizer::passes::{
            AnalysisOutcome, ByteOrder, ConditionalConstConfig, ConditionalConstantAnalysis,
        };
        let order = if little_endian {
            ByteOrder::Little
        } else {
            ByteOrder::Big
        };
        let analysis = ConditionalConstantAnalysis::new(ConditionalConstConfig {
            byte_order: order,
            ..ConditionalConstConfig::default()
        });
        let constants = analysis.analyze(function);
        if constants.outcome != AnalysisOutcome::Converged {
            return None;
        }
        let address_to_index = build_address_to_index_map(function);
        let layout = build_layout_fallthrough_map(function);
        let successors = build_successor_index_map(function, &address_to_index, &layout);
        let predecessors = build_predecessor_index_map(&successors);
        let branch_target = function
            .blocks
            .iter()
            .enumerate()
            .map(|(idx, block)| {
                let term = block_terminator_op(block)?;
                resolve_branch_target_index(
                    function,
                    &address_to_index,
                    idx,
                    term,
                    term.inputs.first()?,
                )
            })
            .collect();
        Some(Self {
            function,
            analysis,
            constants,
            order,
            branch_target,
            layout,
            predecessors,
        })
    }

    fn constant_at_entry(&self, block_idx: usize, vn: &Varnode) -> Option<u64> {
        self.constants.constant_at_entry(block_idx, vn, self.order)
    }

    /// How many table entries the range check guarding `index` proves can be
    /// read: `n` when the dispatch block is entered for exactly the index
    /// values `0..n`.
    ///
    /// The check is the conditional branch that ends the dispatch block's
    /// only predecessor, one edge into the dispatch and the other elsewhere.
    /// Rather than recognise the flag arithmetic each ISA lifts a compare to,
    /// the condition is *evaluated*: the ops after the predecessor's last
    /// write to the index run from a state holding only the index, once per
    /// value. A check that reads anything else is unknown and proves nothing.
    /// Values `0..=4096` are tried exhaustively and a spread of large and
    /// sign-boundary values after them, so a signed compare (which admits
    /// "negative" indices) is refused rather than read as a bound.
    fn guard_case_count(&self, dispatch_idx: usize, index: VarnodeKey) -> Option<u64> {
        use fission_pcode_ir::block_cfg::block_terminator_op;
        const EXHAUSTIVE: u64 = 4096;
        let [guard_idx] = self.predecessors.get(dispatch_idx)?.as_slice() else {
            return None;
        };
        let guard = self.function.blocks.get(*guard_idx)?;
        let term = block_terminator_op(guard)?;
        if term.opcode != PcodeOpcode::CBranch || term.inputs.len() != 2 {
            return None;
        }
        let term_pos = guard.ops.iter().position(|op| std::ptr::eq(op, term))?;
        let taken = self.branch_target.get(*guard_idx).copied().flatten();
        let fallthrough = self.layout.get(*guard_idx).copied().flatten();
        let dispatch_on_taken = match (
            taken == Some(dispatch_idx),
            fallthrough == Some(dispatch_idx),
        ) {
            (true, false) => true,
            (false, true) => false,
            _ => return None,
        };
        let mut start = guard.ops[..term_pos]
            .iter()
            .rposition(|op| {
                op.output
                    .as_ref()
                    .is_some_and(|out| overlaps(varnode_key(out), index))
            })
            .map_or(0, |last_write| last_write + 1);
        let mut seed = Varnode {
            space_id: index.0,
            offset: index.1,
            size: index.2,
            is_constant: false,
            constant_val: 0,
        };
        // An index the guard block last wrote by widening a narrower value
        // (`x16 = zext(w16 - 0x61)`) holds only what that value can: seeding
        // the wide register freely would hand the compare `0x1_0000_0000`,
        // whose low half passes a 32-bit range check. Seed the value being
        // widened instead, and evaluate from the widening on.
        while let Some(at) = start.checked_sub(1) {
            let widen = &guard.ops[at];
            let widens_seed = matches!(
                widen.opcode,
                PcodeOpcode::IntZExt | PcodeOpcode::IntSExt | PcodeOpcode::Copy
            ) && widen.output.as_ref() == Some(&seed);
            match widen.inputs.as_slice() {
                [source] if widens_seed && !source.is_constant && source.size <= seed.size => {
                    seed = source.clone();
                    start = at;
                }
                _ => break,
            }
        }
        let ops = &guard.ops[start..term_pos];
        let size_mask = if seed.size >= 8 {
            u64::MAX
        } else {
            (1u64 << (8 * seed.size)) - 1
        };
        let enters_dispatch = |value: u64| -> Option<bool> {
            let cond = self.analysis.value_after_ops(
                self.function,
                ops,
                &[(seed.clone(), value & size_mask)],
                &term.inputs[1],
            )?;
            Some((cond != 0) == dispatch_on_taken)
        };
        // The values that enter the dispatch must be exactly `0..cases`.
        let mut cases = None;
        for value in 0..=EXHAUSTIVE {
            match (enters_dispatch(value)?, cases) {
                (true, None) => {}
                (false, None) => cases = Some(value),
                (true, Some(_)) => return None,
                (false, Some(_)) => {}
            }
        }
        let cases = cases?;
        let high = size_mask >> 1;
        for value in [
            EXHAUSTIVE + 1,
            0xffff,
            0x1_0000,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            0x1_0000_0000,
            high,
            high.wrapping_add(1),
            size_mask,
            size_mask.wrapping_sub(1),
        ] {
            // A sample the seed's width folds back into the range already
            // tried says nothing new.
            let value = value & size_mask;
            if value > EXHAUSTIVE && enters_dispatch(value)? {
                return None;
            }
        }
        (cases >= 2).then_some(cases)
    }
}

/// Wires each `BranchInd` at a key address in `inferred_edges` to the block
/// starting at each of its listed targets, as that block's CFG successors.
///
/// Used internally by the lift's own in-lift table inference (weak: only
/// "the last write to this varnode anywhere decoded so far" is available
/// mid-lift, see [`jump_table_targets_from`]'s doc comment). Also exposed for
/// [`resolve_indirect_branch_targets`]'s caller: that function runs *after* a
/// full decode, with real per-block definitions, and is the one that reliably
/// finds a table's targets -- but finding them and decoding their bytes is
/// not the same as the dispatch actually branching to them. Without also
/// calling this on the result, the target blocks exist (seeded into
/// `additional_decode_entries`, decoded) but are unreachable: nothing
/// connects the `BranchInd` to them, so structuring sees a dead-ended
/// computed jump and every case body after it as orphaned straight-line code.
pub fn attach_inferred_indirect_edges(
    function: &mut PcodeFunction,
    inferred_edges: &BTreeMap<u64, Vec<u64>>,
) {
    if inferred_edges.is_empty() {
        return;
    }

    // First block per start address: a block split inside one instruction
    // (see `split_blocks_at_inner_conditional_exits`) shares its start with
    // the piece before it, and a branch to the address enters the first.
    let mut block_start_to_index = BTreeMap::new();
    for block in &function.blocks {
        block_start_to_index
            .entry(block.start_address)
            .or_insert(block.index);
    }
    let source_to_block_index = function
        .blocks
        .iter()
        .filter_map(|block| {
            block
                .ops
                .iter()
                .rev()
                .find(|op| op.opcode == PcodeOpcode::BranchInd)
                .map(|op| (op.address, block.index))
        })
        .collect::<BTreeMap<_, _>>();

    for (source, targets) in inferred_edges {
        let Some(source_idx) = source_to_block_index.get(source).copied() else {
            continue;
        };
        let Some(block) = function
            .blocks
            .iter_mut()
            .find(|block| block.index == source_idx)
        else {
            continue;
        };
        // The CFG builder wires every `BranchInd` to the function-wide union of
        // indirect targets (it cannot know which dispatch owns which target
        // before the fixed point has run), so a function with two switches
        // gives each dispatcher the other's case bodies as well. A dispatch
        // whose own targets were resolved owns exactly those successors.
        let mut own = Vec::new();
        for target in targets {
            let Some(target_idx) = block_start_to_index.get(target).copied() else {
                continue;
            };
            if !own.contains(&target_idx) {
                own.push(target_idx);
            }
        }
        if !own.is_empty() {
            block.successors = own;
        }
    }
}

/// Re-read every dispatch in `cfg_dependent` on `final_function` with all of
/// `discovered_edges` wired. They stand only together: when the function has
/// an indirect branch that is not in `discovered_edges`, or any of them no
/// longer reads the same, all of them are removed from `discovered_edges`.
/// With no final decode there is no complete CFG to check against, so they
/// are all removed too. Returns the removed sources.
///
/// Removing a dispatch from the map only stops *these* edges being attached.
/// Its targets are still decode entries, and the CFG builder wires every
/// `BranchInd` to the union of those, so the caller must also drop the
/// targets nothing else claims and [`detach_indirect_edges`] the dispatch.
pub fn confirm_cfg_dependent_dispatches(
    final_function: Option<&PcodeFunction>,
    discovered_edges: &mut BTreeMap<u64, Vec<u64>>,
    cfg_dependent: &std::collections::BTreeSet<u64>,
    entry_address: u64,
    bytes: &[u8],
    memory_context: &DecodeMemoryContext,
    little_endian: bool,
) -> std::collections::BTreeSet<u64> {
    if cfg_dependent.is_empty() {
        return std::collections::BTreeSet::new();
    }
    // A constant at a block's entry is the value on every path the CFG shows.
    // An indirect branch whose own targets were not resolved is a path it does
    // not show: the CFG builder wires it to the union of every indirect target
    // in the function, but its real targets may be elsewhere, write the base
    // and loop back. So with one in the function no outside fact holds.
    let confirmed = final_function
        .filter(|function| unresolved_indirect_branches(function, discovered_edges).is_empty())
        .map(|function| {
            let mut complete = function.clone();
            attach_inferred_indirect_edges(&mut complete, discovered_edges);
            resolve_indirect_branch_dispatches(
                &complete,
                entry_address,
                bytes,
                memory_context,
                little_endian,
            )
        });
    let as_set = |targets: &[u64]| {
        targets
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
    };
    let every_one_holds = cfg_dependent.iter().all(|source| {
        confirmed
            .as_ref()
            .and_then(|confirmed| confirmed.get(source))
            .zip(discovered_edges.get(source))
            .is_some_and(|(again, found)| as_set(&again.targets) == as_set(found))
    });
    if every_one_holds {
        return std::collections::BTreeSet::new();
    }
    // The check read every table on a CFG carrying all of these edges. Once
    // one of them is wrong its dispatch's targets are unknown, which is the
    // unresolved branch above: the others' entry constants were read on a
    // CFG missing that dispatch's real paths, so none of them holds either.
    for source in cfg_dependent {
        discovered_edges.remove(source);
    }
    cfg_dependent.clone()
}

/// The `BranchInd` sources in `function` whose own targets are not in
/// `resolved`: each is wired to the function-wide union of indirect targets,
/// which says nothing about where it really goes.
pub fn unresolved_indirect_branches(
    function: &PcodeFunction,
    resolved: &BTreeMap<u64, Vec<u64>>,
) -> std::collections::BTreeSet<u64> {
    function
        .blocks
        .iter()
        .filter_map(|block| {
            block
                .ops
                .iter()
                .rev()
                .find(|op| op.opcode == PcodeOpcode::BranchInd)
                .map(|op| op.address)
        })
        .filter(|source| !resolved.contains_key(source))
        .collect()
}

/// Leave the dispatches at `sources` with no successors: their targets are
/// not known, so they must not inherit the function-wide union of indirect
/// targets the CFG builder gives every `BranchInd`.
pub fn detach_indirect_edges(
    function: &mut PcodeFunction,
    sources: &std::collections::BTreeSet<u64>,
) {
    if sources.is_empty() {
        return;
    }
    for block in &mut function.blocks {
        let dispatches = block
            .ops
            .iter()
            .rev()
            .find(|op| op.opcode == PcodeOpcode::BranchInd)
            .is_some_and(|op| sources.contains(&op.address));
        if dispatches {
            block.successors.clear();
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(super) fn var(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: 1,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    pub(super) fn op(
        seq_num: u32,
        address: u64,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    #[test]
    fn conditional_terminal_instruction_preserves_instruction_fallthrough() {
        let ops = vec![
            op(
                0,
                0x1000,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(2, 8), var(0x20, 1)],
            ),
            op(1, 0x1000, PcodeOpcode::Return, None, vec![var(0x10, 4)]),
        ];

        assert!(instruction_cbranch_exits_to_fallthrough(&ops, 0x1004));
    }

    #[test]
    fn conditional_terminal_instruction_keeps_internal_branch_local() {
        let ops = vec![
            op(
                0,
                0x1000,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(1, 8), var(0x20, 1)],
            ),
            op(1, 0x1000, PcodeOpcode::Return, None, vec![var(0x10, 4)]),
        ];

        assert!(!instruction_cbranch_exits_to_fallthrough(&ops, 0x1004));
    }

    #[test]
    fn conditional_terminal_instruction_handles_single_terminal_without_length_fallback() {
        let ops = vec![op(0, 0x1000, PcodeOpcode::Return, None, vec![var(0x10, 4)])];

        assert!(!instruction_cbranch_exits_to_fallthrough(&ops, 0x1004));
    }

    #[test]
    fn aarch64_madd_lift_preserves_addend_dataflow() {
        let frontend =
            RuntimeSleighFrontend::new_for_language("AARCH64").expect("AARCH64 frontend");
        let bytes = [0x00, 0x20, 0x0a, 0x1b];
        let (ops, len) = frontend
            .decode_and_lift_with_len(&bytes, 0x100034)
            .expect("decode madd");

        assert_eq!(len, 4);
        assert!(
            ops.iter().any(|op| op.opcode == PcodeOpcode::IntMult),
            "MADD must multiply the first two operands"
        );
        assert!(
            ops.iter().any(|op| op.opcode == PcodeOpcode::IntAdd),
            "MADD must add the accumulator operand"
        );
    }

    /// The float-rounding p-code operations an AArch64 instruction word lifts to.
    fn aarch64_fcvt_rounding_ops(word: u32) -> Vec<PcodeOpcode> {
        let frontend =
            RuntimeSleighFrontend::new_for_language("AARCH64").expect("AARCH64 frontend");
        let (ops, len) = frontend
            .decode_and_lift_with_len(&word.to_le_bytes(), 0x100000)
            .unwrap_or_else(|error| panic!("lift {word:#010x}: {error:#}"));
        assert_eq!(len, 4);
        assert!(
            ops.iter().any(|op| op.opcode == PcodeOpcode::FloatTrunc),
            "{word:#010x} must still convert to an integer: {ops:#?}"
        );
        ops.iter()
            .map(|op| op.opcode)
            .filter(|opcode| {
                matches!(
                    opcode,
                    PcodeOpcode::FloatFloor | PcodeOpcode::FloatCeil | PcodeOpcode::FloatRound
                )
            })
            .collect()
    }

    #[test]
    fn aarch64_fcvt_rounding_mode_selects_the_float_rounding_operation() {
        use PcodeOpcode::{FloatCeil, FloatFloor};
        // `fcvt<mode>s w0, s0` (scalar, single precision to 32-bit integer) and
        // `fcvt<mode>s s0, s0` (the SIMD scalar form), one word per rounding mode.
        // Upstream lifts every mode to a bare `trunc`; only round-toward-zero is.
        // Ties to even (N) and ties away (A) are exact (#1056): N floors the
        // operand and half the floor (the parity test), A floors |x|.
        let cases: [(&str, u32, &[PcodeOpcode]); 10] = [
            ("fcvtms w0, s0", 0x1e30_0000, &[FloatFloor]),
            ("fcvtps w0, s0", 0x1e28_0000, &[FloatCeil]),
            ("fcvtns w0, s0", 0x1e20_0000, &[FloatFloor, FloatFloor]),
            ("fcvtas w0, s0", 0x1e24_0000, &[FloatFloor]),
            ("fcvtzs w0, s0", 0x1e38_0000, &[]),
            ("fcvtms s0, s0", 0x5e21_b800, &[FloatFloor]),
            ("fcvtps s0, s0", 0x5ea1_a800, &[FloatCeil]),
            ("fcvtns s0, s0", 0x5e21_a800, &[FloatFloor, FloatFloor]),
            ("fcvtas s0, s0", 0x5e21_c800, &[FloatFloor]),
            ("fcvtzs s0, s0", 0x5ea1_b800, &[]),
        ];
        for (name, word, expected) in cases {
            assert_eq!(
                aarch64_fcvt_rounding_ops(word),
                expected,
                "{name} ({word:#010x})"
            );
        }
    }

    #[test]
    fn aarch64_fcvt_vector_rounds_every_lane() {
        use PcodeOpcode::{FloatCeil, FloatFloor};
        // `fcvtms v0.4s, v0.4s` and `fcvtps v0.4s, v0.4s`: one rounding per lane.
        assert_eq!(
            aarch64_fcvt_rounding_ops(0x4e21_b800),
            [FloatFloor; 4],
            "fcvtms v0.4s"
        );
        assert_eq!(
            aarch64_fcvt_rounding_ops(0x4ea1_a800),
            [FloatCeil; 4],
            "fcvtps v0.4s"
        );
    }

    /// Every float operation an AArch64 instruction word lifts to, in p-code order.
    fn aarch64_float_ops(word: u32) -> Vec<PcodeOpcode> {
        let frontend =
            RuntimeSleighFrontend::new_for_language("AARCH64").expect("AARCH64 frontend");
        let (ops, len) = frontend
            .decode_and_lift_with_len(&word.to_le_bytes(), 0x100000)
            .unwrap_or_else(|error| panic!("lift {word:#010x}: {error:#}"));
        assert_eq!(len, 4);
        ops.iter()
            .map(|op| op.opcode)
            .filter(|opcode| {
                matches!(
                    opcode,
                    PcodeOpcode::FloatFloor
                        | PcodeOpcode::FloatCeil
                        | PcodeOpcode::FloatRound
                        | PcodeOpcode::FloatTrunc
                        | PcodeOpcode::FloatInt2Float
                )
            })
            .collect()
    }

    #[test]
    fn aarch64_frint_rounds_to_a_float_not_to_an_integer() {
        use PcodeOpcode::{FloatCeil, FloatFloor, FloatRound};
        // `frint<mode> s0, s0`. FRINT rounds to an integral *float*; upstream lifted
        // every mode to FLOAT_TRUNC, a float-to-integer conversion. Ties to even
        // (N, and I/X under the default FPCR) is built from floor(x) and an
        // evenness test on floor(floor(x) / 2); toward zero picks ceil or floor
        // by the sign, so no mode goes through an integer (#1064).
        let cases: [(&str, u32, &[PcodeOpcode]); 7] = [
            ("frintm s0, s0", 0x1e25_4000, &[FloatFloor]),
            ("frintp s0, s0", 0x1e24_c000, &[FloatCeil]),
            ("frintn s0, s0", 0x1e24_4000, &[FloatFloor, FloatFloor]),
            ("frinta s0, s0", 0x1e26_4000, &[FloatRound]),
            ("frinti s0, s0", 0x1e27_c000, &[FloatFloor, FloatFloor]),
            ("frintx s0, s0", 0x1e27_4000, &[FloatFloor, FloatFloor]),
            ("frintz s0, s0", 0x1e25_c000, &[FloatFloor, FloatCeil]),
        ];
        for (name, word, expected) in cases {
            assert_eq!(aarch64_float_ops(word), expected, "{name} ({word:#010x})");
        }
    }

    #[test]
    fn aarch64_frint_vector_rounds_every_lane() {
        use PcodeOpcode::{FloatCeil, FloatFloor};
        // `frintm v0.4s, v0.4s`, `frintp v0.4s, v0.4s`, `frintz v0.4s, v0.4s`.
        assert_eq!(
            aarch64_float_ops(0x4e21_9800),
            [FloatFloor; 4],
            "frintm v0.4s"
        );
        assert_eq!(
            aarch64_float_ops(0x4ea1_8800),
            [FloatCeil; 4],
            "frintp v0.4s"
        );
        assert_eq!(
            aarch64_float_ops(0x4ea1_9800),
            [FloatFloor, FloatCeil].repeat(4),
            "frintz v0.4s"
        );
    }

    /// The 64-bit register value an AArch64 load word leaves behind when its
    /// memory read returns `loaded`. Only the ops that carry the loaded value
    /// (`Load`, `Copy`, `IntSExt`, `IntZExt`) are evaluated; the value is the
    /// last 8-byte register written from it, so a pre/post-index writeback of
    /// the base (an `IntAdd` of an unknown register) does not count.
    fn aarch64_loaded_register_value(word: u32, loaded: u64) -> u64 {
        let frontend =
            RuntimeSleighFrontend::new_for_language("AARCH64").expect("AARCH64 frontend");
        let (ops, len) = frontend
            .decode_and_lift_with_len(&word.to_le_bytes(), 0x100000)
            .unwrap_or_else(|error| panic!("lift {word:#010x}: {error:#}"));
        assert_eq!(len, 4);
        let mask = |size: u32| u64::MAX >> (64 - 8 * size.min(8));
        let key = |vn: &Varnode| (vn.space_id, vn.offset, vn.size);
        let mut known = HashMap::new();
        let mut written = None;
        for op in &ops {
            let Some(out) = &op.output else { continue };
            let input = op.inputs.first().and_then(|vn| {
                if vn.is_constant {
                    Some(vn.offset & mask(vn.size))
                } else {
                    known.get(&key(vn)).copied()
                }
            });
            let value = match (op.opcode, input) {
                (PcodeOpcode::Load, _) => loaded & mask(out.size),
                (PcodeOpcode::Copy | PcodeOpcode::IntZExt, Some(v)) => v & mask(out.size),
                (PcodeOpcode::IntSExt, Some(v)) => {
                    let bits = 64 - 8 * op.inputs[0].size;
                    (((v << bits) as i64 >> bits) as u64) & mask(out.size)
                }
                _ => {
                    known.remove(&key(out));
                    continue;
                }
            };
            known.insert(key(out), value);
            if fission_pcode_ir::space::is_register_space_id(out.space_id) && out.size == 8 {
                written = Some(value);
            }
        }
        written.unwrap_or_else(|| panic!("{word:#010x} writes no X register: {ops:#?}"))
    }

    #[test]
    fn aarch64_signed_byte_and_halfword_loads_into_w_zero_the_upper_half() {
        // The W forms sign-extend to 32 bits and, like every W write, zero
        // bits 63:32 (Arm ARM: `X[t, 32] = SignExtend(data, 32)`). Upstream
        // sign-extended to 64 bits, and zero-extended the ldursb/ldtrsb byte.
        // Values checked on an Apple M4 by running each instruction natively.
        let w_forms: [(&str, u32, u64, u64); 12] = [
            ("ldrsb w0, [x1]", 0x39c0_0020, 0x80, 0xffff_ff80),
            ("ldrsh w0, [x1]", 0x79c0_0020, 0x8000, 0xffff_8000),
            ("ldursb w0, [x1]", 0x38c0_0020, 0x80, 0xffff_ff80),
            ("ldursh w0, [x1]", 0x78c0_0020, 0x8000, 0xffff_8000),
            ("ldrsb w0, [x1, #1]!", 0x38c0_1c20, 0x80, 0xffff_ff80),
            ("ldrsh w0, [x1, #2]!", 0x78c0_2c20, 0x8000, 0xffff_8000),
            ("ldrsb w0, [x1], #1", 0x38c0_1420, 0x80, 0xffff_ff80),
            ("ldrsh w0, [x1], #2", 0x78c0_2420, 0x8000, 0xffff_8000),
            ("ldtrsb w0, [x1]", 0x38c0_0820, 0x80, 0xffff_ff80),
            ("ldtrsh w0, [x1]", 0x78c0_0820, 0x8000, 0xffff_8000),
            ("ldrsb w0, [x1, x2]", 0x38e2_6820, 0x80, 0xffff_ff80),
            ("ldrsh w0, [x1, x2]", 0x78e2_6820, 0x8000, 0xffff_8000),
        ];
        // The X forms sign-extend to 64 bits and are unchanged.
        let x_forms: [(&str, u32, u64, u64); 4] = [
            ("ldrsb x0, [x1]", 0x3980_0020, 0x80, 0xffff_ffff_ffff_ff80),
            ("ldrsh x0, [x1]", 0x7980_0020, 0x8000, 0xffff_ffff_ffff_8000),
            ("ldursb x0, [x1]", 0x3880_0020, 0x80, 0xffff_ffff_ffff_ff80),
            (
                "ldrsw x0, [x1]",
                0xb980_0020,
                0x8000_0000,
                0xffff_ffff_8000_0000,
            ),
        ];
        for (name, word, loaded, expected) in w_forms.into_iter().chain(x_forms) {
            assert_eq!(
                aarch64_loaded_register_value(word, loaded),
                expected,
                "{name} ({word:#010x}) loading {loaded:#x}"
            );
        }
        // A positive value is unchanged by either extension.
        assert_eq!(aarch64_loaded_register_value(0x79c0_0020, 0x7fff), 0x7fff);
    }

    #[test]
    fn aarch64_ands_immediate_decodes_repeated_high_bit_mask() {
        let frontend =
            RuntimeSleighFrontend::new_for_language("AARCH64").expect("AARCH64 frontend");
        // `ands x5, x3, #0xCCCCCCCCCCCCCCCC` uses a mask assembled by
        // multiplying a 32-bit word by 0x1_0000_0001 in the SLA pattern.
        let bytes = [0x65, 0xe4, 0x02, 0xf2];
        let (ops, len) = frontend
            .decode_and_lift_with_len(&bytes, 0x100000)
            .expect("decode and lift AArch64 ANDS immediate");

        assert_eq!(len, 4);
        assert!(ops.iter().any(|op| op.opcode == PcodeOpcode::IntAnd));
        assert!(
            ops.iter().flat_map(|op| &op.inputs).any(|input| {
                input.is_constant && input.size == 8 && input.offset == 0xCCCC_CCCC_CCCC_CCCC
            }),
            "expected lifted p-code to retain the full repeated mask: {ops:#?}"
        );
    }

    #[test]
    fn aarch64_udiv_madd_function_lift_preserves_accumulator_path() {
        let frontend =
            RuntimeSleighFrontend::new_for_language("AARCH64").expect("AARCH64 frontend");
        let bytes = [
            0xa8, 0x99, 0x99, 0x52, 0x49, 0x01, 0x80, 0x52, 0x2a, 0xa7, 0x80, 0x52, 0x88, 0x99,
            0xb9, 0x72, 0x08, 0x7c, 0xa8, 0x9b, 0x08, 0xfd, 0x63, 0xd3, 0x08, 0x81, 0x09, 0x1b,
            0xe9, 0xdd, 0x97, 0x52, 0xa9, 0xd5, 0xbb, 0x72, 0x09, 0x00, 0x09, 0x4a, 0x08, 0x05,
            0x00, 0x11, 0x28, 0x09, 0xc8, 0x1a, 0x09, 0x6c, 0x89, 0x13, 0x08, 0x20, 0x0a, 0x1b,
            0xea, 0x1d, 0x80, 0x52, 0xaa, 0x15, 0xa0, 0x72, 0x0a, 0x00, 0x0a, 0x4a, 0x29, 0x01,
            0x0a, 0x0b, 0x08, 0x01, 0x00, 0x4a, 0x00, 0x7d, 0x09, 0x1b, 0x08, 0x00, 0x00, 0x90,
            0x00, 0x01, 0x00, 0xb9, 0xc0, 0x03, 0x5f, 0xd6,
        ];
        let function = frontend
            .lift_raw_pcode_function(&bytes, 0x100000)
            .expect("lift function");

        assert!(function.blocks.iter().any(|block| {
            block
                .ops
                .iter()
                .any(|op| op.address == 0x100034 && op.opcode == PcodeOpcode::IntAdd)
        }));
    }

    #[test]
    fn template_source_evidence_key_names_sla_construct_tpl() {
        assert_eq!(
            template_source_evidence_key(crate::compiler::CompiledTemplateSource::SpecDerived),
            "sla_construct_tpl"
        );
    }

    #[test]
    fn internal_byte_offsets_use_checked_width_conversions() {
        assert_eq!(internal_byte_offset(0x1000, 4, 0x1002), Some(2));
        assert_eq!(internal_byte_offset(0x1000, 4, 0x1004), None);
        assert_eq!(internal_byte_offset(u64::MAX - 1, 4, u64::MAX), Some(1));
        assert_eq!(checked_slice_end(usize::MAX, 1, usize::MAX), None);
    }

    #[test]
    fn const_eval_rejects_oversized_left_shift_counts() {
        let output = var(0x10, 8);
        let left_shift = op(
            0,
            0x1000,
            PcodeOpcode::IntLeft,
            Some(output.clone()),
            vec![
                Varnode::constant(1, 8),
                Varnode::constant(i64::from(u32::MAX) + 1, 8),
            ],
        );
        let defs = HashMap::from([(output.clone(), &left_shift)]);

        assert_eq!(eval_const_expr(&output, &defs, 0), None);
    }

    #[test]
    fn delay_slot_lifting_preserves_ops_and_resolves_internal_labels() {
        for (lang_id, bytes, expected_op) in [
            (
                "MIPS:BE:32:default",
                [0x03u8, 0xe0, 0x00, 0x08, 0x00, 0xa4, 0x10, 0x21],
                PcodeOpcode::IntAdd,
            ),
            (
                "MIPS:LE:32:default",
                [0x08u8, 0x00, 0xe0, 0x03, 0x21, 0x10, 0xa4, 0x00],
                PcodeOpcode::IntAdd,
            ),
            (
                "MIPS:BE:32:default",
                [0x03u8, 0xe0, 0x00, 0x08, 0x00, 0x23, 0x10, 0x0a],
                PcodeOpcode::CBranch,
            ),
            (
                "sparc:BE:32:default",
                [0x81u8, 0xc3, 0xe0, 0x08, 0x90, 0x02, 0x40, 0x08],
                PcodeOpcode::IntAdd,
            ),
            (
                "sparc:BE:32:default",
                [0x81u8, 0xc3, 0xe0, 0x08, 0x91, 0x66, 0x80, 0x0a],
                PcodeOpcode::CBranch,
            ),
        ] {
            let frontend = RuntimeSleighFrontend::new_for_language(lang_id)
                .unwrap_or_else(|e| panic!("init {lang_id}: {e}"));
            let func = frontend
                .lift_raw_pcode_function(&bytes, 0x100000)
                .unwrap_or_else(|e| panic!("lift {lang_id}: {e}"));
            assert!(
                func.blocks
                    .iter()
                    .flat_map(|b| b.ops.iter())
                    .any(|op| op.opcode == expected_op),
                "{lang_id} delay slot op {:?} missing in {:?}",
                expected_op,
                func.blocks
            );
        }
    }

    /// Alpha `lda r1, 16(r31)` exports `*[const]:8 val` (`disp_regz`): the
    /// value, not memory at it. The lifter lowers the dereference, so no
    /// consumer sees a LOAD from the const space (the emulator refuses one).
    #[test]
    fn alpha_lda_with_the_zero_register_lowers_its_const_dereference() {
        // lda r1, 0x10(r31) ; ret
        let bytes: Vec<u8> = [0x203f_0010u32, 0x6bfa_8001]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let frontend = RuntimeSleighFrontend::new_for_language("21264:LE:64:unix")
            .expect("init 21264:LE:64:unix");
        let func = frontend
            .lift_raw_pcode_function(&bytes, 0x100000)
            .expect("lift lda");
        let ops: Vec<_> = func.blocks.iter().flat_map(|b| b.ops.iter()).collect();
        assert!(
            !ops.iter().any(|op| op.opcode == PcodeOpcode::Load
                && op
                    .inputs
                    .first()
                    .is_some_and(|v| v.is_constant && v.constant_val == 0)),
            "lda must not emit a Load from the const space: {ops:?}"
        );
        assert!(
            ops.iter()
                .any(|op| op.address == 0x100000 && op.opcode == PcodeOpcode::Copy),
            "lda copies its value: {ops:?}"
        );
    }

    /// A conditional branch with a delay slot falls through past the slot
    /// (MIPS32 Vol. II, BEQ: the target is taken "after the instruction in the
    /// delay slot is executed"; the not-taken path continues after the slot).
    /// The branch's p-code already holds the slot's ops, so the slot must not
    /// also be lifted as the fall-through's first instruction: that ran it
    /// twice on the not-taken path (`a2 + 4` printed for `a2 + 3`).
    #[test]
    fn conditional_branch_falls_through_past_its_delay_slot() {
        // beq a0,a1,+0x18 ; addiu a2,a2,1 (slot) ; addiu v0,a2,2 ; jr ra ; nop
        // nop ; jr ra ; addiu v0,a2,4 (slot)
        let words: [u32; 8] = [
            0x1085_0005,
            0x24c6_0001,
            0x24c2_0002,
            0x03e0_0008,
            0,
            0,
            0x03e0_0008,
            0x24c2_0004,
        ];
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let frontend = RuntimeSleighFrontend::new_for_language("MIPS:LE:32:default")
            .expect("init MIPS:LE:32:default");
        let func = frontend
            .lift_raw_pcode_function(&bytes, 0x100000)
            .expect("lift beq");
        let starts: Vec<u64> = func.blocks.iter().map(|b| b.start_address).collect();
        assert!(
            !starts.contains(&0x100004),
            "slot lifted as a block: {starts:x?}"
        );
        assert!(
            starts.contains(&0x100008),
            "no fall-through block: {starts:x?}"
        );
        let slot_adds = func
            .blocks
            .iter()
            .flat_map(|b| b.ops.iter())
            .filter(|op| {
                op.opcode == PcodeOpcode::IntAdd
                    && op.output.as_ref() == op.inputs.first()
                    && op
                        .inputs
                        .get(1)
                        .is_some_and(|v| v.is_constant && v.constant_val == 1)
            })
            .count();
        assert_eq!(
            slot_adds, 1,
            "the slot's addiu runs once: {:?}",
            func.blocks
        );
    }

    #[test]
    fn ppc64_rldic_const_deref_and_isel_lift_cleanly() {
        // rldic 4, 4, 63, 0 (BE) followed by blr
        let be = RuntimeSleighFrontend::new_for_language("PowerPC:BE:64:default")
            .expect("init PowerPC:BE:64:default");
        let be_func = be
            .lift_raw_pcode_function(&[0x78, 0x84, 0xf8, 0x0a, 0x4e, 0x80, 0x00, 0x20], 0x100000)
            .expect("lift rldic");
        let ops: Vec<_> = be_func.blocks.iter().flat_map(|b| b.ops.iter()).collect();
        assert!(
            !ops.iter().any(|op| op.opcode == PcodeOpcode::Load
                && op
                    .inputs
                    .first()
                    .is_some_and(|v| v.is_constant && v.constant_val == 0)),
            "rldic must not emit Load from const space: {ops:?}"
        );

        // iselgt 3, 4, 5 (LE) followed by blr
        let le = RuntimeSleighFrontend::new_for_language("PowerPC:LE:64:default")
            .expect("init PowerPC:LE:64:default");
        let le_func = le
            .lift_raw_pcode_function(&[0x5e, 0x28, 0x64, 0x7c, 0x20, 0x00, 0x80, 0x4e], 0x100000)
            .expect("lift iselgt");
        assert!(
            le_func
                .blocks
                .iter()
                .flat_map(|b| b.ops.iter())
                .any(|op| op.opcode == PcodeOpcode::CBranch),
            "iselgt should lift conditional branch semantics"
        );
    }

    #[test]
    fn loongarch64_rotate_and_shift64_use_logical_rotate_and_6bit_mask() {
        let la64 = RuntimeSleighFrontend::new_for_language("Loongarch:LE:64:lp64d")
            .expect("init Loongarch:LE:64:lp64d");
        // rotri.w $a2, $a0, 25 ; ret
        let rotri = la64
            .lift_raw_pcode_function(&[0x86, 0xe4, 0x4c, 0x00, 0x20, 0x00, 0x00, 0x4c], 0x100000)
            .expect("lift rotri.w");
        let rotri_ops: Vec<_> = rotri.blocks.iter().flat_map(|b| b.ops.iter()).collect();
        assert!(
            rotri_ops
                .iter()
                .any(|op| op.opcode == PcodeOpcode::IntRight),
            "rotri.w must use logical right shift: {rotri_ops:?}"
        );
        assert!(
            !rotri_ops
                .iter()
                .any(|op| op.opcode == PcodeOpcode::IntSRight),
            "rotri.w must not use arithmetic right shift: {rotri_ops:?}"
        );

        // srli.d $a0, $a0, 37 ; ret -> 0x00459484 (LE: 84 94 45 00)
        let srli = la64
            .lift_raw_pcode_function(&[0x84, 0x94, 0x45, 0x00, 0x20, 0x00, 0x00, 0x4c], 0x100000)
            .expect("lift srli.d");
        let srli_ops: Vec<_> = srli.blocks.iter().flat_map(|b| b.ops.iter()).collect();
        assert!(
            srli_ops.iter().any(|op| op
                .inputs
                .iter()
                .any(|v| v.is_constant && v.constant_val == 0x3f)),
            "srli.d must mask imm10_6 with 0x3f: {srli_ops:?}"
        );
    }
}

impl RuntimeSleighFrontend {
    pub fn lift_raw_pcode_function(
        &self,
        bytes: &[u8],
        entry_address: u64,
    ) -> Result<PcodeFunction> {
        Ok(self
            .lift_raw_pcode_function_with_contract(
                bytes,
                entry_address,
                DEFAULT_FUNCTION_INSTRUCTION_LIMIT,
            )?
            .function)
    }

    pub fn lift_raw_pcode_function_with_contract(
        &self,
        bytes: &[u8],
        entry_address: u64,
        instruction_limit: usize,
    ) -> Result<DecodedPcodeFunction> {
        self.lift_raw_pcode_function_with_decode_contract(
            bytes,
            entry_address,
            DecodeContract::strict_function(instruction_limit),
        )
    }

    pub fn lift_raw_pcode_function_with_decode_contract(
        &self,
        bytes: &[u8],
        entry_address: u64,
        contract: DecodeContract,
    ) -> Result<DecodedPcodeFunction> {
        self.lift_raw_pcode_function_with_decode_contract_and_memory_context(
            bytes,
            entry_address,
            contract,
            &DecodeMemoryContext::default(),
        )
    }

    pub fn lift_raw_pcode_function_with_decode_contract_and_memory_context(
        &self,
        bytes: &[u8],
        entry_address: u64,
        contract: DecodeContract,
        memory_context: &DecodeMemoryContext,
    ) -> Result<DecodedPcodeFunction> {
        self.lift_raw_pcode_function_with_context_and_memory_context(
            bytes,
            entry_address,
            contract,
            memory_context,
            None,
        )
    }

    pub fn lift_raw_pcode_function_with_context_and_memory_context(
        &self,
        bytes: &[u8],
        entry_address: u64,
        contract: DecodeContract,
        memory_context: &DecodeMemoryContext,
        initial_context_override: Option<PackedContextOverride>,
    ) -> Result<DecodedPcodeFunction> {
        self.lift_raw_pcode_function_impl(
            bytes,
            entry_address,
            contract,
            memory_context,
            initial_context_override,
            None,
            false,
            None,
        )
    }

    pub fn lift_raw_pcode_function_capturing_seed(
        &self,
        bytes: &[u8],
        entry_address: u64,
        contract: DecodeContract,
        memory_context: &DecodeMemoryContext,
        initial_context_override: Option<PackedContextOverride>,
    ) -> Result<(DecodedPcodeFunction, RawDecodeSeed)> {
        let mut seed = RawDecodeSeed::new(self, bytes, entry_address);
        let decoded = self.lift_raw_pcode_function_impl(
            bytes,
            entry_address,
            contract,
            memory_context,
            initial_context_override,
            Some(&mut seed),
            true,
            None,
        )?;
        Ok((decoded, seed))
    }

    pub fn lift_raw_pcode_function_with_seed(
        &self,
        bytes: &[u8],
        entry_address: u64,
        contract: DecodeContract,
        memory_context: &DecodeMemoryContext,
        initial_context_override: Option<PackedContextOverride>,
        seed: Option<RawDecodeSeed>,
    ) -> Result<DecodedPcodeFunction> {
        let mut seed = seed.filter(|seed| seed.matches(self, bytes, entry_address));
        self.lift_raw_pcode_function_impl(
            bytes,
            entry_address,
            contract,
            memory_context,
            initial_context_override,
            seed.as_mut(),
            false,
            None,
        )
    }

    /// Lift as [`Self::lift_raw_pcode_function_with_context_and_memory_context`]
    /// (capturing a [`RawDecodeSeed`] when `capture_seed`), and also return
    /// the instructions this lift decoded itself, with the bytes each read,
    /// for an [`InstructionReuse`].
    pub fn lift_raw_pcode_function_recording(
        &self,
        bytes: &[u8],
        entry_address: u64,
        contract: DecodeContract,
        memory_context: &DecodeMemoryContext,
        initial_context_override: Option<PackedContextOverride>,
        capture_seed: bool,
    ) -> Result<(
        DecodedPcodeFunction,
        Option<RawDecodeSeed>,
        InstructionRecords,
    )> {
        let mut seed = capture_seed.then(|| RawDecodeSeed::new(self, bytes, entry_address));
        let mut records = InstructionRecords::default();
        let decoded = self.lift_raw_pcode_function_impl(
            bytes,
            entry_address,
            contract,
            memory_context,
            initial_context_override,
            seed.as_mut(),
            capture_seed,
            Some(&mut records),
        )?;
        Ok((decoded, seed, records))
    }

    fn lift_raw_pcode_function_impl(
        &self,
        bytes: &[u8],
        entry_address: u64,
        contract: DecodeContract,
        memory_context: &DecodeMemoryContext,
        initial_context_override: Option<PackedContextOverride>,
        mut seed: Option<&mut RawDecodeSeed>,
        capture: bool,
        mut records: Option<&mut InstructionRecords>,
    ) -> Result<DecodedPcodeFunction> {
        if bytes.is_empty() {
            bail!("No function bytes available at 0x{:x}", entry_address);
        }
        if contract.instruction_limit == 0 {
            bail!("instruction_limit must be > 0");
        }

        let little_endian = !matches!(
            registry::runtime_variant_for_entry_ref(&self.entry)
                .ok()
                .map(|variant| variant.endian),
            Some(RuntimeEndian::Big)
        );

        let mut decoded = BTreeMap::<u64, Vec<PcodeOp>>::new();
        let mut decoded_instruction_records = BTreeMap::<u64, DecodedInstruction>::new();
        let mut decoded_contexts = BTreeMap::<u64, PackedContextOverride>::new();
        let mut instruction_lengths = BTreeMap::<u64, u64>::new();
        let mut template_sources = BTreeMap::<u64, String>::new();
        let mut decode_counts = HashMap::<u64, usize>::new();
        let mut inferred_indirect_edges = BTreeMap::<u64, Vec<u64>>::new();
        let mut template_source_counts = BTreeMap::<String, usize>::new();
        let base_context_override = initial_context_override;
        let flow_masks = self.flowing_context_masks();
        let mut context_overrides = BTreeMap::<u64, PackedContextOverride>::new();
        if let Some(override_bits) = initial_context_override {
            context_overrides.insert(entry_address, override_bits);
        }
        let mut queue = VecDeque::from([entry_address]);
        queue.extend(memory_context.additional_decode_entries.iter().copied());
        let mut stop_reason = DecodeStopReason::InputExhausted;

        while let Some(current) = queue.pop_front() {
            let pending_at_current = context_overrides.get(&current).copied();
            let context_override = match (base_context_override, pending_at_current) {
                (Some(base), Some(pending)) => Some(base.merge_override(pending)),
                (Some(base), None) => Some(base),
                (None, Some(pending)) => Some(pending),
                (None, None) => None,
            };

            let current_override_val = context_override.unwrap_or_default();
            if decoded.contains_key(&current) {
                if decoded_contexts.get(&current).copied().unwrap_or_default()
                    == current_override_val
                {
                    continue;
                }
            }

            let count = decode_counts.entry(current).or_insert(0);
            if *count >= 16 {
                continue;
            }
            *count += 1;

            if !decoded.contains_key(&current) && decoded.len() >= contract.instruction_limit {
                stop_reason = DecodeStopReason::InstructionLimit;
                break;
            }

            let Some(offset) = internal_byte_offset(entry_address, bytes.len(), current) else {
                continue;
            };
            let remaining = &bytes[offset..];

            decoded_contexts.insert(current, current_override_val);
            let reused = if capture {
                None
            } else {
                seed.as_mut()
                    .and_then(|s| s.take(current, context_override))
            };
            let raw = match reused {
                Some(raw) => raw,
                None => {
                    let reads = spine::compiled_table::LiftReads::default();
                    let raw = self
                        .decode_instruction_and_lift_reading_in_window(
                            remaining,
                            current,
                            bytes,
                            entry_address,
                            context_override,
                            records.is_some().then_some(&reads),
                            Some(&decoded_contexts),
                        )
                        .map_err(|err| anyhow!("decode failed at 0x{:x}: {:#}", current, err))?;
                    if let Some(records) = records.as_deref_mut() {
                        if let Some(prefix) =
                            reads.reproducible_prefix(raw.0.length, remaining.len())
                        {
                            records.push(
                                current,
                                context_override,
                                &remaining[..prefix],
                                raw.0.clone(),
                            );
                        }
                    }
                    raw
                }
            };
            if capture {
                if let Some(seed) = seed.as_mut() {
                    seed.record(current, context_override, &raw);
                }
            }
            let (instruction, mut ins_ops, decoded_len, details) = raw;

            if decoded_len == 0 {
                bail!("decoder returned zero length at 0x{:x}", current);
            }
            let step = usize::try_from(decoded_len)?;
            if step > remaining.len() {
                bail!(
                    "decoded length {} exceeds available bytes {} at 0x{:x}",
                    step,
                    remaining.len(),
                    current
                );
            }

            // Remove old template source from counts if re-decoding
            if let Some(old_source) = template_sources.remove(&current) {
                if let Some(c) = template_source_counts.get_mut(&old_source) {
                    *c = c.saturating_sub(1);
                }
            }
            if let Some(source) = details.template_source {
                let src_key = template_source_evidence_key(source).to_string();
                *template_source_counts.entry(src_key.clone()).or_insert(0) += 1;
                template_sources.insert(current, src_key);
            }

            decoded_instruction_records.insert(current, instruction);
            // The flow length is the instruction plus the delay-slot instructions
            // its p-code already contains (`RuntimeExecutionDetails::delay_slot_bytes`,
            // the one fact the emulator's fall-through reads too): the fall-through
            // is past the slot, so the slot never runs a second time on its own.
            let flow_len = decoded_len
                .checked_add(u64::from(details.delay_slot_bytes))
                .ok_or_else(|| anyhow!("delay-slot flow length overflows at 0x{:x}", current))?;
            instruction_lengths.insert(current, flow_len);

            let terminal = ins_ops
                .last()
                .is_some_and(|op| contract.is_terminal_control_flow(op.opcode));
            let last_opcode = ins_ops.last().map(|op| op.opcode);
            let direct_target = ins_ops.last().and_then(direct_pcode_branch_target);
            let fallthrough = checked_instruction_fallthrough(current, flow_len)?;

            let cbranch_exits_to_fallthrough =
                instruction_cbranch_exits_to_fallthrough(&ins_ops, fallthrough);

            let mut next_flowing = pending_at_current.and_then(|p| p.retain_flow_mask(flow_masks));
            for &(target_addr, word_index, mask, value) in &details.pending_context_commits {
                if target_addr == current {
                    let flow_word = flow_masks.get(word_index as usize).copied().unwrap_or(0);
                    let flow_mask = mask & flow_word;
                    if flow_mask != 0 {
                        let entry = next_flowing.get_or_insert_with(PackedContextOverride::default);
                        entry.merge_commit_word(word_index, flow_mask, value)?;
                    }
                }
            }

            // Flowing context at a join. One address decodes under one
            // context, so predecessors that flow different values for the same
            // bit cannot all be honoured. The rule: each predecessor's flowed
            // bits are merged into the target's override as that predecessor
            // is processed (queue order from the entry, so deterministic); a
            // bit two predecessors disagree on takes the value of the one
            // processed last, and a change re-queues the target so it is
            // decoded again under the merged context (at most 16 decodes per
            // address). A predecessor that flows nothing leaves the target's
            // flowed bits as they are. Pinned by
            // `flowing_context_conflict_at_a_join_takes_the_last_predecessor`.
            let mut propagate_edge = |target: u64, queue: &mut VecDeque<u64>| {
                if let Some(flow) = next_flowing {
                    let entry = context_overrides.entry(target).or_default();
                    let old_entry = *entry;
                    *entry = entry.merge_override(flow);
                    if *entry != old_entry && !queue.contains(&target) {
                        queue.push_back(target);
                    }
                }
                enqueue_internal_target(queue, entry_address, bytes.len(), target);
            };

            match last_opcode {
                Some(PcodeOpcode::Branch) => {
                    if let Some(target) = direct_target {
                        propagate_edge(target, &mut queue);
                    }
                    if cbranch_exits_to_fallthrough {
                        propagate_edge(fallthrough, &mut queue);
                    }
                }
                Some(PcodeOpcode::CBranch) => {
                    if let Some(target) = direct_target {
                        propagate_edge(target, &mut queue);
                    }
                    propagate_edge(fallthrough, &mut queue);
                }
                Some(PcodeOpcode::Return) => {
                    if cbranch_exits_to_fallthrough {
                        propagate_edge(fallthrough, &mut queue);
                    } else if stop_reason != DecodeStopReason::IndirectBranchHalt {
                        stop_reason = DecodeStopReason::TerminalControlFlow;
                    }
                }
                Some(PcodeOpcode::BranchInd) => {
                    if cbranch_exits_to_fallthrough {
                        propagate_edge(fallthrough, &mut queue);
                    }
                    if contract.stop_at_indirect_branch {
                        if !cbranch_exits_to_fallthrough {
                            stop_reason = DecodeStopReason::IndirectBranchHalt;
                        }
                    } else if let Some(branch_target) =
                        ins_ops.last().and_then(|op| op.inputs.first())
                    {
                        let inferred_targets = infer_branchind_jump_table_targets(
                            branch_target,
                            &decoded,
                            &ins_ops,
                            current,
                            entry_address,
                            bytes,
                            memory_context,
                            little_endian,
                        );
                        if !inferred_targets.is_empty() {
                            inferred_indirect_edges.insert(current, inferred_targets.clone());
                        }
                        for target in inferred_targets {
                            propagate_edge(target, &mut queue);
                        }
                    }
                }
                _ if !terminal => {
                    propagate_edge(fallthrough, &mut queue);
                }
                _ => {}
            }

            // Apply explicit target commits after flowing edge propagation so a
            // commit directly targeting `fallthrough` (e.g. `globalset(inst_next, ...)`)
            // or a jump target overrides any previously flowed bits.
            for (target_addr, word_index, mask, value) in &details.pending_context_commits {
                if *target_addr == current {
                    continue;
                }
                let entry = context_overrides.entry(*target_addr).or_default();
                let old_entry = *entry;
                entry.merge_commit_word(*word_index, *mask, *value)?;
                if *entry != old_entry
                    && (decoded.contains_key(target_addr) || queue.contains(target_addr))
                    && !queue.contains(target_addr)
                {
                    // Re-decode only a target control flow already reaches.
                    // A context commit from an instruction with no fall-through
                    // (`blink`, `bx lr`, `ret`) names inst_next textually but
                    // does not make the following bytes reachable.
                    queue.push_back(*target_addr);
                }
            }

            decoded.insert(current, ins_ops);
        }

        let mut reachable = BTreeSet::new();
        let mut reach_queue = VecDeque::from([entry_address]);
        reach_queue.extend(memory_context.additional_decode_entries.iter().copied());
        while let Some(addr) = reach_queue.pop_front() {
            if reachable.contains(&addr) {
                continue;
            }
            if let Some(ins_ops) = decoded.get(&addr) {
                reachable.insert(addr);
                let terminal = ins_ops
                    .last()
                    .is_some_and(|op| contract.is_terminal_control_flow(op.opcode));
                let last_opcode = ins_ops.last().map(|op| op.opcode);
                let direct_target = ins_ops.last().and_then(direct_pcode_branch_target);
                let flow_len = *instruction_lengths
                    .get(&addr)
                    .ok_or_else(|| anyhow!("missing instruction length for 0x{:x}", addr))?;
                let fallthrough = checked_instruction_fallthrough(addr, flow_len)?;
                let cbranch_exits_to_fallthrough =
                    instruction_cbranch_exits_to_fallthrough(ins_ops, fallthrough);

                match last_opcode {
                    Some(PcodeOpcode::Branch) => {
                        if let Some(target) = direct_target {
                            if internal_byte_offset(entry_address, bytes.len(), target).is_some() {
                                reach_queue.push_back(target);
                            }
                        }
                        if cbranch_exits_to_fallthrough
                            && internal_byte_offset(entry_address, bytes.len(), fallthrough)
                                .is_some()
                        {
                            reach_queue.push_back(fallthrough);
                        }
                    }
                    Some(PcodeOpcode::CBranch) => {
                        if let Some(target) = direct_target {
                            if internal_byte_offset(entry_address, bytes.len(), target).is_some() {
                                reach_queue.push_back(target);
                            }
                        }
                        if internal_byte_offset(entry_address, bytes.len(), fallthrough).is_some() {
                            reach_queue.push_back(fallthrough);
                        }
                    }
                    Some(PcodeOpcode::Return) => {
                        if cbranch_exits_to_fallthrough {
                            if internal_byte_offset(entry_address, bytes.len(), fallthrough)
                                .is_some()
                            {
                                reach_queue.push_back(fallthrough);
                            }
                        }
                    }
                    Some(PcodeOpcode::BranchInd) => {
                        if cbranch_exits_to_fallthrough
                            && internal_byte_offset(entry_address, bytes.len(), fallthrough)
                                .is_some()
                        {
                            reach_queue.push_back(fallthrough);
                        }
                        if !contract.stop_at_indirect_branch {
                            if let Some(targets) = inferred_indirect_edges.get(&addr) {
                                for &target in targets {
                                    if internal_byte_offset(entry_address, bytes.len(), target)
                                        .is_some()
                                    {
                                        reach_queue.push_back(target);
                                    }
                                }
                            }
                        }
                    }
                    _ if !terminal => {
                        if internal_byte_offset(entry_address, bytes.len(), fallthrough).is_some() {
                            reach_queue.push_back(fallthrough);
                        }
                    }
                    _ => {}
                }
            }
        }

        decoded.retain(|addr, _| reachable.contains(addr));
        decoded_instruction_records.retain(|addr, _| reachable.contains(addr));
        inferred_indirect_edges.retain(|addr, _| reachable.contains(addr));
        template_sources.retain(|addr, _| reachable.contains(addr));
        instruction_lengths.retain(|addr, _| reachable.contains(addr));
        template_source_counts.clear();
        for src in template_sources.values() {
            *template_source_counts.entry(src.clone()).or_insert(0) += 1;
        }

        let mut reachable_instruction_addresses: Vec<u64> = reachable.iter().copied().collect();
        reachable_instruction_addresses.sort_unstable();
        let reachable_instruction_lengths = instruction_lengths.clone();
        let retained_inferred_indirect_edges = inferred_indirect_edges.clone();

        let instruction_count = decoded.len();
        let mut ops = Vec::new();
        let mut op_hosts = Vec::new();
        let mut global_seq: u32 = 0;
        for (host_addr, mut ins_ops) in decoded {
            for op in &mut ins_ops {
                op.seq_num = global_seq;
                global_seq = global_seq
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("p-code seq_num overflowed"))?;
                op_hosts.push(host_addr);
            }
            ops.extend(ins_ops);
        }

        if ops.is_empty() {
            bail!("failed to decode any instruction at 0x{:x}", entry_address);
        }

        let mut indirect_targets: BTreeSet<u64> = inferred_indirect_edges
            .values()
            .flatten()
            .copied()
            .collect();
        indirect_targets.extend(memory_context.jump_table_targets.iter().copied());
        // `additional_decode_entries`' own doc comment already promises this:
        // seeding it is supposed to be "required for a block to survive into
        // the final PcodeFunction", but surviving decode and reachability
        // pruning is not surviving into a block of its *own* -- without also
        // being a block leader here, a seeded address that decode reaches by
        // falling straight through from the previous one merges into that
        // block's linear instruction run instead of starting a new block.
        // That is exactly what a jump-table's case bodies do: dense,
        // contiguous, no gaps between them -- so a fixed point that resolved
        // a 12-case dispatch correctly (`resolve_indirect_branch_targets`,
        // `attach_inferred_indirect_edges`) still rendered one straight-line
        // block concatenating every case, because none of the 12 targets
        // were ever block leaders to begin with; there was nothing for the
        // attached successor edges to point at. Applies uniformly to the
        // other current use of `additional_decode_entries` too (LSDA landing
        // pads), which are exactly as much "a distinct entry point, not a
        // fallthrough continuation" as a switch case is.
        indirect_targets.extend(memory_context.additional_decode_entries.iter().copied());
        let indirect_targets_for_snapshot = indirect_targets.clone();

        let cfg_hints = InstructionCfgHints::from_memory_context(memory_context);

        let mut function = PcodeFunction {
            blocks: build_cfg_blocks_with_hosts(
                entry_address,
                &reachable_instruction_addresses,
                &reachable_instruction_lengths,
                ops,
                &op_hosts,
                &indirect_targets,
                &retained_inferred_indirect_edges,
                &cfg_hints,
            ),
        };
        attach_inferred_indirect_edges(&mut function, &inferred_indirect_edges);
        function
            .validate()
            .map_err(|err| RuntimeSleighError::InvalidPcodeShape {
                language: self.entry.entry_id.clone(),
                reason: err.to_string(),
            })?;

        Ok(DecodedPcodeFunction {
            function,
            instructions: decoded_instruction_records.into_values().collect(),
            decoded_instructions: instruction_count,
            stop_reason,
            template_source_counts,
            reachable_instruction_addresses,
            instruction_lengths: reachable_instruction_lengths,
            inferred_indirect_edges: retained_inferred_indirect_edges,
            indirect_targets: indirect_targets_for_snapshot,
        })
    }
}

#[cfg(test)]
mod scaled_offset_table_tests {
    use super::tests::{op, var};
    use super::{branchind_scaled_offset_table, scaled_offset_table_targets, ScaledOffsetTable};
    use super::{PcodeOp, PcodeOpcode, Varnode};

    /// ARM Thumb-2 `tbh [pc, r5]` at 0x8028164, as SLEIGH lifts it.
    ///
    /// The table sits at 0x8028190 -- the instruction's address plus four --
    /// and the target is `base + 2 * halfword[base + 2 * index]`. Note that
    /// `t` is written three times: the table address, the loaded entry, then
    /// the scaled offset. A last-write-wins definition map resolves the
    /// load's own address operand to the write that comes *after* it, which
    /// is why this shape needs position-aware lookup.
    fn tbh_ops() -> Vec<PcodeOp> {
        let at = 0x8028164;
        let t = var(0x1b1b00, 4);
        let half = var(0x1b1f00, 2);
        let scaled = var(0x1b2300, 4);
        let pc = var(0x5c, 4);
        let base = Varnode::constant(0x8028190, 4);
        vec![
            op(
                0,
                at,
                PcodeOpcode::Copy,
                Some(t.clone()),
                vec![var(0x34, 4)],
            ),
            op(
                1,
                at,
                PcodeOpcode::IntMult,
                Some(var(0x1b1c00, 4)),
                vec![t.clone(), Varnode::constant(2, 4)],
            ),
            op(
                2,
                at,
                PcodeOpcode::IntAdd,
                Some(t.clone()),
                vec![base.clone(), var(0x1b1c00, 4)],
            ),
            op(
                3,
                at,
                PcodeOpcode::Load,
                Some(half.clone()),
                vec![Varnode::constant(3, 8), t.clone()],
            ),
            op(4, at, PcodeOpcode::IntZExt, Some(t.clone()), vec![half]),
            op(
                5,
                at,
                PcodeOpcode::IntMult,
                Some(scaled.clone()),
                vec![t, Varnode::constant(2, 4)],
            ),
            op(
                6,
                at,
                PcodeOpcode::IntAdd,
                Some(pc.clone()),
                vec![base, scaled],
            ),
            op(7, at, PcodeOpcode::BranchInd, None, vec![pc]),
        ]
    }

    #[test]
    fn a_tbh_dispatch_is_recognised_as_a_scaled_offset_table() {
        let ops = tbh_ops();
        let target = ops.last().expect("branchind").inputs[0].clone();
        assert_eq!(
            branchind_scaled_offset_table(&ops, &target),
            Some(ScaledOffsetTable {
                table_base: 0x8028190,
                target_base: 0x8028190,
                entry_width: 2,
                scale: 2,
            })
        );
    }

    #[test]
    fn entries_are_halved_offsets_from_the_table_base() {
        // Two entries, then a third that points back into the table itself --
        // which is the table ending and code beginning, not a case.
        let mut bytes = vec![0u8; 0x2000];
        let table_at = 0x8028190 - 0x8028164;
        let put = |bytes: &mut Vec<u8>, index: usize, value: u16| {
            bytes[table_at + index * 2..table_at + index * 2 + 2]
                .copy_from_slice(&value.to_le_bytes());
        };
        put(&mut bytes, 0, 0x10); // -> base + 0x20
        put(&mut bytes, 1, 0x18); // -> base + 0x30
        put(&mut bytes, 2, 0x02); // -> base + 4, inside the table
        let table = ScaledOffsetTable {
            table_base: 0x8028190,
            target_base: 0x8028190,
            entry_width: 2,
            scale: 2,
        };
        assert_eq!(
            scaled_offset_table_targets(table, 0x8028164, &bytes, true, 256),
            vec![0x80281b0, 0x80281c0]
        );
    }

    #[test]
    fn a_target_outside_the_decode_window_ends_the_walk() {
        // The window is what the caller can actually decode; an entry past it
        // is not a case this pass can hand back.
        let mut bytes = vec![0u8; 0x40];
        let table_at = 0x8028190 - 0x8028164;
        bytes[table_at..table_at + 2].copy_from_slice(&0x4000u16.to_le_bytes());
        let table = ScaledOffsetTable {
            table_base: 0x8028190,
            target_base: 0x8028190,
            entry_width: 2,
            scale: 2,
        };
        assert!(scaled_offset_table_targets(table, 0x8028164, &bytes, true, 256).is_empty());
    }
}

#[cfg(test)]
#[path = "lift_dispatch_cfg_tests.rs"]
mod dispatch_cfg_tests;

#[cfg(test)]
mod dispatch_tests {
    use super::*;

    fn vn(space_id: u64, offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn konst(value: u64) -> Varnode {
        Varnode {
            space_id: 0,
            offset: value,
            size: 8,
            is_constant: true,
            constant_val: value as i64,
        }
    }

    fn op(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode,
            address: 0,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    /// The x86-64 GCC `-O0` dispatch, as p-code:
    ///
    /// ```text
    /// lea    rdx,[rax*4]          ; index * 4
    /// lea    rax,[rip+TABLE]
    /// mov    eax,DWORD PTR [rdx+rax*1]
    /// cdqe
    /// lea    rdx,[rip+TABLE]
    /// add    rax,rdx
    /// jmp    rax
    /// ```
    fn gcc_displacement_dispatch(table: u64) -> Vec<PcodeOp> {
        let index = vn(2, 0x100, 8);
        let scaled = vn(4, 0x10, 8);
        let base = vn(4, 0x20, 8);
        let addr = vn(4, 0x30, 8);
        let entry = vn(4, 0x40, 8);
        let target = vn(4, 0x50, 8);
        vec![
            op(
                PcodeOpcode::IntMult,
                Some(scaled.clone()),
                vec![index, konst(4)],
            ),
            op(PcodeOpcode::Copy, Some(base.clone()), vec![konst(table)]),
            op(
                PcodeOpcode::IntAdd,
                Some(addr.clone()),
                vec![scaled, base.clone()],
            ),
            op(PcodeOpcode::Load, Some(entry.clone()), vec![konst(3), addr]),
            op(
                PcodeOpcode::IntSExt,
                Some(entry.clone()),
                vec![entry.clone()],
            ),
            op(PcodeOpcode::IntAdd, Some(target.clone()), vec![entry, base]),
            op(PcodeOpcode::BranchInd, None, vec![target]),
        ]
    }

    #[test]
    fn a_displacement_dispatch_names_its_table_and_its_base() {
        let value = dispatch_at_branch(&gcc_displacement_dispatch(0x1e494))
            .expect("the block ends in BranchInd");
        assert_eq!(value.table, Some(0x1e494), "table address");
        assert_eq!(value.added_const, Some(0x1e494), "displacement base");
        assert_eq!(
            value.table_scale,
            Some(4),
            "entry width, from the index stride"
        );
    }

    /// `mov rax,[rip+X]; jmp rax` -- a pointer, not a table. It has a constant
    /// address and no index, and accepting it as a two-case table is how
    /// `.rodata` that happens to hold two in-function values sent the decoder
    /// into the middle of an instruction.
    #[test]
    fn a_plain_pointer_load_is_not_a_table() {
        let slot = vn(4, 0x10, 8);
        let ops = vec![
            op(
                PcodeOpcode::Load,
                Some(slot.clone()),
                vec![konst(3), konst(0x20e90)],
            ),
            op(PcodeOpcode::BranchInd, None, vec![slot]),
        ];
        let value = dispatch_at_branch(&ops).expect("the block ends in BranchInd");
        assert_eq!(value.table, Some(0x20e90), "the address is still visible");
        assert_eq!(
            value.table_scale, None,
            "but with no index the reader must refuse it"
        );
    }

    /// A block with no computed jump has nothing to say.
    #[test]
    fn a_block_without_an_indirect_branch_reports_nothing() {
        let out = vn(4, 0x10, 8);
        let ops = vec![op(PcodeOpcode::Copy, Some(out), vec![konst(7)])];
        assert!(dispatch_at_branch(&ops).is_none());
    }

    /// Scaling by one is still scaling: `[base + index*1]` lifts to an
    /// `IntMult` by the constant 1, and treating that as opaque hid the table.
    #[test]
    fn a_stride_of_one_still_leaves_the_base_visible() {
        let index = vn(2, 0x100, 8);
        let scaled = vn(4, 0x10, 8);
        let base = vn(4, 0x20, 8);
        let addr = vn(4, 0x30, 8);
        let entry = vn(4, 0x40, 8);
        let ops = vec![
            op(PcodeOpcode::Copy, Some(base.clone()), vec![konst(0x1000)]),
            op(
                PcodeOpcode::IntMult,
                Some(scaled.clone()),
                vec![base, konst(1)],
            ),
            op(
                PcodeOpcode::IntMult,
                Some(addr.clone()),
                vec![index, konst(8)],
            ),
            op(
                PcodeOpcode::IntAdd,
                Some(addr.clone()),
                vec![addr.clone(), scaled],
            ),
            op(PcodeOpcode::Load, Some(entry.clone()), vec![konst(3), addr]),
            op(PcodeOpcode::BranchInd, None, vec![entry]),
        ];
        let value = dispatch_at_branch(&ops).expect("the block ends in BranchInd");
        assert_eq!(value.table, Some(0x1000));
        assert_eq!(value.table_scale, Some(8));
    }

    /// Index scaling via bit shift (e.g. `shl index, 2` on ARM/RISC-V/x86)
    /// must be recognized as scaling by `1 << shift`.
    #[test]
    fn shift_based_index_scaling_recovers_table_and_stride() {
        let index = vn(2, 0x100, 8);
        let scaled = vn(4, 0x10, 8);
        let base = vn(4, 0x20, 8);
        let addr = vn(4, 0x30, 8);
        let entry = vn(4, 0x40, 8);
        let ops = vec![
            op(PcodeOpcode::Copy, Some(base.clone()), vec![konst(0x40000)]),
            // index << 2 -> scale of 4
            op(
                PcodeOpcode::IntLeft,
                Some(scaled.clone()),
                vec![index, konst(2)],
            ),
            op(PcodeOpcode::IntAdd, Some(addr.clone()), vec![base, scaled]),
            op(PcodeOpcode::Load, Some(entry.clone()), vec![konst(3), addr]),
            op(PcodeOpcode::BranchInd, None, vec![entry]),
        ];
        let value = dispatch_at_branch(&ops).expect("the block ends in BranchInd");
        assert_eq!(value.table, Some(0x40000));
        assert_eq!(value.table_scale, Some(4));
    }

    /// When a block ends with BranchInd followed by trailing operations
    /// (e.g. delay slots, stack adjustments), `attach_inferred_indirect_edges`
    /// must still connect the block to its inferred indirect successors.
    #[test]
    fn attach_inferred_indirect_edges_connects_blocks_with_trailing_ops() {
        let entry = vn(4, 0x40, 8);
        let block0 = PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::BranchInd,
                    output: None,
                    inputs: vec![entry],
                    address: 0x1004,
                    asm_mnemonic: None,
                },
                // Trailing op (e.g. delay slot op or cleanup)
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    output: Some(vn(4, 0x50, 8)),
                    inputs: vec![konst(0)],
                    address: 0x1008,
                    asm_mnemonic: None,
                },
            ],
            successors: Vec::new(),
        };
        let block1 = PcodeBasicBlock {
            index: 1,
            start_address: 0x2000,
            ops: Vec::new(),
            successors: Vec::new(),
        };
        let block2 = PcodeBasicBlock {
            index: 2,
            start_address: 0x2050,
            ops: Vec::new(),
            successors: Vec::new(),
        };
        let mut func = PcodeFunction {
            blocks: vec![block0, block1, block2],
        };
        let mut edges = BTreeMap::new();
        // The BranchInd is at address 0x1004
        edges.insert(0x1004, vec![0x2000, 0x2050]);

        attach_inferred_indirect_edges(&mut func, &edges);

        assert_eq!(func.blocks[0].successors, vec![1, 2]);
    }

    /// A function with two switches: the CFG builder gave each `BranchInd` the
    /// union of every indirect target, so each dispatcher also reached the
    /// other switch's case bodies. Attaching a dispatch's own resolved
    /// targets must leave it with exactly those successors.
    #[test]
    fn attach_inferred_indirect_edges_replaces_the_broadcast_union_with_the_dispatchs_own_targets()
    {
        let dispatch = |index: u32, start: u64, at: u64| PcodeBasicBlock {
            index,
            start_address: start,
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::BranchInd,
                output: None,
                inputs: vec![vn(4, 0x40, 8)],
                address: at,
                asm_mnemonic: None,
            }],
            // What `build_instruction_cfg_snapshot` produces: the union.
            successors: vec![2, 3, 4, 5],
        };
        let leaf = |index: u32, start: u64| PcodeBasicBlock {
            index,
            start_address: start,
            ops: Vec::new(),
            successors: Vec::new(),
        };
        let mut func = PcodeFunction {
            blocks: vec![
                dispatch(0, 0x1000, 0x1004),
                dispatch(1, 0x1100, 0x1104),
                leaf(2, 0x2000),
                leaf(3, 0x2050),
                leaf(4, 0x3000),
                leaf(5, 0x3050),
            ],
        };
        let edges = BTreeMap::from([
            (0x1004, vec![0x2000, 0x2050]),
            (0x1104, vec![0x3000, 0x3050]),
        ]);

        attach_inferred_indirect_edges(&mut func, &edges);

        assert_eq!(func.blocks[0].successors, vec![2, 3]);
        assert_eq!(func.blocks[1].successors, vec![4, 5]);
    }
}

#[cfg(test)]
mod raw_seed_lift_tests {
    use super::*;

    /// A SLEIGH `goto <label>` names an op of its own instruction, and Ghidra
    /// emits that destination in the constant space as a signed op delta
    /// (`LabelSymbol::getVarnode`). Every consumer reads it that way: it is how
    /// they tell an instruction-internal skip from a machine branch. If the
    /// lifter turns the delta into a code-space varnode instead, `csel`'s skip
    /// reads as "branch to address 2" and the decompiler prints a call to it.
    #[test]
    fn instruction_internal_label_branches_are_constant_space_op_deltas() {
        let cases: [(&str, &[u8]); 3] = [
            // cmp w0,#0 ; csel w0,wzr,w8,mi ; ret
            (
                "AARCH64",
                &[
                    0x1f, 0x00, 0x00, 0x71, 0xe0, 0x43, 0x88, 0x1a, 0xc0, 0x03, 0x5f, 0xd6,
                ],
            ),
            // tzcnt eax,eax ; ret   and   bsf eax,eax ; ret
            ("x86-64", &[0xf3, 0x0f, 0xbc, 0xc0, 0xc3]),
            ("x86-64", &[0x0f, 0xbc, 0xc0, 0xc3]),
        ];
        for (language, bytes) in cases {
            let frontend = RuntimeSleighFrontend::new_for_language(language).unwrap();
            let function = frontend.lift_raw_pcode_function(bytes, 0x1000).unwrap();
            let ops: Vec<&PcodeOp> = function.blocks.iter().flat_map(|b| b.ops.iter()).collect();
            let mut checked = 0;
            for op in ops
                .iter()
                .filter(|op| matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch))
            {
                let dest = &op.inputs[0];
                // The only branches in these instructions are label branches.
                assert!(
                    dest.is_constant && dest.space_id == 0,
                    "{language} {:?} seq {}: label destination must be a constant-space delta, got {dest:?}",
                    op.opcode,
                    op.seq_num
                );
                let target_seq = relative_pcode_target_seq(op, dest)
                    .unwrap_or_else(|| panic!("{language}: delta {dest:?} names no op"));
                assert!(
                    ops.iter()
                        .any(|c| c.address == op.address && c.seq_num == target_seq),
                    "{language}: seq {} targets seq {target_seq}, which is not an op of its instruction",
                    op.seq_num
                );
                checked += 1;
            }
            assert!(checked > 0, "{language}: no label branch was lifted");
        }
    }

    #[test]
    fn direct_pcode_branch_target_rejects_constant_space_op_deltas() {
        let cond = Varnode {
            space_id: 2,
            offset: 0x200,
            size: 1,
            is_constant: false,
            constant_val: 0,
        };
        let rel_forward = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::CBranch,
            address: 0x0,
            output: None,
            inputs: vec![Varnode::constant(2, 4), cond.clone()],
            asm_mnemonic: None,
        };
        let rel_backward = PcodeOp {
            seq_num: 4,
            opcode: PcodeOpcode::Branch,
            address: 0x0,
            output: None,
            inputs: vec![Varnode::constant(-2, 4)],
            asm_mnemonic: None,
        };
        let ram_branch = PcodeOp {
            seq_num: 1,
            opcode: PcodeOpcode::Branch,
            address: 0x0,
            output: None,
            inputs: vec![Varnode {
                space_id: 3,
                offset: 0x10,
                size: 4,
                is_constant: false,
                constant_val: 0,
            }],
            asm_mnemonic: None,
        };

        assert_eq!(direct_pcode_branch_target(&rel_forward), None);
        assert_eq!(direct_pcode_branch_target(&rel_backward), None);
        assert_eq!(direct_pcode_branch_target(&ram_branch), Some(0x10));

        // At address 0x0 with 2-byte instruction (fallthrough=0x2), a constant op delta of +2
        // that resolves within the same instruction must not count as exiting to fallthrough.
        let ops = vec![
            rel_forward,
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::Copy,
                address: 0x0,
                output: Some(cond.clone()),
                inputs: vec![Varnode::constant(1, 1)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 2,
                opcode: PcodeOpcode::Return,
                address: 0x0,
                output: None,
                inputs: vec![],
                asm_mnemonic: None,
            },
        ];
        assert!(!instruction_cbranch_exits_to_fallthrough(&ops, 0x2));
    }

    #[test]
    fn lifting_at_entry_address_zero_does_not_enqueue_relative_op_deltas_as_addresses() {
        fn lifted_addresses(pcode: &fission_pcode_ir::PcodeFunction) -> Vec<u64> {
            let mut addrs: Vec<u64> = pcode
                .blocks
                .iter()
                .flat_map(|b| b.ops.iter().map(|op| op.address))
                .collect();
            addrs.sort_unstable();
            addrs.dedup();
            addrs
        }

        let x86 = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
        // tzcnt eax, eax (4 bytes, contains forward & backward label branches) ; ret (1 byte)
        let x86_bytes = [0xf3u8, 0x0f, 0xbc, 0xc0, 0xc3];
        let x86_lifted = x86.lift_raw_pcode_function(&x86_bytes, 0x0).unwrap();
        assert_eq!(lifted_addresses(&x86_lifted), vec![0x0, 0x4]);

        let aarch64 = RuntimeSleighFrontend::new_for_language("AARCH64").unwrap();
        // csel w0, wzr, w8, mi (4 bytes, label branch) ; ret (4 bytes)
        let a64_bytes = [0xe0u8, 0x43, 0x88, 0x1a, 0xc0, 0x03, 0x5f, 0xd6];
        let a64_lifted = aarch64.lift_raw_pcode_function(&a64_bytes, 0x0).unwrap();
        assert_eq!(lifted_addresses(&a64_lifted), vec![0x0, 0x4]);
    }

    /// `rep stosq` is a loop inside one instruction: `if (rcx == 0) goto
    /// inst_next; rcx--; *rdi = rax; rdi += 8; goto inst_start`. Its exit test
    /// and its back edge are both control exits, so the block must end at the
    /// exit test: one piece exits to the next instruction or continues into
    /// the body, the body branches back to the test. Left as one block, the
    /// exit test read as a skip to the end of the block and the loop had no
    /// way out.
    #[test]
    fn repeat_prefix_ends_the_block_at_its_exit_test() {
        let x86 = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
        // rep stosq ; ret
        let bytes = [0xf3u8, 0x48, 0xab, 0xc3];
        let lifted = x86.lift_raw_pcode_function(&bytes, 0x1000).unwrap();
        let blocks = &lifted.blocks;
        let shape: Vec<(u64, Option<PcodeOpcode>, Vec<u32>)> = blocks
            .iter()
            .map(|block| {
                (
                    block.start_address,
                    block.ops.last().map(|op| op.opcode),
                    block.successors.clone(),
                )
            })
            .collect();
        assert_eq!(
            shape,
            vec![
                (0x1000, Some(PcodeOpcode::CBranch), vec![1, 2]),
                (0x1000, Some(PcodeOpcode::Branch), vec![0]),
                (0x1003, Some(PcodeOpcode::Return), vec![]),
            ],
            "{blocks:#?}"
        );
        assert!(
            blocks
                .iter()
                .enumerate()
                .all(|(idx, block)| block.index as usize == idx),
            "block ids must stay positional"
        );
        // The exit test holds no part of the body; the body holds the store.
        assert!(!blocks[0]
            .ops
            .iter()
            .any(|op| op.opcode == PcodeOpcode::Store));
        assert_eq!(
            blocks[1]
                .ops
                .iter()
                .filter(|op| op.opcode == PcodeOpcode::Store)
                .count(),
            1
        );
    }

    #[test]
    fn raw_decode_seed_rebuilds_cfg_and_preserves_complete_results_across_languages() {
        for (language, bytes, address) in [
            (
                "x86-64",
                vec![0x48, 0x8b, 0x05, 0x10, 0, 0, 0, 0xc3],
                0x1000,
            ),
            (
                "AARCH64:LE:64:v8A",
                vec![0x20, 0, 0x80, 0x52, 0xc0, 3, 0x5f, 0xd6],
                0x1000,
            ),
            ("ARM8_le", vec![0x4c, 0xf6, 0xcd, 0x41, 0x70, 0x47], 0x1001),
            (
                "MIPS:LE:32:default",
                vec![0x21, 0x10, 0x85, 0x00, 8, 0, 0xe0, 3, 0, 0, 0, 0],
                0x1000,
            ),
        ] {
            let frontend = RuntimeSleighFrontend::new_for_language(language).unwrap();
            let address = frontend.normalize_low_bit_code_address(address);
            let contract = DecodeContract::decomp_function(100);
            let memory = DecodeMemoryContext::default();
            let (baseline, mut seed) = frontend
                .lift_raw_pcode_function_capturing_seed(
                    &bytes,
                    address.address,
                    contract,
                    &memory,
                    address.context_override,
                )
                .unwrap();
            let before = seed.record_count();
            assert!(before > 0);
            // Use the private entry to verify actual consumption, not merely equal fallback.
            let replay = frontend
                .lift_raw_pcode_function_impl(
                    &bytes,
                    address.address,
                    contract,
                    &memory,
                    address.context_override,
                    Some(&mut seed),
                    false,
                    None,
                )
                .unwrap();
            assert_eq!(replay, baseline, "{language}");
            assert!(seed.record_count() < before);
            // Replaying an exhausted seed is a normal native miss.
            assert_eq!(
                frontend
                    .lift_raw_pcode_function_with_seed(
                        &bytes,
                        address.address,
                        contract,
                        &memory,
                        address.context_override,
                        Some(seed)
                    )
                    .unwrap(),
                baseline
            );
        }
    }

    #[test]
    fn raw_decode_seed_different_memory_context_and_partial_capture_use_native_fallback() {
        let frontend = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
        let bytes = [0xc3, 0x90, 0x31, 0xc0, 0xc3];
        let contract = DecodeContract::decomp_function(100);
        let (_, seed) = frontend
            .lift_raw_pcode_function_capturing_seed(
                &bytes,
                0x1000,
                contract,
                &DecodeMemoryContext::default(),
                None,
            )
            .unwrap();
        let mut memory = DecodeMemoryContext::default();
        memory.additional_decode_entries.push(0x1002);
        let expected = frontend
            .lift_raw_pcode_function_with_context_and_memory_context(
                &bytes, 0x1000, contract, &memory, None,
            )
            .unwrap();
        let actual = frontend
            .lift_raw_pcode_function_with_seed(&bytes, 0x1000, contract, &memory, None, Some(seed))
            .unwrap();
        assert_eq!(actual, expected);
        assert!(actual.reachable_instruction_addresses.contains(&0x1002));
        let (_, seed) = frontend
            .lift_raw_pcode_function_capturing_seed(
                &[0x31, 0xc0, 0xc3],
                0x1000,
                DecodeContract::decomp_function(1),
                &memory,
                None,
            )
            .unwrap();
        assert_eq!(
            frontend
                .lift_raw_pcode_function_with_seed(
                    &bytes,
                    0x1000,
                    contract,
                    &memory,
                    None,
                    Some(seed)
                )
                .unwrap(),
            expected
        );
        // Invalid bytes still return the original typed native error, with no success archive.
        let invalid = [0x0f];
        let a = frontend
            .lift_raw_pcode_function_with_seed(&invalid, 0x1000, contract, &memory, None, None)
            .unwrap_err();
        let b = frontend
            .lift_raw_pcode_function_with_context_and_memory_context(
                &invalid, 0x1000, contract, &memory, None,
            )
            .unwrap_err();
        assert_eq!(format!("{a:#}"), format!("{b:#}"));
    }

    /// Bit ranges of a memory operand (`m128[64,64]`, the `[handle:offset+plus]`
    /// selector) are loaded like the whole operand: Ghidra `PcodeEmit.dump`
    /// treats any offset handle of a dynamic operand as dynamic, and
    /// `generatePointerAdd` adds the byte offset to the pointer first.
    /// Fission handled only `[handle:offset]`, so these lifts read a unique
    /// varnode no op had written (fission-systems/Fission#1062).
    #[test]
    fn x86_bit_range_of_a_memory_operand_is_loaded() {
        let frontend = RuntimeSleighFrontend::new_for_language("x86-64").expect("x86-64 frontend");
        let lift = |bytes: &[u8]| {
            let (ops, len) = frontend
                .decode_and_lift_with_len(bytes, 0x100000)
                .unwrap_or_else(|error| panic!("lift {bytes:02x?}: {error:#}"));
            assert_eq!(len as usize, bytes.len());
            ops
        };
        let rsi = |vn: &Varnode| {
            fission_pcode_ir::space::is_register_space_id(vn.space_id) && vn.offset == 0x30
        };
        for bytes in [
            &[0x66, 0x0f, 0x6c, 0x06][..], // punpcklqdq xmm0, xmmword ptr [rsi]
            &[0x66, 0x0f, 0x3a, 0x20, 0x06, 0x05][..], // pinsrb xmm0, byte ptr [rsi], 5
            &[0x66, 0x0f, 0x58, 0x06][..], // addpd xmm0, xmmword ptr [rsi]
        ] {
            let ops = lift(bytes);
            let mut written = std::collections::HashSet::new();
            for op in &ops {
                for vn in &op.inputs {
                    if fission_pcode_ir::space::is_unique_space_id(vn.space_id) {
                        assert!(
                            written.contains(&(vn.offset, vn.size)),
                            "{bytes:02x?} reads unique {:#x}:{} before any op writes it: {ops:#?}",
                            vn.offset,
                            vn.size
                        );
                    }
                }
                if let Some(out) = &op.output {
                    written.insert((out.offset, out.size));
                }
            }
            assert!(
                ops.iter()
                    .any(|op| op.opcode == PcodeOpcode::Load && rsi(&op.inputs[1])),
                "{bytes:02x?} never loads [rsi]: {ops:#?}"
            );
        }
        // addpd's high lane, `m128[64,64]`, loads 8 bytes from rsi + 8.
        let ops = lift(&[0x66, 0x0f, 0x58, 0x06]);
        let add = ops
            .iter()
            .position(|op| {
                op.opcode == PcodeOpcode::IntAdd
                    && rsi(&op.inputs[0])
                    && op.inputs[1].is_constant
                    && op.inputs[1].offset == 8
            })
            .unwrap_or_else(|| panic!("no rsi + 8 for the high lane: {ops:#?}"));
        let ea = ops[add].output.clone().expect("INT_ADD output");
        assert!(ops[add + 1..].iter().any(|op| {
            op.opcode == PcodeOpcode::Load
                && op.inputs[1].offset == ea.offset
                && op.inputs[1].space_id == ea.space_id
                && op.output.as_ref().is_some_and(|out| out.size == 8)
        }));
    }

    /// `attach variables` tables with `_` holes keep their positions: the
    /// register a selector names is the one at that index. Dropping the holes
    /// moved every later entry down, so `casp w2, w3, w4, w5` lifted as
    /// `casp w2, w5, w4, w9` (fission-systems/Fission#1391).
    #[test]
    fn aarch64_casp_pair_registers_survive_attach_table_holes() {
        let frontend =
            RuntimeSleighFrontend::new_for_language("AARCH64").expect("AARCH64 frontend");
        for (word, wide, name) in [
            (0x0822_7c24_u32, 4_u32, "casp w2, w3, w4, w5, [x1]"),
            (0x4822_7c24, 8, "casp x2, x3, x4, x5, [x1]"),
        ] {
            let (decoded, ops, len, _) = frontend
                .decode_instruction_and_lift_with_context_override(
                    &word.to_le_bytes(),
                    0x100000,
                    None,
                )
                .unwrap_or_else(|error| panic!("lift {name}: {error:#}"));
            assert_eq!(len, 4);
            assert_eq!(
                format!("{} {}", decoded.mnemonic, decoded.operands_text),
                name
            );
            let mut registers: Vec<u64> = ops
                .iter()
                .flat_map(|op| op.inputs.iter().chain(op.output.as_ref()))
                .filter(|vn| fission_pcode_ir::space::is_register_space_id(vn.space_id))
                // x0 is at 0x4000, one 8-byte slot per register; x1 is the base.
                .filter(|vn| vn.offset >= 0x4010 && vn.size >= wide.min(4))
                .map(|vn| (vn.offset - 0x4000) / 8)
                .collect();
            registers.sort_unstable();
            registers.dedup();
            assert_eq!(registers, [2, 3, 4, 5], "{name}: {ops:#?}");
        }
    }

    /// x86-32 `mov r32, crN` attaches `[ CR0 _ CR2 CR3 CR4 _ _ _ ]`: CR2 is
    /// selector 2 and CR1 is no register, so that encoding is invalid (#1391).
    #[test]
    fn x86_32_control_register_holes_keep_positions_and_reject_cr1() {
        let frontend =
            RuntimeSleighFrontend::new_for_language("x86:LE:32:default").expect("x86-32 frontend");
        let decode = |bytes: &[u8]| {
            frontend.decode_instruction_and_lift_with_context_override(bytes, 0x100000, None)
        };
        for (bytes, text) in [
            ([0x0f, 0x20, 0xd0], "mov EAX, CR2"),
            ([0x0f, 0x22, 0xd8], "mov CR3, EAX"),
        ] {
            let (decoded, _, len, _) =
                decode(&bytes).unwrap_or_else(|error| panic!("lift {bytes:02x?}: {error:#}"));
            assert_eq!(len, 3);
            assert_eq!(
                format!("{} {}", decoded.mnemonic, decoded.operands_text),
                text
            );
        }
        let error = decode(&[0x0f, 0x20, 0xc8]).expect_err("mov eax, cr1 is invalid");
        assert!(
            matches!(
                error.downcast_ref::<crate::runtime::RuntimeSleighError>(),
                Some(crate::runtime::RuntimeSleighError::DecodeNoMatch { .. })
            ),
            "{error:#}"
        );
    }

    /// `x86:LE:16:Real Mode` and `x86:LE:32:default` are one `x86.sla`; they
    /// differ in their `.pspec`, whose `opsize`/`addrsize` start an
    /// instruction as 16-bit or 32-bit. Real Mode decoded as 32-bit because
    /// the entry's frontend carried only the 32-bit default.
    ///
    /// The expected text is NASM's (`ndisasm -b16` / `-b32`) for the same bytes
    /// `8e d8 b8 02 01 cd 21`.
    #[test]
    fn x86_real_mode_decodes_with_16_bit_operand_and_address_size() {
        let bytes = [0x8e, 0xd8, 0xb8, 0x02, 0x01, 0xcd, 0x21];
        let text_and_len = |language: &str| -> Vec<(String, usize)> {
            let frontend = RuntimeSleighFrontend::new_for_language(language)
                .unwrap_or_else(|error| panic!("{language}: {error:#}"));
            let mut at = 0;
            let mut out = Vec::new();
            while at < bytes.len() {
                let Ok((decoded, _, len, _)) = frontend
                    .decode_instruction_and_lift_with_context_override(
                        &bytes[at..],
                        at as u64,
                        None,
                    )
                else {
                    break;
                };
                out.push((
                    format!("{} {}", decoded.mnemonic, decoded.operands_text).to_lowercase(),
                    len as usize,
                ));
                at += len as usize;
            }
            out
        };
        let sixteen = vec![
            ("mov ds,ax".to_string(), 2),
            ("mov ax,0x102".to_string(), 3),
            ("int 0x21".to_string(), 2),
        ];
        assert_eq!(text_and_len("x86:LE:16:Real Mode"), sixteen);
        assert_eq!(text_and_len("x86:LE:16:Protected Mode"), sixteen);
        // The 32-bit language of the same entry is unchanged.
        assert_eq!(
            text_and_len("x86:LE:32:default").first(),
            Some(&("mov ds,eax".to_string(), 2))
        );
    }
}
