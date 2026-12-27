use super::*;
use std::collections::{BTreeMap, HashMap};

pub(super) fn const_value(vn: &Varnode) -> Option<u64> {
    if !vn.is_constant {
        return None;
    }
    if vn.offset != 0 {
        return Some(vn.offset);
    }
    (vn.constant_val >= 0).then_some(vn.constant_val as u64)
}

pub(super) fn clears_only_low_pointer_bit(vn: &Varnode) -> bool {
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

pub(super) fn eval_const_expr(
    vn: &Varnode,
    defs: &HashMap<Varnode, &PcodeOp>,
    depth: usize,
) -> Option<u64> {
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
pub(super) struct ScaledOffsetTable {
    /// Where the entries live.
    pub(super) table_base: u64,
    /// What an entry is an offset from.
    pub(super) target_base: u64,
    /// Bytes per entry: 1 for `tbb`, 2 for `tbh`.
    pub(super) entry_width: usize,
    /// What an entry is multiplied by: 2, so the target stays halfword-aligned.
    pub(super) scale: u64,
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

pub(super) fn branchind_scaled_offset_table(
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
pub(super) fn scaled_offset_table_targets(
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

pub(super) fn read_unsigned_entry(bytes: &[u8], little_endian: bool) -> Option<u64> {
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

pub(super) fn read_signed_entry(bytes: &[u8], little_endian: bool) -> Option<i128> {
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

pub(super) fn add_signed_base(base: u64, displacement: i128) -> Option<u64> {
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

pub(super) fn infer_branchind_jump_table_targets(
    branch_target: &Varnode,
    decoded: &BTreeMap<u64, Vec<PcodeOp>>,
    lengths: &BTreeMap<u64, u64>,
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
    // setup writes from a constant, and x86 obfuscated jumps compute
    // `lea rax, [rip+delta]; add rax, k; jmp rax`. Only follow constants
    // defined in the current straight-line run (stop at any control transfer
    // in an earlier instruction), so an unrelated block's definition of the
    // same register cannot turn a genuine computed jump into a bogus edge.
    let Some(target) = resolve_straight_line_const_target(
        branch_target,
        decoded,
        lengths,
        current_ops,
        current_address,
        entry_address,
        bytes,
    ) else {
        return Vec::new();
    };
    vec![target]
}

#[derive(Default)]
struct TransferFacts {
    constants: HashMap<Varnode, u64>,
    offsets: HashMap<Varnode, (Varnode, i64)>,
    last_store: Option<((Varnode, i64), u32, u64)>,
    written: std::collections::HashSet<Varnode>,
}

impl TransferFacts {
    fn constant(&self, vn: &Varnode) -> Option<u64> {
        if vn.is_constant {
            Some(vn.constant_val as u64)
        } else {
            self.constants.get(vn).copied()
        }
    }

    fn address(&self, vn: &Varnode) -> Option<(Varnode, i64)> {
        self.offsets.get(vn).cloned().or_else(|| {
            (!vn.is_constant && vn.space_id == 4 && !self.written.contains(vn))
                .then(|| (vn.clone(), 0))
        })
    }

    fn offset_result(&self, op: &PcodeOp) -> Option<(Varnode, i64)> {
        let lhs = op.inputs.first()?;
        if op.opcode == PcodeOpcode::Copy {
            return self.address(lhs);
        }
        let rhs = op.inputs.get(1)?;
        let (base, off) = self.address(lhs)?;
        let delta = self.constant(rhs)? as i64;
        match op.opcode {
            PcodeOpcode::IntAdd => Some((base, off.wrapping_add(delta))),
            PcodeOpcode::IntSub => Some((base, off.wrapping_sub(delta))),
            _ => None,
        }
    }

    fn value_result(&self, op: &PcodeOp, size: u32) -> Option<u64> {
        let lhs = op.inputs.first()?;
        if op.opcode == PcodeOpcode::Load {
            let (address, width, value) = self.last_store.as_ref()?;
            return (size == *width && self.address(op.inputs.get(1)?)? == *address)
                .then_some(*value);
        }
        let l = self.constant(lhs)?;
        if matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::IntZExt) {
            return Some(truncate_transfer(l, lhs.size));
        }
        let r = self.constant(op.inputs.get(1)?)?;
        match op.opcode {
            PcodeOpcode::IntAdd => Some(l.wrapping_add(r)),
            PcodeOpcode::IntSub => Some(l.wrapping_sub(r)),
            PcodeOpcode::IntAnd => Some(l & r),
            PcodeOpcode::IntOr => Some(l | r),
            PcodeOpcode::IntXor => Some(l ^ r),
            _ => None,
        }
    }

    fn stored(&self, op: &PcodeOp) -> Option<((Varnode, i64), u32, u64)> {
        let [_, addr, val] = op.inputs.as_slice() else {
            return None;
        };
        Some((
            self.address(addr)?,
            val.size,
            truncate_transfer(self.constant(val)?, val.size),
        ))
    }

    fn apply(&mut self, op: &PcodeOp) {
        if op.opcode == PcodeOpcode::Store {
            self.last_store = self.stored(op);
        }
        let Some(out) = op.output.as_ref() else {
            return;
        };
        let value = self.value_result(op, out.size);
        let address = self.offset_result(op);
        self.written.insert(out.clone());
        let disjoint = |v: &Varnode| {
            v.space_id != out.space_id
                || v.offset.saturating_add(u64::from(v.size)) <= out.offset
                || out.offset.saturating_add(u64::from(out.size)) <= v.offset
        };
        self.constants.retain(|v, _| disjoint(v));
        self.offsets.retain(|v, _| disjoint(v));
        if let Some(v) = value {
            self.constants
                .insert(out.clone(), truncate_transfer(v, out.size));
        } else if let Some(addr) = address {
            self.offsets.insert(out.clone(), addr);
        }
    }
}

fn truncate_transfer(value: u64, size: u32) -> u64 {
    if size >= 8 {
        value
    } else {
        value & ((1u64 << (size * 8)) - 1)
    }
}

/// Forward constant and stack-slot propagation across the straight-line run
/// ending at `current_address` (stopping at any earlier control transfer).
///
/// Handles both:
/// - constant register jumps (`lea rax, [rip+delta]; add rax, 5; jmp rax`)
/// - pushed constant returns (`lea rax, [rip+delta]; push rax; ret`)
pub(super) fn resolve_straight_line_const_target(
    target_vn: &Varnode,
    decoded: &BTreeMap<u64, Vec<PcodeOp>>,
    lengths: &BTreeMap<u64, u64>,
    current_ops: &[PcodeOp],
    current_address: u64,
    entry_address: u64,
    bytes: &[u8],
) -> Option<u64> {
    let mut prefix_runs: Vec<&[PcodeOp]> = Vec::new();
    let mut next = current_address;
    for (&addr, ops) in decoded.range(..current_address).rev().take(32) {
        if lengths.get(&addr).and_then(|len| addr.checked_add(*len)) != Some(next) {
            break;
        }
        next = addr;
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
        prefix_runs.push(ops.as_slice());
    }
    prefix_runs.reverse();

    let mut facts = TransferFacts::default();
    for ops in prefix_runs.into_iter().chain(std::iter::once(current_ops)) {
        for op in ops {
            facts.apply(op);
        }
    }
    let target = facts.constant(target_vn)?;
    if target == current_address
        || internal_byte_offset(entry_address, bytes.len(), target).is_none()
    {
        return None;
    }
    Some(target)
}

/// Targets a `BranchInd` reads out of a jump table, given the definitions that
/// reach it.
///
/// Split out from [`infer_branchind_jump_table_targets`] so the same reader can
/// run again *after* a function is decoded, against block-local definitions --
/// see [`resolve_indirect_branch_targets`]. During the lift the only
/// definitions available are "the last write to this varnode anywhere decoded
/// so far", which at a dispatch is frequently some other block's write.
pub(super) fn jump_table_targets_from(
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
pub(super) fn readonly_bytes_at<'a>(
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
