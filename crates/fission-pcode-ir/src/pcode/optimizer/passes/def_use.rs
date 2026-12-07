//! Def-use chain tracking and analysis for Pcode optimization
//!
//! This module provides infrastructure for:
//! - Tracking which operations define and use each varnode
//! - Computing non-zero masks (NZMask) for values
//! - Enabling advanced optimizations like CSE

use super::dead_code::{ranges_overlap, resolve_live_out_ranges};
use super::function_unique_space_id;
use crate::pcode::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode, truncate_to_varnode_width};
use std::collections::HashMap;

/// Default varnode size (4 bytes = 32-bit) used when size cannot be determined
pub(in crate::pcode::optimizer) const DEFAULT_VARNODE_SIZE: u32 = 4;

fn safe_shl_u64(value: u64, shift: u32) -> u64 {
    value.checked_shl(shift).unwrap_or(0)
}

fn safe_shr_u64(value: u64, shift: u32) -> u64 {
    value.checked_shr(shift).unwrap_or(0)
}

/// Read a constant varnode's unsigned value at its declared byte width,
/// saturating counts >= `u32::MAX` to `u32::MAX`. Returns `None` for
/// non-constants or widths outside `1..=8` bytes.
fn constant_u32_saturating(vn: &Varnode) -> Option<u32> {
    if !vn.is_constant || vn.size == 0 || vn.size > 8 {
        return None;
    }
    let raw = truncate_to_varnode_width(vn.constant_val as u64, vn.size);
    Some(u32::try_from(raw).unwrap_or(u32::MAX))
}

/// Unique identifier for a varnode across all blocks
#[derive(Debug, Clone, Hash, Eq, PartialEq)]
pub struct VarnodeId {
    pub space_id: u64,
    pub offset: u64,
    pub size: u32,
}

impl From<&Varnode> for VarnodeId {
    fn from(vn: &Varnode) -> Self {
        Self {
            space_id: vn.space_id,
            offset: vn.offset,
            size: vn.size,
        }
    }
}

/// Reference to a specific operation in a block
#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
pub struct OpRef {
    pub block_idx: usize,
    pub op_idx: usize,
}

/// Def-use information for a varnode
#[derive(Debug, Clone)]
pub struct DefUseInfo {
    /// Operation that defines this varnode (writer)
    pub def: Option<OpRef>,
    /// Operations that use this varnode (readers)
    pub uses: Vec<OpRef>,
    /// Non-zero mask: bits that can be non-zero
    pub nz_mask: u64,
    /// Consume mask: bits that are actually used by consumers
    pub consume_mask: u64,
}

/// Def-use chain tracker
pub struct DefUseTracker {
    /// Map from varnode ID to its def-use info
    def_use: HashMap<VarnodeId, DefUseInfo>,
    /// Number of definitions per varnode across the function
    def_counts: HashMap<VarnodeId, usize>,
    /// Varnodes whose non-zero mask is not tracked and stays "any bit".
    ///
    /// The mask is one value per varnode, not per program point, so it only
    /// describes a varnode that holds a single value for its whole life. See
    /// [`DefUseTracker::find_untracked_nz`].
    nz_untracked: std::collections::HashSet<VarnodeId>,
    /// Varnodes (read or written) whose storage overlaps another distinct varnode in the function.
    overlapping_storage: std::collections::HashSet<VarnodeId>,
}

fn collect_overlapping_ids<'a>(
    ids: impl Iterator<Item = &'a VarnodeId>,
) -> std::collections::HashSet<VarnodeId> {
    let mut sorted: Vec<&VarnodeId> = ids.collect();
    sorted.sort_by_key(|id| (id.space_id, id.offset, id.size));
    let mut active: Vec<(&VarnodeId, u64)> = Vec::new();
    let mut overlapping = std::collections::HashSet::new();
    for id in sorted {
        if let Some((prev, _)) = active.first()
            && prev.space_id != id.space_id
        {
            active.clear();
        }
        active.retain(|(_, end)| *end > id.offset);
        let end = id.offset.saturating_add(u64::from(id.size.max(1)));
        if !active.is_empty() {
            overlapping.insert(id.clone());
            overlapping.extend(active.iter().map(|(other, _)| (*other).clone()));
        }
        active.push((id, end));
    }
    overlapping
}

impl DefUseTracker {
    pub fn new() -> Self {
        Self {
            def_use: HashMap::new(),
            def_counts: HashMap::new(),
            nz_untracked: std::collections::HashSet::new(),
            overlapping_storage: std::collections::HashSet::new(),
        }
    }

    /// Build def-use chains for a function
    pub fn build(&mut self, func: &PcodeFunction) {
        self.build_with_live_outs(func, &[]);
    }

    /// Build def-use chains for a function while seeding `live_out_varnodes`
    /// as fully consumed on function exit.
    pub fn build_with_live_outs(&mut self, func: &PcodeFunction, live_out_varnodes: &[Varnode]) {
        self.def_use.clear();
        self.def_counts.clear();
        self.nz_untracked.clear();
        self.overlapping_storage.clear();

        // Pass 1: Find explicit definitions and implicit writes.
        let mut calls_by_block = vec![Vec::new(); func.blocks.len()];
        let mut stores_by_space = HashMap::<(usize, Option<u64>), Vec<usize>>::new();
        for (block_idx, (block, call_sites)) in
            func.blocks.iter().zip(&mut calls_by_block).enumerate()
        {
            for (op_idx, op) in block.ops.iter().enumerate() {
                if matches!(
                    op.opcode,
                    PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
                ) {
                    call_sites.push(op_idx);
                }
                if op.opcode == PcodeOpcode::Store {
                    let space = op
                        .inputs
                        .first()
                        .filter(|space| op.inputs.len() == 3 && space.is_constant)
                        .map(|space| space.constant_val as u64);
                    stores_by_space
                        .entry((block_idx, space))
                        .or_default()
                        .push(op_idx);
                }
                if let Some(out) = &op.output {
                    let vn_id = VarnodeId::from(out);
                    let op_ref = OpRef { block_idx, op_idx };

                    *self.def_counts.entry(vn_id.clone()).or_insert(0) += 1;
                    self.def_use
                        .entry(vn_id)
                        .or_insert_with(|| DefUseInfo {
                            def: Some(op_ref),
                            uses: Vec::new(),
                            nz_mask: 0,
                            consume_mask: 0,
                        })
                        .def = Some(op_ref);
                }
            }
        }

        // Pass 2: Find all uses
        for (block_idx, block) in func.blocks.iter().enumerate() {
            for (op_idx, op) in block.ops.iter().enumerate() {
                let op_ref = OpRef { block_idx, op_idx };

                for input in &op.inputs {
                    if !input.is_constant {
                        let vn_id = VarnodeId::from(input);
                        self.def_use
                            .entry(vn_id)
                            .or_insert_with(|| DefUseInfo {
                                def: None,
                                uses: Vec::new(),
                                nz_mask: 0,
                                consume_mask: 0,
                            })
                            .uses
                            .push(op_ref);
                    }
                }
            }
        }

        self.overlapping_storage = collect_overlapping_ids(self.def_use.keys());

        // Pass 3: Compute non-zero masks
        let unique_space_id = if calls_by_block.iter().any(|calls| !calls.is_empty()) {
            function_unique_space_id(func)
        } else {
            None
        };
        self.find_untracked_nz(&calls_by_block, &stores_by_space, unique_space_id);
        self.compute_nz_masks(func);

        // Pass 4: Compute consume masks
        self.compute_consume_masks(func, live_out_varnodes);
    }

    /// Get def-use info for a varnode
    pub fn get_info(&self, vn: &Varnode) -> Option<&DefUseInfo> {
        if vn.is_constant {
            return None;
        }
        let vn_id = VarnodeId::from(vn);
        self.def_use.get(&vn_id)
    }

    /// Return how many times `vn` is defined across the function.
    pub fn def_count(&self, vn: &Varnode) -> usize {
        if vn.is_constant {
            return 0;
        }
        self.def_counts
            .get(&VarnodeId::from(vn))
            .copied()
            .unwrap_or(0)
    }

    /// Return whether `vn` overlaps a distinct read or written varnode in the function.
    pub fn has_overlapping_storage(&self, vn: &Varnode) -> bool {
        if vn.is_constant {
            return false;
        }
        self.overlapping_storage.contains(&VarnodeId::from(vn))
    }

    /// Check if a varnode is defined (written)
    pub fn is_written(&self, vn: &Varnode) -> bool {
        self.get_info(vn).and_then(|info| info.def).is_some()
    }

    /// Get the operation that defines a varnode
    pub fn get_def(&self, vn: &Varnode) -> Option<OpRef> {
        self.get_info(vn).and_then(|info| info.def)
    }

    /// Get the uses of a varnode
    pub fn get_uses(&self, vn: &Varnode) -> Vec<OpRef> {
        self.get_info(vn)
            .map(|info| info.uses.clone())
            .unwrap_or_default()
    }

    /// Get non-zero mask for a varnode
    pub fn get_nz_mask(&self, vn: &Varnode) -> u64 {
        if vn.is_constant {
            return self.constant_nz_mask(vn);
        }
        self.get_info(vn)
            .map(|info| info.nz_mask)
            .unwrap_or_else(|| self.size_mask(vn.size))
    }

    /// Get consume mask for a varnode
    pub fn get_consume_mask(&self, vn: &Varnode) -> u64 {
        if vn.is_constant {
            return u64::MAX; // Constants are always fully consumed
        }
        self.get_info(vn)
            .map(|info| info.consume_mask)
            .unwrap_or(u64::MAX)
    }

    /// Compute non-zero mask for a constant
    fn constant_nz_mask(&self, vn: &Varnode) -> u64 {
        if !vn.is_constant {
            return u64::MAX;
        }
        let mask = self.size_mask(vn.size);
        (vn.constant_val as u64) & mask
    }

    /// Get mask for a given size
    fn size_mask(&self, size: u32) -> u64 {
        truncate_to_varnode_width(u64::MAX, size)
    }

    /// Compute non-zero masks for all varnodes
    /// Mark every varnode whose single per-varnode non-zero mask would be wrong.
    ///
    /// A mask describes "the value this varnode holds", but p-code here is not
    /// SSA: a register can be read before it is written (a function input) or
    /// written more than once, and `esi = esi & 0xf` reads the *old* `esi` while
    /// defining the new one. Seeding every varnode with mask 0 and iterating up
    /// then reports an input as "all bits zero", which let `x & 0xf` be rewritten
    /// to `x`. A mask is only trusted when the varnode
    ///
    /// - has exactly one definition,
    /// - is read only in the definition's own block, after it, and
    /// - shares no storage with a different, written varnode (`eax` / `ax`), and
    /// - is private to the function or has no intervening call before any use, and
    /// - has no intervening store to its address space before any use.
    ///
    /// Everything else keeps "any bit may be set".
    fn find_untracked_nz(
        &mut self,
        calls_by_block: &[Vec<usize>],
        stores_by_space: &HashMap<(usize, Option<u64>), Vec<usize>>,
        unique_space_id: Option<u64>,
    ) {
        for (id, info) in &self.def_use {
            let tracked = self.def_counts.get(id) == Some(&1)
                && info.def.is_some_and(|def| {
                    let calls = &calls_by_block[def.block_idx];
                    let first_call_after_def = if unique_space_id == Some(id.space_id) {
                        None
                    } else {
                        calls.get(calls.partition_point(|&call| call <= def.op_idx))
                    };
                    let first_store_after_def = [Some(id.space_id), None]
                        .into_iter()
                        .filter_map(|space| stores_by_space.get(&(def.block_idx, space)))
                        .filter_map(|stores| {
                            stores.get(stores.partition_point(|&store| store <= def.op_idx))
                        })
                        .min();
                    info.uses.iter().all(|u| {
                        u.block_idx == def.block_idx
                            && u.op_idx > def.op_idx
                            && first_call_after_def.is_none_or(|&call| u.op_idx <= call)
                            && first_store_after_def.is_none_or(|&store| u.op_idx <= store)
                    })
                });
            if !tracked {
                self.nz_untracked.insert(id.clone());
            }
        }

        // Written varnodes that overlap a different written varnode.
        self.nz_untracked
            .extend(collect_overlapping_ids(self.def_counts.keys()));
    }

    fn compute_nz_masks(&mut self, func: &PcodeFunction) {
        for id in &self.nz_untracked {
            let mask = truncate_to_varnode_width(u64::MAX, id.size);
            if let Some(info) = self.def_use.get_mut(id) {
                info.nz_mask = mask;
            }
        }

        // Iterate multiple times until convergence
        let max_iterations = 10;
        for _ in 0..max_iterations {
            let mut changed = false;

            for block in &func.blocks {
                for op in &block.ops {
                    if let Some(out) = &op.output {
                        if self.nz_untracked.contains(&VarnodeId::from(out)) {
                            continue;
                        }
                        let old_mask = self.get_nz_mask(out);
                        let new_mask = self.compute_op_nz_mask(op);

                        if new_mask != old_mask {
                            let vn_id = VarnodeId::from(out);
                            if let Some(info) = self.def_use.get_mut(&vn_id) {
                                info.nz_mask = new_mask;
                                changed = true;
                            }
                        }
                    }
                }
            }

            if !changed {
                break;
            }
        }
    }

    /// Compute NZ mask for an operation's output
    fn compute_op_nz_mask(&self, op: &PcodeOp) -> u64 {
        let out_size = op
            .output
            .as_ref()
            .map(|v| v.size)
            .unwrap_or(DEFAULT_VARNODE_SIZE);
        let mask = self.size_mask(out_size);
        // 64-bit masks cannot track values wider than 8 bytes cleanly.
        if out_size == 0 || out_size > 8 {
            return mask;
        }

        match op.opcode {
            PcodeOpcode::Copy => {
                if op.inputs.is_empty() {
                    return mask;
                }
                self.get_nz_mask(&op.inputs[0])
            }

            PcodeOpcode::IntAnd => {
                if op.inputs.len() < 2 {
                    return mask;
                }
                self.get_nz_mask(&op.inputs[0]) & self.get_nz_mask(&op.inputs[1])
            }

            PcodeOpcode::IntOr => {
                if op.inputs.len() < 2 {
                    return mask;
                }
                self.get_nz_mask(&op.inputs[0]) | self.get_nz_mask(&op.inputs[1])
            }

            PcodeOpcode::IntXor => {
                if op.inputs.len() < 2 {
                    return mask;
                }
                self.get_nz_mask(&op.inputs[0]) | self.get_nz_mask(&op.inputs[1])
            }

            PcodeOpcode::IntLeft | PcodeOpcode::IntRight | PcodeOpcode::IntSRight => {
                if op.inputs.len() < 2 {
                    return mask;
                }
                let in_size = op.inputs[0].size;
                if in_size == 0 || in_size > 8 {
                    return mask;
                }
                let Some(shift_amt) = constant_u32_saturating(&op.inputs[1]) else {
                    return mask;
                };
                let in_mask = self.size_mask(in_size);
                let in_nz = self.get_nz_mask(&op.inputs[0]) & in_mask;
                match op.opcode {
                    PcodeOpcode::IntLeft => safe_shl_u64(in_nz, shift_amt) & mask,
                    PcodeOpcode::IntRight => safe_shr_u64(in_nz, shift_amt) & mask,
                    // An arithmetic shift fills from the sign bit, not with zeros. If
                    // the input's sign bit can be set, so can every bit shifted in.
                    PcodeOpcode::IntSRight => {
                        let logical = safe_shr_u64(in_nz, shift_amt);
                        let sign_bit = in_mask ^ (in_mask >> 1);
                        if in_nz & sign_bit == 0 {
                            logical & mask
                        } else {
                            let fill = in_mask & !safe_shr_u64(in_mask, shift_amt);
                            (logical | fill) & mask
                        }
                    }
                    _ => mask,
                }
            }

            PcodeOpcode::IntZExt => {
                if op.inputs.is_empty() {
                    return mask;
                }
                self.get_nz_mask(&op.inputs[0])
            }

            // For other operations, assume all bits can be set
            _ => mask,
        }
    }

    /// Compute consume masks (which bits are actually used)
    ///
    /// A mask grows backwards from the readers this function contains, so it
    /// is a lower bound on what is consumed, and only for storage nothing
    /// outside the function can read is it the whole answer. That is the
    /// function's unique space. A register is also read by the caller after
    /// `RETURN` (the return value, the stack pointer, callee-saved registers),
    /// by a callee at `CALL`/`CALLIND` (register arguments) and by the target
    /// of a tail branch, and a raw lift names none of those reads: its
    /// `RETURN` takes only the return address and its `CALL` only the target.
    /// With no calling-convention model here, such storage starts fully
    /// consumed. Seeded at zero, x86-64 `lea rax, [rdi+1]` followed by
    /// `test rax, 0xff` gave `rax` the consume mask `0xff`, and
    /// `subvariable_flow` narrowed the add to a byte: `0x35` returned for
    /// `rdi = 0x1234`. `dead_bit` and `try_and_mask`'s zero fold read the
    /// same masks. RAM, and every varnode when the numbering is unknown, is
    /// treated the same way. `live_out_varnodes` (ABI exit storage the caller
    /// resolved) are seeded fully consumed too, whatever space they are in.
    fn compute_consume_masks(&mut self, func: &PcodeFunction, live_out_varnodes: &[Varnode]) {
        let unique_space_id = function_unique_space_id(func);
        let max_iterations = 10;
        let live_out_ranges = resolve_live_out_ranges(func, live_out_varnodes, unique_space_id);

        // Seed: function-local temporaries start unconsumed and grow from
        // their readers; storage observable outside the function, or overlapping
        // a sub/super-register or distinct alias in the same space (so a
        // partially-read write is not dropped), starts fully consumed.
        for (id, info) in &mut self.def_use {
            let local = unique_space_id.is_some_and(|unique| id.space_id == unique);
            info.consume_mask = if !local
                || self.overlapping_storage.contains(id)
                || ranges_overlap(&live_out_ranges, id.space_id, id.offset, id.size)
            {
                truncate_to_varnode_width(u64::MAX, id.size)
            } else {
                0
            };
        }

        // Iterative propagation
        for _ in 0..max_iterations {
            let mut changed = false;

            for block in &func.blocks {
                for op in &block.ops {
                    // Determine what this op consumes from its inputs
                    let input_consume_req = match op.opcode {
                        // Sinks / Critical Ops: Consume everything
                        PcodeOpcode::Store
                        | PcodeOpcode::Branch
                        | PcodeOpcode::CBranch
                        | PcodeOpcode::BranchInd
                        | PcodeOpcode::Call
                        | PcodeOpcode::CallInd
                        | PcodeOpcode::CallOther
                        | PcodeOpcode::Return => u64::MAX,

                        // Propagate from output's consume mask
                        _ => {
                            if let Some(out) = &op.output {
                                self.get_consume_mask(out)
                            } else {
                                u64::MAX // No output but not a sink? Assume full consume (e.g. intrinsics)
                            }
                        }
                    };

                    // Apply to inputs based on opcode logic
                    match op.opcode {
                        PcodeOpcode::Copy | PcodeOpcode::IntOr | PcodeOpcode::IntXor => {
                            // Bits consumed in output are needed from ALL inputs
                            for input in &op.inputs {
                                if self.add_consume(input, input_consume_req) {
                                    changed = true;
                                }
                            }
                        }

                        PcodeOpcode::IntAnd => {
                            // A = B & C
                            // Bits of B consumed = (Bits of A consumed) & (NZMask of C)
                            if op.inputs.len() >= 2 {
                                let mask0 = self.get_nz_mask(&op.inputs[0]);
                                let mask1 = self.get_nz_mask(&op.inputs[1]);

                                // Input 0 consumes: OutputConsume & Input1_NZ
                                if self.add_consume(&op.inputs[0], input_consume_req & mask1) {
                                    changed = true;
                                }
                                // Input 1 consumes: OutputConsume & Input0_NZ
                                if self.add_consume(&op.inputs[1], input_consume_req & mask0) {
                                    changed = true;
                                }
                            }
                        }

                        PcodeOpcode::IntLeft | PcodeOpcode::IntRight | PcodeOpcode::IntSRight => {
                            if op.inputs.len() >= 2 {
                                let in_size = op.inputs[0].size;
                                let out_size = op.output.as_ref().map(|v| v.size).unwrap_or(0);
                                let consumed =
                                    if in_size == 0 || in_size > 8 || out_size == 0 || out_size > 8
                                    {
                                        if input_consume_req == 0 { 0 } else { u64::MAX }
                                    } else if let Some(shift_amt) =
                                        constant_u32_saturating(&op.inputs[1])
                                    {
                                        let in_mask = self.size_mask(in_size);
                                        let out_req = input_consume_req & self.size_mask(out_size);
                                        match op.opcode {
                                            PcodeOpcode::IntLeft => {
                                                safe_shr_u64(out_req, shift_amt) & in_mask
                                            }
                                            PcodeOpcode::IntRight => {
                                                safe_shl_u64(out_req, shift_amt) & in_mask
                                            }
                                            // The top `C` bits of A are copies of B's sign
                                            // bit, so consuming any of them consumes it.
                                            PcodeOpcode::IntSRight => {
                                                let mut req =
                                                    safe_shl_u64(out_req, shift_amt) & in_mask;
                                                let fill =
                                                    in_mask & !safe_shr_u64(in_mask, shift_amt);
                                                if out_req & fill != 0 {
                                                    req |= in_mask ^ (in_mask >> 1);
                                                }
                                                req
                                            }
                                            _ => u64::MAX,
                                        }
                                    } else {
                                        u64::MAX
                                    };
                                if self.add_consume(&op.inputs[0], consumed) {
                                    changed = true;
                                }
                                // Shift amount is fully consumed
                                if self.add_consume(&op.inputs[1], u64::MAX) {
                                    changed = true;
                                }
                            }
                        }

                        PcodeOpcode::SubPiece => {
                            // A = Subpiece(B, offset)
                            // Consumes bits of B at [offset..offset+size]
                            if op.inputs.len() >= 2 {
                                let out_mask = op
                                    .output
                                    .as_ref()
                                    .filter(|out| out.size > 0 && out.size <= 8)
                                    .map_or(u64::MAX, |out| self.size_mask(out.size));
                                let out_req = input_consume_req & out_mask;
                                let shifted_req = match constant_u32_saturating(&op.inputs[1]) {
                                    None => {
                                        if out_req == 0 {
                                            0
                                        } else {
                                            u64::MAX
                                        }
                                    }
                                    Some(offset) => {
                                        // Map consumed bits of A to B at `[offset*8 .. (offset+size)*8)`.
                                        // Slices starting at or past bit 64 cannot fit in a u64 mask.
                                        match offset.checked_mul(8) {
                                            Some(shift) if shift < 64 => out_req << shift,
                                            _ if out_req == 0 => 0,
                                            _ => u64::MAX,
                                        }
                                    }
                                };
                                if self.add_consume(&op.inputs[0], shifted_req) {
                                    changed = true;
                                }
                            }
                        }

                        PcodeOpcode::IntZExt => {
                            // A = ZExt(B)
                            // B is consumed only where A is consumed in the low bits.
                            if !op.inputs.is_empty() {
                                let b_mask = self.size_mask(op.inputs[0].size);
                                if self.add_consume(&op.inputs[0], input_consume_req & b_mask) {
                                    changed = true;
                                }
                            }
                        }

                        PcodeOpcode::IntSExt => {
                            // A = SExt(B)
                            // Any consumed bit of A above B's width reads a copy of B's sign bit.
                            if !op.inputs.is_empty() {
                                let b_size = op.inputs[0].size;
                                let consumed = if b_size == 0 || b_size > 8 {
                                    u64::MAX
                                } else {
                                    let b_mask = self.size_mask(b_size);
                                    let mut req = input_consume_req & b_mask;
                                    if (input_consume_req & !b_mask) != 0 {
                                        req |= b_mask ^ (b_mask >> 1);
                                    }
                                    req
                                };
                                if self.add_consume(&op.inputs[0], consumed) {
                                    changed = true;
                                }
                            }
                        }

                        _ => {
                            // Default: All inputs fully consumed (conservative)
                            // Or propagate full output requirement?
                            // For arithmetic (Add, Sub, Mult), bits propagate complexly.
                            // E.g. Add: Low bits affect high bits (carry).
                            // So if bit N of output is consumed, bits 0..N of inputs are consumed.
                            // For now, let's be conservative and say if ANY output bit is consumed,
                            // ALL input bits are consumed.
                            // UNLESS output is completely unused (input_consume_req == 0).

                            let req = if input_consume_req == 0 { 0 } else { u64::MAX };
                            for input in &op.inputs {
                                if self.add_consume(input, req) {
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }

            if !changed {
                return;
            }
        }

        // Masks only grow, so one cut off before the fixpoint can still be
        // missing bits a reader consumes. Give up on dead bits instead.
        for (id, info) in &mut self.def_use {
            info.consume_mask = truncate_to_varnode_width(u64::MAX, id.size);
        }
    }

    /// Helper to add consume bits to a varnode
    fn add_consume(&mut self, vn: &Varnode, mask: u64) -> bool {
        if vn.is_constant {
            return false;
        }
        let vn_id = VarnodeId::from(vn);
        if let Some(info) = self.def_use.get_mut(&vn_id) {
            let old = info.consume_mask;
            let new = old | mask;
            if new != old {
                info.consume_mask = new;
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcode::{PcodeBasicBlock, PcodeOp, PcodeOpcode, Varnode};

    #[test]
    fn test_def_use_tracking() {
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1000,
                        output: Some(Varnode {
                            space_id: 1,
                            offset: 0x100,
                            size: 4,
                            is_constant: false,
                            constant_val: 0,
                        }),
                        inputs: vec![Varnode::constant(5, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x1000,
                        output: Some(Varnode {
                            space_id: 1,
                            offset: 0x200,
                            size: 4,
                            is_constant: false,
                            constant_val: 0,
                        }),
                        inputs: vec![
                            Varnode {
                                space_id: 1,
                                offset: 0x100,
                                size: 4,
                                is_constant: false,
                                constant_val: 0,
                            },
                            Varnode::constant(3, 4),
                        ],
                        asm_mnemonic: None,
                    },
                ],
            }],
        };

        let mut tracker = DefUseTracker::new();
        tracker.build(&func);

        let Some(v1) = func.blocks[0].ops[0].output.as_ref() else {
            panic!("test setup requires op output")
        };
        assert!(tracker.is_written(v1));
        assert_eq!(tracker.get_uses(v1).len(), 1);
    }

    #[test]
    fn test_nz_mask_and() {
        let vn = Varnode {
            space_id: 1,
            offset: 0x100,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };

        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAnd,
                    address: 0x1000,
                    output: Some(vn.clone()),
                    inputs: vec![Varnode::constant(0x0F, 4), Varnode::constant(0xFF, 4)],
                    asm_mnemonic: None,
                }],
            }],
        };

        let mut tracker = DefUseTracker::new();
        tracker.build(&func);

        let mask = tracker.get_nz_mask(&vn);
        assert_eq!(mask, 0x0F);
    }

    #[test]
    fn subpiece_past_bit_64_consumes_conservatively() {
        // out(8) = SUBPIECE(wide(16), 8): the slice starts at bit 64, which a
        // u64 consume mask cannot express. Must not overflow the shift, and
        // must keep the whole source live.
        let wide = Varnode {
            space_id: 1,
            offset: 0x100,
            size: 16,
            is_constant: false,
            constant_val: 0,
        };
        let out = Varnode {
            space_id: 1,
            offset: 0x200,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::SubPiece,
                        address: 0x1000,
                        output: Some(out.clone()),
                        inputs: vec![wide.clone(), Varnode::constant(8, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Return,
                        address: 0x1004,
                        output: None,
                        inputs: vec![out],
                        asm_mnemonic: None,
                    },
                ],
            }],
        };

        let mut tracker = DefUseTracker::new();
        tracker.build(&func);

        assert_eq!(tracker.get_consume_mask(&wide), u64::MAX);
    }

    fn sright_func(extra_and_mask: Option<i64>) -> (PcodeFunction, Varnode, Varnode) {
        // b:4 is a leaf; a:4 = b s>> 4; [c:4 = a & mask;] return.
        let b = Varnode {
            space_id: 1,
            offset: 0x100,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let a = Varnode {
            space_id: 1,
            offset: 0x200,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let mut ops = vec![PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::IntSRight,
            address: 0x1000,
            output: Some(a.clone()),
            inputs: vec![b.clone(), Varnode::constant(4, 4)],
            asm_mnemonic: None,
        }];
        let result = if let Some(mask) = extra_and_mask {
            let c = Varnode {
                space_id: 1,
                offset: 0x300,
                size: 4,
                is_constant: false,
                constant_val: 0,
            };
            ops.push(PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::IntAnd,
                address: 0x1004,
                output: Some(c.clone()),
                inputs: vec![a.clone(), Varnode::constant(mask, 4)],
                asm_mnemonic: None,
            });
            c
        } else {
            a.clone()
        };
        ops.push(PcodeOp {
            seq_num: 2,
            opcode: PcodeOpcode::Return,
            address: 0x1008,
            output: None,
            inputs: vec![result],
            asm_mnemonic: None,
        });
        (
            PcodeFunction {
                blocks: vec![PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![],
                    ops,
                }],
            },
            b,
            a,
        )
    }

    #[test]
    fn arithmetic_right_shift_may_set_the_bits_it_shifts_in() {
        // b is an unknown 32-bit value, so its sign bit can be 1 and so can the
        // four bits `b s>> 4` shifts in at the top.
        let (func, _b, a) = sright_func(None);
        let mut tracker = DefUseTracker::new();
        tracker.build(&func);
        assert_eq!(tracker.get_nz_mask(&a), 0xFFFF_FFFF);
    }

    #[test]
    fn arithmetic_right_shift_of_a_non_negative_value_shifts_in_zeros() {
        // b & 0x7FFFFFFF has a clear sign bit, so the shift fills with zeros.
        let b = Varnode {
            space_id: 1,
            offset: 0x100,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let masked = Varnode {
            space_id: 1,
            offset: 0x180,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let a = Varnode {
            space_id: 1,
            offset: 0x200,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAnd,
                        address: 0x1000,
                        output: Some(masked.clone()),
                        inputs: vec![b, Varnode::constant(0x7FFF_FFFF, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntSRight,
                        address: 0x1004,
                        output: Some(a.clone()),
                        inputs: vec![masked, Varnode::constant(4, 4)],
                        asm_mnemonic: None,
                    },
                ],
            }],
        };
        let mut tracker = DefUseTracker::new();
        tracker.build(&func);
        assert_eq!(tracker.get_nz_mask(&a), 0x07FF_FFFF);
    }

    #[test]
    fn consuming_the_shifted_in_bits_consumes_the_sign_bit() {
        // a = b s>> 4; c = a & 0xF0000000. Only the top four bits of `a` are
        // wanted, and they are all copies of b's bit 31.
        let (func, b, _a) = sright_func(Some(0xF000_0000u32 as i32 as i64));
        let mut tracker = DefUseTracker::new();
        tracker.build(&func);
        assert_ne!(
            tracker.get_consume_mask(&b) & 0x8000_0000,
            0,
            "b's sign bit feeds the top bits of the result"
        );
    }
}
