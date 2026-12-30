use super::*;
use fission_pcode_ir::cfg::{AddressCfgSnapshot, AddressEdge};
use std::collections::BTreeSet;

/// CFG construction looks up every op and instruction address once per
/// function lift; the maps are never iterated, so the hasher cannot change
/// output order. SipHash dominated these lookups in the instruction profile.
type FastMap<K, V> = HashMap<K, V, std::hash::BuildHasherDefault<rustc_hash::FxHasher>>;

fn is_cfg_split_opcode(opcode: PcodeOpcode) -> bool {
    matches!(
        opcode,
        PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::BranchInd | PcodeOpcode::Return
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectControlTarget {
    Address(u64),
    OpIndex(usize),
}

fn direct_control_target(op: &PcodeOp) -> Option<u64> {
    match op.opcode {
        PcodeOpcode::Branch | PcodeOpcode::CBranch => op.inputs.first().and_then(|vn| {
            if vn.is_constant {
                if vn.offset != 0 {
                    Some(vn.offset)
                } else if vn.constant_val >= 0 {
                    Some(vn.constant_val as u64)
                } else {
                    None
                }
            } else {
                None
            }
        }),
        _ => None,
    }
}

fn direct_control_target_with_symbolic_internal_label(op: &PcodeOp) -> Option<u64> {
    direct_control_target(op).or_else(|| match op.opcode {
        PcodeOpcode::Branch | PcodeOpcode::CBranch => op
            .inputs
            .first()
            .filter(|vn| !vn.is_constant && vn.offset != 0)
            .map(|vn| vn.offset),
        _ => None,
    })
}

fn direct_call_target(op: &PcodeOp) -> Option<u64> {
    if op.opcode != PcodeOpcode::Call {
        return None;
    }
    let target = op.inputs.first()?;
    if target.offset != 0 {
        Some(target.offset)
    } else if target.is_constant && target.constant_val >= 0 {
        Some(target.constant_val as u64)
    } else {
        None
    }
}

fn internal_direct_call_target(ops_at: &[&PcodeOp], reachable: &BTreeSet<u64>) -> Option<u64> {
    ops_at
        .iter()
        .find_map(|op| direct_call_target(op))
        .filter(|target| reachable.contains(target))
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

fn direct_control_target_for_cfg(
    op: &PcodeOp,
    addr_to_op_idx: &FastMap<u64, usize>,
    op_seq_to_idx: &OpIndex,
) -> Option<DirectControlTarget> {
    if matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
        if let Some(target_idx) = op
            .inputs
            .first()
            .and_then(|input| relative_pcode_target_seq(op, input))
            .and_then(|target_seq| op_seq_to_idx.get(&(op.address, target_seq)))
            .copied()
        {
            return Some(DirectControlTarget::OpIndex(target_idx));
        }
    }

    let target = direct_control_target_with_symbolic_internal_label(op)?;
    if let Some(&target_idx) = addr_to_op_idx.get(&target) {
        Some(DirectControlTarget::OpIndex(target_idx))
    } else {
        Some(DirectControlTarget::Address(target))
    }
}

fn cfg_build_diag_enabled() -> bool {
    std::env::var_os("FISSION_PREVIEW_DIAG").is_some()
        || std::env::var_os("FISSION_PREVIEW_DEBUG").is_some()
        || std::env::var_os("FISSION_SLEIGH_CFG_DIAG").is_some()
}

fn cfg_build_diag_log(entry_address: u64, message: &str) {
    if !cfg_build_diag_enabled() {
        return;
    }
    eprintln!("[CFG-DIAG] {message}");
    if std::env::var_os("FISSION_PREVIEW_DEBUG").is_some()
        || std::env::var_os("FISSION_SLEIGH_CFG_DIAG").is_some()
    {
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(format!("/tmp/fission_preview_{entry_address:x}.log"))
            .and_then(|mut f| {
                std::io::Write::write_all(&mut f, format!("[cfg-build] {message}\n").as_bytes())
            });
    }
}

fn format_varnode_diag(vn: &Varnode) -> String {
    format!(
        "space={} off=0x{:x} size={} const={} val={}",
        vn.space_id, vn.offset, vn.size, vn.is_constant, vn.constant_val
    )
}

fn push_successor(successors: &mut Vec<u32>, succ: u32) {
    if !successors.contains(&succ) {
        successors.push(succ);
    }
}

fn instruction_metadata_from_ops(ops: &[PcodeOp]) -> (Vec<u64>, BTreeMap<u64, u64>) {
    let mut addrs: Vec<u64> = ops.iter().map(|op| op.address).collect();
    addrs.sort_unstable();
    addrs.dedup();
    let mut lengths = BTreeMap::new();
    for (idx, &addr) in addrs.iter().enumerate() {
        let len = if idx + 1 < addrs.len() {
            addrs[idx + 1].checked_sub(addr).unwrap_or(1).max(1)
        } else {
            1
        };
        lengths.insert(addr, len);
    }
    (addrs, lengths)
}

/// Build pcode blocks using Ghidra-style instruction-level CFG boundaries.
pub fn build_cfg_blocks(
    entry_address: u64,
    reachable_instruction_addresses: &[u64],
    instruction_lengths: &BTreeMap<u64, u64>,
    ops: Vec<PcodeOp>,
    indirect_targets: &BTreeSet<u64>,
    inferred_indirect_edges: &BTreeMap<u64, Vec<u64>>,
    block_entry_hints: &BTreeSet<u64>,
) -> Vec<PcodeBasicBlock> {
    build_cfg_blocks_with_hints(
        entry_address,
        reachable_instruction_addresses,
        instruction_lengths,
        ops,
        indirect_targets,
        inferred_indirect_edges,
        &InstructionCfgHints {
            block_leaders: block_entry_hints.clone(),
            ..InstructionCfgHints::default()
        },
    )
}

/// Build pcode blocks using Ghidra-style instruction-level CFG boundaries.
pub fn build_cfg_blocks_with_hints(
    entry_address: u64,
    reachable_instruction_addresses: &[u64],
    instruction_lengths: &BTreeMap<u64, u64>,
    ops: Vec<PcodeOp>,
    indirect_targets: &BTreeSet<u64>,
    inferred_indirect_edges: &BTreeMap<u64, Vec<u64>>,
    cfg_hints: &InstructionCfgHints,
) -> Vec<PcodeBasicBlock> {
    build_cfg_blocks_with_hints_and_hosts(
        entry_address,
        reachable_instruction_addresses,
        instruction_lengths,
        ops,
        indirect_targets,
        inferred_indirect_edges,
        cfg_hints,
        None,
    )
}

/// Build pcode blocks using an explicit per-op host instruction address.
///
/// Delay-slot ops lifted inline inside a host instruction carry the slot's PC
/// as `op.address`, which is absent from `reachable_instruction_addresses` and
/// may appear *before* any op carrying the host PC (e.g. MIPS `j` or SPARC
/// `ba`). Supplying the originating host PC lets every op land in its true
/// enclosing block instead of being dropped or attributed to the previous
/// instruction's block.
pub(super) fn build_cfg_blocks_with_hosts(
    entry_address: u64,
    reachable_instruction_addresses: &[u64],
    instruction_lengths: &BTreeMap<u64, u64>,
    ops: Vec<PcodeOp>,
    host_addresses: &[u64],
    indirect_targets: &BTreeSet<u64>,
    inferred_indirect_edges: &BTreeMap<u64, Vec<u64>>,
    cfg_hints: &InstructionCfgHints,
) -> Vec<PcodeBasicBlock> {
    build_cfg_blocks_with_hints_and_hosts(
        entry_address,
        reachable_instruction_addresses,
        instruction_lengths,
        ops,
        indirect_targets,
        inferred_indirect_edges,
        cfg_hints,
        Some(host_addresses),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_cfg_blocks_with_hints_and_hosts(
    entry_address: u64,
    reachable_instruction_addresses: &[u64],
    instruction_lengths: &BTreeMap<u64, u64>,
    ops: Vec<PcodeOp>,
    indirect_targets: &BTreeSet<u64>,
    inferred_indirect_edges: &BTreeMap<u64, Vec<u64>>,
    cfg_hints: &InstructionCfgHints,
    host_addresses: Option<&[u64]>,
) -> Vec<PcodeBasicBlock> {
    if ops.is_empty() {
        return Vec::new();
    }

    cfg_build_diag_log(
        entry_address,
        &format!(
            "start entry=0x{:x} op_count={} instr_count={}",
            entry_address,
            ops.len(),
            reachable_instruction_addresses.len()
        ),
    );

    let reachable: BTreeSet<u64> = reachable_instruction_addresses.iter().copied().collect();
    let (snapshot, owners) = build_instruction_cfg_snapshot_with_owners(
        entry_address,
        reachable_instruction_addresses,
        instruction_lengths,
        &ops,
        indirect_targets,
        inferred_indirect_edges,
        cfg_hints,
        false,
    );

    let inner_exits =
        inner_conditional_exit_ops(&ops, reachable_instruction_addresses, instruction_lengths);
    let leaders = snapshot.block_starts;
    let leader_to_index: FastMap<u64, u32> = leaders
        .iter()
        .enumerate()
        .map(|(idx, leader)| (*leader, idx as u32))
        .collect();

    let mut blocks: Vec<PcodeBasicBlock> = leaders
        .iter()
        .enumerate()
        .map(|(idx, &start_address)| PcodeBasicBlock {
            index: idx as u32,
            start_address,
            successors: Vec::new(),
            ops: Vec::new(),
        })
        .collect();

    if let Some(hosts) = host_addresses {
        debug_assert_eq!(hosts.len(), ops.len());
    }
    let mut last_reachable_addr: Option<u64> = None;
    let mut last_block_idx: Option<usize> = None;
    for (op_idx, op) in ops.into_iter().enumerate() {
        let lookup_addr = host_addresses
            .and_then(|hosts| hosts.get(op_idx).copied())
            .unwrap_or(op.address);
        let leader = match &owners {
            Some(owners) => owners.get(&lookup_addr).copied(),
            None => leader_for_target(lookup_addr, &leaders, &reachable),
        };
        let block_idx = if let Some(leader) = leader {
            last_reachable_addr = Some(lookup_addr);
            let Some(&idx) = leader_to_index.get(&leader) else {
                continue;
            };
            last_block_idx = Some(idx as usize);
            idx as usize
        } else if host_addresses.is_none() {
            if let (Some(base), Some(idx)) = (last_reachable_addr, last_block_idx) {
                // Delay-slot ops lifted inline inside a terminal branch/return carry
                // the slot address, which is absent from `reachable`; keep them in the
                // enclosing instruction's block instead of dropping them.
                if op_is_in_host_delay_slot(base, op.address, instruction_lengths) {
                    idx
                } else {
                    continue;
                }
            } else {
                continue;
            }
        } else {
            continue;
        };
        blocks[block_idx].ops.push(op);
    }

    for edge in snapshot.edges {
        let Some(&from_idx) = leader_to_index.get(&edge.from) else {
            continue;
        };
        let Some(&to_idx) = leader_to_index.get(&edge.to) else {
            continue;
        };
        push_successor(&mut blocks[from_idx as usize].successors, to_idx);
    }

    for block in &mut blocks {
        block.successors.sort_unstable();
        block.successors.dedup();
    }

    split_blocks_at_inner_conditional_exits(blocks, &inner_exits)
}

/// `CBranch` ops that leave their instruction for its fall-through while the
/// rest of the instruction goes on to another control exit.
///
/// x86's repeat prefix is the common case: `rep stosq` lowers to
/// `if (rcx == 0) goto inst_next; rcx--; store; goto inst_start`. The
/// conditional branch to `inst_next` is the loop's exit and the trailing
/// branch is its back edge, so the instruction has two control exits in one
/// block. A block can have only one terminator: downstream, the conditional
/// one was read as a guarded skip to the end of the block (the cmov shape),
/// which leaves the back edge as the only successor and turns the loop into
/// `while (1)` with no way out -- every statement after it unreachable.
///
/// Keyed by `(address, seq_num)`, the identity a lifted op keeps, and mapped
/// to the fall-through address the branch exits to.
fn inner_conditional_exit_ops(
    ops: &[PcodeOp],
    reachable_instruction_addresses: &[u64],
    instruction_lengths: &BTreeMap<u64, u64>,
) -> BTreeMap<(u64, u32), u64> {
    let mut ops_by_addr: FastMap<u64, Vec<&PcodeOp>> = FastMap::default();
    for op in ops {
        ops_by_addr.entry(op.address).or_default().push(op);
    }
    let op_seq_to_idx = build_op_index_maps(ops);
    let mut exits = BTreeMap::new();
    for &addr in reachable_instruction_addresses {
        let Some(ops_at) = ops_by_addr.get(&addr) else {
            continue;
        };
        let Some(fallthrough) = instruction_fallthrough(addr, instruction_lengths) else {
            continue;
        };
        for (pos, op) in ops_at.iter().enumerate() {
            if op.opcode != PcodeOpcode::CBranch
                || pos + 1 >= ops_at.len()
                || targets_own_instruction_internally(op, ops, &op_seq_to_idx, instruction_lengths)
                || control_op_branch_target_address(op, ops, &op_seq_to_idx) != Some(fallthrough)
            {
                continue;
            }
            if cbranch_equal_target_is_cfg_split(
                op,
                fallthrough,
                ops_at,
                ops,
                &op_seq_to_idx,
                instruction_lengths,
            ) {
                exits.insert((op.address, op.seq_num), fallthrough);
            }
        }
    }
    exits
}

/// End a block at each op in `inner_exits`, the way Ghidra ends a p-code
/// basic block at every branch whether or not it is the last op of its
/// instruction.
///
/// The piece before the split exits to the fall-through block or continues
/// into the next piece; the last piece keeps the original block's successors
/// except the fall-through, which only the split branch reached, when it ends
/// in an unconditional exit of its own. A later piece starts at its split
/// instruction's address; when that instruction opens the block (a repeat
/// prefix, whose back edge targets it) the pieces share the address, and an
/// address-keyed branch still lands on the first piece -- the exit test.
/// Pieces stay adjacent so layout order is preserved.
fn split_blocks_at_inner_conditional_exits(
    blocks: Vec<PcodeBasicBlock>,
    inner_exits: &BTreeMap<(u64, u32), u64>,
) -> Vec<PcodeBasicBlock> {
    if inner_exits.is_empty() {
        return blocks;
    }
    let mut first_by_start: FastMap<u64, u32> = FastMap::default();
    for block in &blocks {
        first_by_start
            .entry(block.start_address)
            .or_insert(block.index);
    }

    // Split each block's ops into pieces, remembering for each non-final
    // piece the address its trailing CBranch exits to.
    let mut pieces_per_block: Vec<Vec<(Vec<PcodeOp>, Option<u64>)>> = Vec::new();
    for block in &blocks {
        let mut pieces = Vec::new();
        let mut current = Vec::new();
        let last = block.ops.len().saturating_sub(1);
        for (idx, op) in block.ops.iter().enumerate() {
            let exit_target = (idx < last)
                .then(|| inner_exits.get(&(op.address, op.seq_num)).copied())
                .flatten();
            current.push(op.clone());
            if exit_target.is_some() {
                pieces.push((std::mem::take(&mut current), exit_target));
            }
        }
        pieces.push((current, None));
        pieces_per_block.push(pieces);
    }
    if pieces_per_block.iter().all(|pieces| pieces.len() == 1) {
        return blocks;
    }

    let mut new_first = Vec::with_capacity(blocks.len());
    let mut next_index = 0u32;
    for pieces in &pieces_per_block {
        new_first.push(next_index);
        next_index += pieces.len() as u32;
    }
    let remap = |old: u32| new_first.get(old as usize).copied();
    let new_index_for_start = |address: u64| {
        first_by_start
            .get(&address)
            .and_then(|&old| new_first.get(old as usize).copied())
    };

    let mut out = Vec::with_capacity(next_index as usize);
    for (block, pieces) in blocks.into_iter().zip(pieces_per_block) {
        let base = new_first[block.index as usize];
        let piece_count = pieces.len();
        let mapped_successors: Vec<u32> = block
            .successors
            .iter()
            .filter_map(|&succ| remap(succ))
            .collect();
        let mut exit_targets = Vec::new();
        for (offset, (ops, exit_target)) in pieces.into_iter().enumerate() {
            let index = base + offset as u32;
            let mut successors = Vec::new();
            if offset + 1 < piece_count {
                if let Some(target) = exit_target.and_then(new_index_for_start) {
                    exit_targets.push(target);
                    push_successor(&mut successors, target);
                }
                push_successor(&mut successors, index + 1);
            } else {
                let ends_in_exit = ops.last().is_some_and(|op| {
                    matches!(
                        op.opcode,
                        PcodeOpcode::Branch | PcodeOpcode::BranchInd | PcodeOpcode::Return
                    )
                });
                for &succ in &mapped_successors {
                    if ends_in_exit && exit_targets.contains(&succ) {
                        continue;
                    }
                    push_successor(&mut successors, succ);
                }
            }
            successors.sort_unstable();
            successors.dedup();
            // A piece starts where its first op's instruction starts: the
            // original block's start for the first piece, the split
            // instruction's address for the rest (the same address when the
            // split instruction opens the block, as a repeat prefix's
            // back-edge target does).
            let start_address = if offset == 0 {
                block.start_address
            } else {
                ops.first().map_or(block.start_address, |op| op.address)
            };
            out.push(PcodeBasicBlock {
                index,
                start_address,
                successors,
                ops,
            });
        }
    }
    out
}

/// Convenience wrapper for unit tests that only provide flattened pcode ops.
pub fn build_cfg_blocks_from_ops(
    entry_address: u64,
    ops: Vec<PcodeOp>,
    indirect_targets: &BTreeSet<u64>,
) -> Vec<PcodeBasicBlock> {
    let (reachable, lengths) = instruction_metadata_from_ops(&ops);
    build_cfg_blocks(
        entry_address,
        &reachable,
        &lengths,
        ops,
        indirect_targets,
        &BTreeMap::new(),
        &BTreeSet::new(),
    )
}

fn instruction_fallthrough(address: u64, instruction_lengths: &BTreeMap<u64, u64>) -> Option<u64> {
    let len = instruction_lengths.get(&address).copied()?;
    address.checked_add(len)
}

/// Whether an op at `op_address` belongs to the delay slot lifted inline with
/// the instruction at `host_address`. The host's recorded instruction length
/// bounds the window; no fixed byte-width heuristic is used.
fn op_is_in_host_delay_slot(
    host_address: u64,
    op_address: u64,
    instruction_lengths: &BTreeMap<u64, u64>,
) -> bool {
    if op_address <= host_address {
        return false;
    }
    instruction_lengths
        .get(&host_address)
        .is_some_and(|&len| len > 0 && op_address - host_address <= len)
}

/// Where a function's ops are in its op list.
struct OpIndex {
    /// By instruction and sequence number; the last op with a key.
    by_instruction: FastMap<(u64, u32), usize>,
    /// By sequence number alone; the first op with one. Only a branch whose
    /// target is no op of its own instruction asks, so it is built then.
    by_seq: std::cell::OnceCell<FastMap<u32, usize>>,
}

impl OpIndex {
    fn get(&self, key: &(u64, u32)) -> Option<&usize> {
        self.by_instruction.get(key)
    }

    /// The first of `ops`, the list this index was built from, numbered `seq`.
    fn first_with_seq(&self, ops: &[PcodeOp], seq: u32) -> Option<usize> {
        self.by_seq
            .get_or_init(|| {
                let mut first = FastMap::default();
                for (idx, op) in ops.iter().enumerate() {
                    first.entry(op.seq_num).or_insert(idx);
                }
                first
            })
            .get(&seq)
            .copied()
    }
}

fn build_op_index_maps(ops: &[PcodeOp]) -> OpIndex {
    let mut by_instruction = FastMap::default();
    for (idx, op) in ops.iter().enumerate() {
        by_instruction.insert((op.address, op.seq_num), idx);
    }
    OpIndex {
        by_instruction,
        by_seq: std::cell::OnceCell::new(),
    }
}

fn control_op_branch_target_address(
    op: &PcodeOp,
    ops: &[PcodeOp],
    op_seq_to_idx: &OpIndex,
) -> Option<u64> {
    if !matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
        return None;
    }
    if let Some(input) = op.inputs.first() {
        if let Some(target_seq) = relative_pcode_target_seq(op, input) {
            if let Some(&idx) = op_seq_to_idx.get(&(op.address, target_seq)) {
                return Some(ops[idx].address);
            }
            if let Some(idx) = op_seq_to_idx.first_with_seq(ops, target_seq) {
                return Some(ops[idx].address);
            }
        }
    }
    direct_control_target_with_symbolic_internal_label(op)
}

/// Whether this control op branches to another P-code op of its *own*
/// instruction rather than to a machine address.
///
/// SLEIGH emits these instruction-internal labels routinely -- ARM's IT
/// blocks, x86's repeat prefixes -- and they carry no machine-level control
/// flow, so they must not split the block. The test is the resolution path,
/// not the resulting address: a machine branch whose target *equals* its own
/// instruction address is a genuine self-loop (Thumb's `b .`, the idiom every
/// Cortex-M `Default_Handler` ends in), and treating that as internal erases
/// the loop from the CFG entirely -- no leader, no back edge, and a body that
/// renders as a bare `goto` to the function entry.
fn targets_own_instruction_internally(
    op: &PcodeOp,
    ops: &[PcodeOp],
    op_seq_to_idx: &OpIndex,
    instruction_lengths: &BTreeMap<u64, u64>,
) -> bool {
    let Some(target_seq) = op
        .inputs
        .first()
        .and_then(|input| relative_pcode_target_seq(op, input))
    else {
        return false;
    };
    let Some(idx) = op_seq_to_idx
        .get(&(op.address, target_seq))
        .copied()
        .or_else(|| op_seq_to_idx.first_with_seq(ops, target_seq))
    else {
        return false;
    };
    let target_addr = ops[idx].address;
    if target_addr == op.address {
        return true;
    }
    // A delay-slot instruction wrapped inside its host instruction carries the
    // slot address (`op.address > target_addr`) and can branch relative-seq to
    // the enclosing instruction's trailing branch/return.
    op_is_in_host_delay_slot(target_addr, op.address, instruction_lengths)
        && ops
            .iter()
            .any(|prev| prev.address == target_addr && prev.seq_num < op.seq_num)
}

fn control_op_splits_instruction_cfg(
    op: &PcodeOp,
    ops: &[PcodeOp],
    ops_at: &[&PcodeOp],
    op_seq_to_idx: &OpIndex,
    instruction_lengths: &BTreeMap<u64, u64>,
) -> bool {
    match op.opcode {
        PcodeOpcode::Return | PcodeOpcode::BranchInd => true,
        PcodeOpcode::Branch | PcodeOpcode::CBranch => {
            if targets_own_instruction_internally(op, ops, op_seq_to_idx, instruction_lengths) {
                return false;
            }
            let Some(fallthrough) = instruction_fallthrough(op.address, instruction_lengths) else {
                return true;
            };
            let branch_target = control_op_branch_target_address(op, ops, op_seq_to_idx)
                .or_else(|| direct_control_target_with_symbolic_internal_label(op));
            match branch_target {
                Some(target) if target != fallthrough => true,
                Some(_) if op.opcode == PcodeOpcode::CBranch => cbranch_equal_target_is_cfg_split(
                    op,
                    fallthrough,
                    ops_at,
                    ops,
                    op_seq_to_idx,
                    instruction_lengths,
                ),
                Some(_) => false,
                None => true,
            }
        }
        _ => false,
    }
}

fn instruction_cfg_split_ops<'a>(
    ops_at: &[&'a PcodeOp],
    ops: &[PcodeOp],
    op_seq_to_idx: &OpIndex,
    instruction_lengths: &BTreeMap<u64, u64>,
) -> Vec<&'a PcodeOp> {
    ops_at
        .iter()
        .copied()
        .filter(|op| {
            is_cfg_split_opcode(op.opcode)
                && control_op_splits_instruction_cfg(
                    op,
                    ops,
                    ops_at,
                    op_seq_to_idx,
                    instruction_lengths,
                )
        })
        .collect()
}

fn instruction_control_terminator<'a>(ops: &[&'a PcodeOp]) -> Option<&'a PcodeOp> {
    // Prefer the first control-flow op within an instruction. Some ISAs (for example
    // ARM Thumb IT) emit CBranch before Return/CallOther in the same instruction;
    // the last control op would hide the fallthrough edge.
    ops.iter()
        .copied()
        .find(|op| is_cfg_split_opcode(op.opcode))
}

fn cbranch_shares_instruction_with_control_exit(
    cbranch_op: &PcodeOp,
    ops_at: &[&PcodeOp],
    ops: &[PcodeOp],
    op_seq_to_idx: &OpIndex,
    instruction_lengths: &BTreeMap<u64, u64>,
) -> bool {
    let Some(cbranch_idx) = ops_at.iter().position(|op| std::ptr::eq(*op, cbranch_op)) else {
        return false;
    };
    let fallthrough = instruction_fallthrough(cbranch_op.address, instruction_lengths);
    ops_at[cbranch_idx + 1..].iter().any(|op| match op.opcode {
        PcodeOpcode::Return | PcodeOpcode::BranchInd => true,
        PcodeOpcode::Branch => {
            control_op_splits_instruction_cfg(op, ops, ops_at, op_seq_to_idx, instruction_lengths)
        }
        // Conditional-repeat prefixes (`repz`/`repnz` with `cmps`/`scas`) end
        // in a `CBranch` back to `inst_start` rather than an unconditional
        // `Branch`. Only check non-fallthrough targets here so two `CBranch`
        // ops targeting `fallthrough` cannot recurse through
        // `cbranch_equal_target_is_cfg_split`.
        PcodeOpcode::CBranch => {
            !targets_own_instruction_internally(op, ops, op_seq_to_idx, instruction_lengths)
                && fallthrough.is_none_or(|ft| {
                    control_op_branch_target_address(op, ops, op_seq_to_idx)
                        .or_else(|| direct_control_target_with_symbolic_internal_label(op))
                        .is_some_and(|target| target != ft)
                })
        }
        _ => false,
    })
}

fn cbranch_equal_target_is_cfg_split(
    cbranch_op: &PcodeOp,
    fallthrough: u64,
    ops_at: &[&PcodeOp],
    ops: &[PcodeOp],
    op_seq_to_idx: &OpIndex,
    instruction_lengths: &BTreeMap<u64, u64>,
) -> bool {
    fallthrough != cbranch_op.address
        && cbranch_shares_instruction_with_control_exit(
            cbranch_op,
            ops_at,
            ops,
            op_seq_to_idx,
            instruction_lengths,
        )
}

fn leader_for_target(target: u64, leaders: &[u64], reachable: &BTreeSet<u64>) -> Option<u64> {
    if !reachable.contains(&target) {
        return None;
    }
    if leaders.binary_search(&target).is_ok() {
        return Some(target);
    }
    let idx = leaders.partition_point(|leader| *leader <= target);
    if idx == 0 {
        return None;
    }
    Some(leaders[idx - 1])
}

fn push_address_edge(edges: &mut Vec<AddressEdge>, from: u64, to: u64) {
    let edge = AddressEdge { from, to };
    if !edges.contains(&edge) {
        edges.push(edge);
    }
}

/// Instruction-level CFG aligned with Ghidra `BasicBlockModel` (call fall-through, nop leaders).
pub fn build_instruction_cfg_snapshot(
    entry_address: u64,
    reachable_instruction_addresses: &[u64],
    instruction_lengths: &BTreeMap<u64, u64>,
    ops: &[PcodeOp],
    indirect_targets: &BTreeSet<u64>,
    inferred_indirect_edges: &BTreeMap<u64, Vec<u64>>,
    cfg_hints: &InstructionCfgHints,
    stop_at_indirect_branch: bool,
) -> AddressCfgSnapshot {
    build_instruction_cfg_snapshot_with_owners(
        entry_address,
        reachable_instruction_addresses,
        instruction_lengths,
        ops,
        indirect_targets,
        inferred_indirect_edges,
        cfg_hints,
        stop_at_indirect_branch,
    )
    .0
}

/// Whether some reachable instruction starts strictly inside the bytes of
/// another reachable one: the code contains overlapping instruction streams
/// (a jump into the middle of an instruction, as opaque-predicate
/// obfuscation produces). Delay-slot ops carry addresses that are not in the
/// reachable set, so they never count.
fn has_overlapping_instructions(
    reachable_instruction_addresses: &[u64],
    instruction_lengths: &BTreeMap<u64, u64>,
) -> bool {
    let mut sorted = reachable_instruction_addresses.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    sorted.windows(2).any(|pair| {
        instruction_lengths
            .get(&pair[0])
            .is_some_and(|len| pair[0].saturating_add(*len) > pair[1])
    })
}

/// [`build_instruction_cfg_snapshot`], plus -- only when the code has
/// overlapping instruction streams -- which block each instruction belongs
/// to.
///
/// Without overlap, a block is the run of instructions between its leader and
/// the next one, so an instruction's block follows from its address. With
/// overlap that stops being true: in `jz L; xor rax,imm; ...` where `L` lands
/// inside the `xor`, the instructions the `xor` decodes into (at addresses
/// above `L`) still belong to the block that starts at the `xor`, and the
/// instruction at `L` belongs to a different block that merely sits between
/// them in address order. Blocks are then the fall-through chains from their
/// leaders, and an instruction two chains reach is a merge point and so a
/// leader itself.
pub(super) fn build_instruction_cfg_snapshot_with_owners(
    entry_address: u64,
    reachable_instruction_addresses: &[u64],
    instruction_lengths: &BTreeMap<u64, u64>,
    ops: &[PcodeOp],
    indirect_targets: &BTreeSet<u64>,
    inferred_indirect_edges: &BTreeMap<u64, Vec<u64>>,
    cfg_hints: &InstructionCfgHints,
    stop_at_indirect_branch: bool,
) -> (AddressCfgSnapshot, Option<BTreeMap<u64, u64>>) {
    let reachable: BTreeSet<u64> = reachable_instruction_addresses.iter().copied().collect();
    if reachable.is_empty() {
        return (
            AddressCfgSnapshot {
                model: "pcode_instruction_cfg".to_string(),
                function_address: entry_address,
                block_starts: Vec::new(),
                edges: Vec::new(),
                exit_blocks: Vec::new(),
            },
            None,
        );
    }

    let mut ops_by_addr: FastMap<u64, Vec<&PcodeOp>> = FastMap::default();
    for op in ops {
        ops_by_addr.entry(op.address).or_default().push(op);
    }
    let op_seq_to_idx = build_op_index_maps(ops);

    let mut leaders = BTreeSet::new();
    if reachable.contains(&entry_address) {
        leaders.insert(entry_address);
    } else if let Some(&first) = reachable_instruction_addresses.first() {
        leaders.insert(first);
    }
    for target in indirect_targets {
        if reachable.contains(target) {
            leaders.insert(*target);
        }
    }
    for hint in &cfg_hints.block_leaders {
        if reachable.contains(hint) {
            leaders.insert(*hint);
        }
    }

    let noreturn = &cfg_hints.noreturn_callsites;

    for &addr in reachable_instruction_addresses {
        let Some(ops_at) = ops_by_addr.get(&addr) else {
            continue;
        };

        if let Some(target) = internal_direct_call_target(ops_at, &reachable) {
            leaders.insert(target);
            if !noreturn.contains(&addr) {
                if let Some(fallthrough) = instruction_fallthrough(addr, instruction_lengths) {
                    if reachable.contains(&fallthrough) {
                        leaders.insert(fallthrough);
                    }
                }
            }
        }

        for term in instruction_cfg_split_ops(ops_at, ops, &op_seq_to_idx, instruction_lengths) {
            match term.opcode {
                PcodeOpcode::Branch => {
                    if let Some(target) =
                        control_op_branch_target_address(term, ops, &op_seq_to_idx)
                    {
                        leaders.insert(target);
                    }
                }
                PcodeOpcode::CBranch => {
                    let branch_target = control_op_branch_target_address(term, ops, &op_seq_to_idx);
                    if let Some(fallthrough) = instruction_fallthrough(addr, instruction_lengths) {
                        if branch_target != Some(fallthrough) {
                            if let Some(target) = branch_target {
                                leaders.insert(target);
                            }
                            if reachable.contains(&fallthrough) {
                                leaders.insert(fallthrough);
                            }
                        } else if cbranch_equal_target_is_cfg_split(
                            term,
                            fallthrough,
                            ops_at,
                            ops,
                            &op_seq_to_idx,
                            instruction_lengths,
                        ) {
                            if reachable.contains(&fallthrough) {
                                leaders.insert(fallthrough);
                            }
                        }
                    } else if let Some(target) = branch_target {
                        leaders.insert(target);
                    }
                }
                PcodeOpcode::BranchInd => {
                    if !stop_at_indirect_branch {
                        if let Some(targets) = inferred_indirect_edges.get(&addr) {
                            for target in targets {
                                if reachable.contains(target) {
                                    leaders.insert(*target);
                                }
                            }
                        }
                        for target in indirect_targets {
                            if reachable.contains(target) {
                                leaders.insert(*target);
                            }
                        }
                    }
                }
                PcodeOpcode::Return => {}
                _ => {}
            }
        }
    }

    // An instruction that two different instructions fall through into is a
    // merge point. It only happens when instruction streams overlap.
    let overlapping =
        has_overlapping_instructions(reachable_instruction_addresses, instruction_lengths);
    // Same terminators the leader scan used: an instruction-internal relative
    // `Branch` does not end the instruction's flow.
    let ends_flow = |addr: u64| {
        ops_by_addr.get(&addr).is_some_and(|ops_at| {
            instruction_cfg_split_ops(ops_at, ops, &op_seq_to_idx, instruction_lengths)
                .iter()
                .any(|op| {
                    matches!(
                        op.opcode,
                        PcodeOpcode::Branch | PcodeOpcode::BranchInd | PcodeOpcode::Return
                    )
                })
        })
    };
    if overlapping {
        let mut fallthrough_predecessors: BTreeMap<u64, usize> = BTreeMap::new();
        for &addr in reachable_instruction_addresses {
            if ends_flow(addr) {
                continue;
            }
            if let Some(next) = instruction_fallthrough(addr, instruction_lengths) {
                if reachable.contains(&next) {
                    *fallthrough_predecessors.entry(next).or_default() += 1;
                }
            }
        }
        leaders.extend(
            fallthrough_predecessors
                .into_iter()
                .filter(|(_, count)| *count > 1)
                .map(|(addr, _)| addr),
        );
    }

    let block_starts: Vec<u64> = leaders
        .into_iter()
        .filter(|leader| reachable.contains(leader))
        .collect();

    // With overlap, a block is the fall-through chain from its leader.
    let owners: Option<BTreeMap<u64, u64>> = overlapping.then(|| {
        let leader_set: BTreeSet<u64> = block_starts.iter().copied().collect();
        let mut owners = BTreeMap::new();
        for &leader in &block_starts {
            let mut cur = leader;
            loop {
                if owners.insert(cur, leader).is_some() {
                    break;
                }
                if ends_flow(cur) {
                    break;
                }
                match instruction_fallthrough(cur, instruction_lengths) {
                    Some(next) if reachable.contains(&next) && !leader_set.contains(&next) => {
                        cur = next;
                    }
                    _ => break,
                }
            }
        }
        owners
    });

    let mut edges = Vec::new();
    let mut exit_blocks = Vec::new();

    for (idx, &leader) in block_starts.iter().enumerate() {
        let next_leader = block_starts.get(idx + 1).copied();
        let block_addrs: Vec<u64> = match &owners {
            Some(owners) => {
                let mut members: Vec<(u64, u64)> = owners
                    .iter()
                    .filter(|(_, owner)| **owner == leader)
                    .map(|(addr, _)| (*addr, *addr))
                    .collect();
                // Chain order is address order within one stream.
                members.sort_unstable();
                members.into_iter().map(|(addr, _)| addr).collect()
            }
            None => reachable_instruction_addresses
                .iter()
                .copied()
                .filter(|addr| *addr >= leader && next_leader.is_none_or(|next| *addr < next))
                .collect(),
        };
        let Some(&last_addr) = block_addrs.last() else {
            continue;
        };

        let mut successors = Vec::new();
        if let Some(ops_at) = ops_by_addr.get(&last_addr) {
            let internal_call_target = internal_direct_call_target(ops_at, &reachable);
            if let Some(target) = internal_call_target {
                if let Some(dst) = leader_for_target(target, &block_starts, &reachable) {
                    successors.push(dst);
                }
                if !noreturn.contains(&last_addr) {
                    if let Some(fallthrough) =
                        instruction_fallthrough(last_addr, instruction_lengths)
                    {
                        if let Some(dst) = leader_for_target(fallthrough, &block_starts, &reachable)
                        {
                            successors.push(dst);
                        }
                    }
                }
            }
            let split_ops =
                instruction_cfg_split_ops(ops_at, ops, &op_seq_to_idx, instruction_lengths);
            if !split_ops.is_empty() {
                for term in split_ops {
                    match term.opcode {
                        PcodeOpcode::Branch => {
                            if let Some(target) =
                                control_op_branch_target_address(term, ops, &op_seq_to_idx)
                            {
                                if let Some(dst) =
                                    leader_for_target(target, &block_starts, &reachable)
                                {
                                    successors.push(dst);
                                }
                            }
                        }
                        PcodeOpcode::CBranch => {
                            let branch_target =
                                control_op_branch_target_address(term, ops, &op_seq_to_idx);
                            if let Some(fallthrough) =
                                instruction_fallthrough(last_addr, instruction_lengths)
                            {
                                if branch_target != Some(fallthrough) {
                                    if let Some(target) = branch_target {
                                        if let Some(dst) =
                                            leader_for_target(target, &block_starts, &reachable)
                                        {
                                            successors.push(dst);
                                        }
                                    }
                                    if let Some(dst) =
                                        leader_for_target(fallthrough, &block_starts, &reachable)
                                    {
                                        successors.push(dst);
                                    }
                                } else if cbranch_equal_target_is_cfg_split(
                                    term,
                                    fallthrough,
                                    ops_at,
                                    ops,
                                    &op_seq_to_idx,
                                    instruction_lengths,
                                ) {
                                    if let Some(dst) =
                                        leader_for_target(fallthrough, &block_starts, &reachable)
                                    {
                                        successors.push(dst);
                                    }
                                } else if let Some(dst) =
                                    leader_for_target(fallthrough, &block_starts, &reachable)
                                {
                                    // cmov-style CBranch: pcode models conditional dataflow, not
                                    // an instruction-level CFG split, but execution still falls through.
                                    successors.push(dst);
                                }
                            } else if let Some(target) = branch_target {
                                if let Some(dst) =
                                    leader_for_target(target, &block_starts, &reachable)
                                {
                                    successors.push(dst);
                                }
                            }
                        }
                        PcodeOpcode::Return => {}
                        PcodeOpcode::BranchInd => {
                            if !stop_at_indirect_branch {
                                let mut indirect = inferred_indirect_edges
                                    .get(&last_addr)
                                    .cloned()
                                    .unwrap_or_default();
                                indirect.extend(
                                    indirect_targets
                                        .iter()
                                        .copied()
                                        .filter(|target| reachable.contains(target)),
                                );
                                indirect.sort_unstable();
                                indirect.dedup();
                                for target in indirect {
                                    if let Some(dst) =
                                        leader_for_target(target, &block_starts, &reachable)
                                    {
                                        successors.push(dst);
                                    }
                                }
                            }
                        }
                        _ => {
                            if !noreturn.contains(&last_addr) {
                                if let Some(fallthrough) =
                                    instruction_fallthrough(last_addr, instruction_lengths)
                                {
                                    if let Some(dst) =
                                        leader_for_target(fallthrough, &block_starts, &reachable)
                                    {
                                        successors.push(dst);
                                    }
                                }
                            }
                        }
                    }
                }
            } else if internal_call_target.is_none() && !noreturn.contains(&last_addr) {
                if let Some(fallthrough) = instruction_fallthrough(last_addr, instruction_lengths) {
                    if let Some(dst) = leader_for_target(fallthrough, &block_starts, &reachable) {
                        successors.push(dst);
                    }
                }
            }
        } else if !noreturn.contains(&last_addr) {
            if let Some(fallthrough) = instruction_fallthrough(last_addr, instruction_lengths) {
                if let Some(dst) = leader_for_target(fallthrough, &block_starts, &reachable) {
                    successors.push(dst);
                }
            }
        }

        successors.sort_unstable();
        successors.dedup();
        if successors.is_empty() {
            exit_blocks.push(leader);
        }
        for dst in successors {
            push_address_edge(&mut edges, leader, dst);
        }
    }

    for (from_instr, to) in &cfg_hints.flow_edges {
        if !reachable.contains(from_instr) || !reachable.contains(to) {
            continue;
        }
        let owned = |addr: u64| {
            owners
                .as_ref()
                .and_then(|owners| owners.get(&addr).copied())
        };
        let Some(from_leader) = owned(*from_instr)
            .or_else(|| leader_for_target(*from_instr, &block_starts, &reachable))
        else {
            continue;
        };
        let Some(to_leader) =
            owned(*to).or_else(|| leader_for_target(*to, &block_starts, &reachable))
        else {
            continue;
        };
        push_address_edge(&mut edges, from_leader, to_leader);
    }

    let mut snapshot = AddressCfgSnapshot {
        model: "pcode_instruction_cfg".to_string(),
        function_address: entry_address,
        block_starts,
        edges,
        exit_blocks,
    };
    snapshot.canonicalize();
    (snapshot, owners)
}

#[cfg(test)]
mod instruction_cfg_tests {
    use super::*;

    fn const_vn(val: u64) -> Varnode {
        Varnode {
            space_id: 0,
            offset: val,
            size: 8,
            is_constant: true,
            constant_val: val as i64,
        }
    }

    fn op_at(seq_num: u32, opcode: PcodeOpcode, address: u64, inputs: Vec<Varnode>) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode,
            address,
            output: None,
            inputs,
            asm_mnemonic: None,
        }
    }

    /// `jz 0x1006` at 0x1000 over a 5-byte instruction at 0x1002 whose bytes
    /// decode, from 0x1007, into a second stream; 0x1006 lands inside it.
    ///
    ///   0x1000 cbranch -> 0x1006     (2 bytes)
    ///   0x1002 copy, 0x1007 copy     (5 + 1 bytes: the stream that never runs)
    ///   0x1006 copy                  (2 bytes: the stream that does)
    ///   0x1008 return                (both streams reach it)
    fn overlapping_streams() -> (Vec<u64>, BTreeMap<u64, u64>, Vec<PcodeOp>) {
        let reachable = vec![0x1000, 0x1002, 0x1006, 0x1007, 0x1008];
        let lengths = BTreeMap::from([
            (0x1000, 2),
            (0x1002, 5),
            (0x1006, 2),
            (0x1007, 1),
            (0x1008, 1),
        ]);
        let ops = vec![
            op_at(0, PcodeOpcode::CBranch, 0x1000, vec![const_vn(0x1006)]),
            op_at(1, PcodeOpcode::Copy, 0x1002, vec![]),
            op_at(2, PcodeOpcode::Copy, 0x1006, vec![]),
            op_at(3, PcodeOpcode::Copy, 0x1007, vec![]),
            op_at(4, PcodeOpcode::Return, 0x1008, vec![]),
        ];
        (reachable, lengths, ops)
    }

    /// A branch past its instruction's last op names the next instruction by
    /// sequence number alone. Numbers repeat in hand-built lists: the first op
    /// with one answers, as a search from the front does.
    #[test]
    fn an_op_is_found_by_sequence_number_alone() {
        let ops = vec![
            op_at(0, PcodeOpcode::CBranch, 0x1000, vec![const_vn(2)]),
            op_at(1, PcodeOpcode::Copy, 0x1000, vec![]),
            op_at(2, PcodeOpcode::Copy, 0x1004, vec![]),
            op_at(2, PcodeOpcode::Return, 0x1008, vec![]),
        ];
        let index = build_op_index_maps(&ops);
        for seq in 0..4 {
            assert_eq!(
                index.first_with_seq(&ops, seq),
                ops.iter().position(|op| op.seq_num == seq),
                "seq {seq}"
            );
        }
        assert_eq!(
            control_op_branch_target_address(&ops[0], &ops, &index),
            Some(0x1004)
        );
    }

    #[test]
    fn overlapping_streams_become_separate_blocks_that_merge() {
        let (reachable, lengths, ops) = overlapping_streams();
        let blocks = build_cfg_blocks(
            0x1000,
            &reachable,
            &lengths,
            ops,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
        );
        let addresses = |block: &PcodeBasicBlock| -> Vec<u64> {
            block.ops.iter().map(|op| op.address).collect()
        };
        let by_start = |start: u64| {
            blocks
                .iter()
                .find(|block| block.start_address == start)
                .unwrap_or_else(|| panic!("no block starts at 0x{start:x}"))
        };
        // The stream that never runs keeps its own instructions, including the
        // one at 0x1007 that sits above the other stream's leader.
        assert_eq!(addresses(by_start(0x1002)), vec![0x1002, 0x1007]);
        // The stream the jump reaches is only its own instruction.
        assert_eq!(addresses(by_start(0x1006)), vec![0x1006]);
        // Both streams flow into the merge point.
        let merge = by_start(0x1008).index;
        assert_eq!(by_start(0x1002).successors, vec![merge]);
        assert_eq!(by_start(0x1006).successors, vec![merge]);
    }

    /// An instruction-internal `Branch` (x86 `bsf`/`cmov`/`rep`, ARM IT) does
    /// not end the block, so the chain keeps going to the next instruction.
    #[test]
    fn internal_branch_does_not_end_the_chain_in_overlapping_code() {
        let (reachable, lengths, _) = overlapping_streams();
        let ops = vec![
            op_at(0, PcodeOpcode::CBranch, 0x1000, vec![const_vn(0x1006)]),
            // Relative branch over one op of its own instruction.
            op_at(1, PcodeOpcode::Branch, 0x1002, vec![const_vn(2)]),
            op_at(2, PcodeOpcode::Copy, 0x1002, vec![]),
            op_at(3, PcodeOpcode::Copy, 0x1002, vec![]),
            op_at(4, PcodeOpcode::Copy, 0x1006, vec![]),
            op_at(5, PcodeOpcode::Copy, 0x1007, vec![]),
            op_at(6, PcodeOpcode::Return, 0x1008, vec![]),
        ];
        let blocks = build_cfg_blocks(
            0x1000,
            &reachable,
            &lengths,
            ops,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
        );
        let block = blocks
            .iter()
            .find(|block| block.start_address == 0x1002)
            .expect("block at 0x1002");
        let mut addresses: Vec<u64> = block.ops.iter().map(|op| op.address).collect();
        addresses.dedup();
        assert_eq!(addresses, vec![0x1002, 0x1007]);
    }

    #[test]
    fn contiguous_code_is_not_treated_as_overlapping() {
        let lengths = BTreeMap::from([(0x1000, 2), (0x1002, 5), (0x1007, 1)]);
        assert!(!has_overlapping_instructions(
            &[0x1000, 0x1002, 0x1007],
            &lengths
        ));
        let (reachable, lengths, _) = overlapping_streams();
        assert!(has_overlapping_instructions(&reachable, &lengths));
    }

    #[test]
    fn instruction_cfg_includes_nop_only_leader_block() {
        let entry = 0x1000u64;
        let nop = 0x1004u64;
        let tail = 0x1005u64;
        let reachable = vec![entry, nop, tail];
        let mut lengths = BTreeMap::new();
        lengths.insert(entry, 4);
        lengths.insert(nop, 1);
        lengths.insert(tail, 1);

        let ops = vec![
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::CBranch,
                address: entry,
                output: None,
                inputs: vec![const_vn(0x2000)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::Return,
                address: tail,
                output: None,
                inputs: vec![],
                asm_mnemonic: None,
            },
        ];

        let snapshot = build_instruction_cfg_snapshot(
            entry,
            &reachable,
            &lengths,
            &ops,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &InstructionCfgHints::default(),
            true,
        );

        assert!(snapshot.block_starts.contains(&nop));
        assert!(snapshot
            .edges
            .iter()
            .any(|edge| edge.from == entry && edge.to == nop));
    }

    #[test]
    fn instruction_cfg_splits_internal_calls_into_target_and_fallthrough_edges() {
        let entry = 0x1000u64;
        let fallthrough = 0x1005u64;
        let reachable = vec![entry, fallthrough];
        let lengths = BTreeMap::from([(entry, 5), (fallthrough, 1)]);
        let ops = vec![
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Call,
                address: entry,
                output: None,
                inputs: vec![Varnode {
                    space_id: 1,
                    offset: entry,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                }],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Return,
                address: fallthrough,
                output: None,
                inputs: vec![],
                asm_mnemonic: None,
            },
        ];

        let snapshot = build_instruction_cfg_snapshot(
            entry,
            &reachable,
            &lengths,
            &ops,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &InstructionCfgHints::default(),
            true,
        );

        assert_eq!(snapshot.block_starts, vec![entry, fallthrough]);
        assert!(snapshot
            .edges
            .iter()
            .any(|edge| edge.from == entry && edge.to == entry));
        assert!(snapshot
            .edges
            .iter()
            .any(|edge| edge.from == entry && edge.to == fallthrough));
    }

    #[test]
    fn instruction_cfg_keeps_external_calls_inside_the_current_block() {
        let entry = 0x1000u64;
        let fallthrough = 0x1005u64;
        let reachable = vec![entry, fallthrough];
        let lengths = BTreeMap::from([(entry, 5), (fallthrough, 1)]);
        let ops = vec![
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Call,
                address: entry,
                output: None,
                inputs: vec![Varnode {
                    space_id: 1,
                    offset: 0x2000,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                }],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Return,
                address: fallthrough,
                output: None,
                inputs: vec![],
                asm_mnemonic: None,
            },
        ];

        let snapshot = build_instruction_cfg_snapshot(
            entry,
            &reachable,
            &lengths,
            &ops,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &InstructionCfgHints::default(),
            true,
        );

        assert_eq!(snapshot.block_starts, vec![entry]);
        assert!(snapshot.edges.is_empty());
    }

    #[test]
    fn instruction_cfg_relative_branch_creates_leader_and_edge() {
        let entry = 0x1000u64;
        let target = 0x1010u64;
        let reachable = vec![entry, target];
        let lengths = BTreeMap::from([(entry, 4), (target, 1)]);

        // Op at entry (0x1000) branches with relative sequence offset +1 to an op at target (0x1010)
        let ops = vec![
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Branch,
                address: entry,
                output: None,
                inputs: vec![Varnode::constant(1, 4)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::Return,
                address: target,
                output: None,
                inputs: vec![],
                asm_mnemonic: None,
            },
        ];

        let snapshot = build_instruction_cfg_snapshot(
            entry,
            &reachable,
            &lengths,
            &ops,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &InstructionCfgHints::default(),
            true,
        );

        assert_eq!(snapshot.block_starts, vec![entry, target]);
        assert!(
            snapshot
                .edges
                .iter()
                .any(|edge| edge.from == entry && edge.to == target),
            "expected edge from {entry:#x} to {target:#x}, got {:?}",
            snapshot.edges
        );
        assert!(
            !snapshot.exit_blocks.contains(&entry),
            "entry must not be an exit block when it has a branch successor"
        );
    }

    #[test]
    fn instruction_cfg_predicated_direct_branch_keeps_fallthrough_and_target_edges() {
        let entry = 0x1000u64;
        let fallthrough = 0x1004u64;
        let target = 0x1008u64;
        let reachable = vec![entry, fallthrough, target];
        let lengths = BTreeMap::from([(entry, 4), (fallthrough, 4), (target, 4)]);
        let cond = Varnode {
            space_id: 2,
            offset: 0x10,
            size: 1,
            is_constant: false,
            constant_val: 0,
        };
        let ram_target = |addr| Varnode {
            space_id: 3,
            offset: addr,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let ops = vec![
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::CBranch,
                address: entry,
                output: None,
                inputs: vec![ram_target(fallthrough), cond],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::Branch,
                address: entry,
                output: None,
                inputs: vec![ram_target(target)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 2,
                opcode: PcodeOpcode::Return,
                address: fallthrough,
                output: None,
                inputs: vec![],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 3,
                opcode: PcodeOpcode::Return,
                address: target,
                output: None,
                inputs: vec![],
                asm_mnemonic: None,
            },
        ];

        let snapshot = build_instruction_cfg_snapshot(
            entry,
            &reachable,
            &lengths,
            &ops,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &InstructionCfgHints::default(),
            true,
        );

        assert_eq!(snapshot.block_starts, vec![entry, fallthrough, target]);
        assert!(
            snapshot
                .edges
                .iter()
                .any(|edge| edge.from == entry && edge.to == fallthrough),
            "expected fallthrough edge to {fallthrough:#x}, got {:?}",
            snapshot.edges
        );
        assert!(
            snapshot
                .edges
                .iter()
                .any(|edge| edge.from == entry && edge.to == target),
            "expected taken branch edge to {target:#x}, got {:?}",
            snapshot.edges
        );
    }

    #[test]
    fn instruction_cfg_predicated_indirect_branch_keeps_fallthrough_and_indirect_edges() {
        let entry = 0x1000u64;
        let fallthrough = 0x1004u64;
        let case_a = 0x1008u64;
        let case_b = 0x100cu64;
        let reachable = vec![entry, fallthrough, case_a, case_b];
        let lengths = BTreeMap::from([(entry, 4), (fallthrough, 4), (case_a, 4), (case_b, 4)]);
        let reg = Varnode {
            space_id: 2,
            offset: 0x10,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let ops = vec![
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::CBranch,
                address: entry,
                output: None,
                inputs: vec![
                    Varnode {
                        space_id: 3,
                        offset: fallthrough,
                        size: 4,
                        is_constant: false,
                        constant_val: 0,
                    },
                    Varnode {
                        space_id: 2,
                        offset: 0x14,
                        size: 1,
                        is_constant: false,
                        constant_val: 0,
                    },
                ],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::BranchInd,
                address: entry,
                output: None,
                inputs: vec![reg],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 2,
                opcode: PcodeOpcode::Return,
                address: fallthrough,
                output: None,
                inputs: vec![],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 3,
                opcode: PcodeOpcode::Return,
                address: case_a,
                output: None,
                inputs: vec![],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 4,
                opcode: PcodeOpcode::Return,
                address: case_b,
                output: None,
                inputs: vec![],
                asm_mnemonic: None,
            },
        ];
        let inferred = BTreeMap::from([(entry, vec![case_a, case_b])]);

        let snapshot = build_instruction_cfg_snapshot(
            entry,
            &reachable,
            &lengths,
            &ops,
            &BTreeSet::new(),
            &inferred,
            &InstructionCfgHints::default(),
            false,
        );

        assert_eq!(
            snapshot.block_starts,
            vec![entry, fallthrough, case_a, case_b]
        );
        for expected in [fallthrough, case_a, case_b] {
            assert!(
                snapshot
                    .edges
                    .iter()
                    .any(|edge| edge.from == entry && edge.to == expected),
                "expected edge from {entry:#x} to {expected:#x}, got {:?}",
                snapshot.edges
            );
        }

        let stopped = build_instruction_cfg_snapshot(
            entry,
            &reachable,
            &lengths,
            &ops,
            &BTreeSet::new(),
            &inferred,
            &InstructionCfgHints::default(),
            true,
        );
        assert!(
            stopped
                .edges
                .iter()
                .any(|edge| edge.from == entry && edge.to == fallthrough),
            "expected fallthrough edge even when stop_at_indirect_branch=true, got {:?}",
            stopped.edges
        );
    }

    #[test]
    fn instruction_cfg_predicated_non_control_instruction_still_does_not_split() {
        let entry = 0x1000u64;
        let fallthrough = 0x1004u64;
        let reachable = vec![entry, fallthrough];
        let lengths = BTreeMap::from([(entry, 4), (fallthrough, 4)]);
        let ops = vec![
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::CBranch,
                address: entry,
                output: None,
                inputs: vec![
                    Varnode {
                        space_id: 3,
                        offset: fallthrough,
                        size: 4,
                        is_constant: false,
                        constant_val: 0,
                    },
                    Varnode {
                        space_id: 2,
                        offset: 0x14,
                        size: 1,
                        is_constant: false,
                        constant_val: 0,
                    },
                ],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::Copy,
                address: entry,
                output: Some(Varnode {
                    space_id: 2,
                    offset: 0,
                    size: 4,
                    is_constant: false,
                    constant_val: 0,
                }),
                inputs: vec![const_vn(1)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 2,
                opcode: PcodeOpcode::Return,
                address: fallthrough,
                output: None,
                inputs: vec![],
                asm_mnemonic: None,
            },
        ];

        let snapshot = build_instruction_cfg_snapshot(
            entry,
            &reachable,
            &lengths,
            &ops,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &InstructionCfgHints::default(),
            true,
        );
        assert_eq!(snapshot.block_starts, vec![entry]);
        assert!(snapshot.edges.is_empty());
    }

    #[test]
    fn repz_style_conditional_back_edge_splits_leading_exit_branch() {
        let entry = 0x1000u64;
        let rep = 0x1004u64;
        let after = 0x1006u64;
        let ram = |offset| Varnode {
            space_id: 3,
            offset,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let flag = |offset| Varnode {
            space_id: 4,
            offset,
            size: 1,
            is_constant: false,
            constant_val: 0,
        };
        let reg = |offset| Varnode {
            space_id: 4,
            offset,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let ops = vec![
            op_at(0, PcodeOpcode::Copy, entry, vec![const_vn(6)]),
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::CBranch,
                address: rep,
                output: None,
                inputs: vec![ram(after), flag(0x20)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 2,
                opcode: PcodeOpcode::IntSub,
                address: rep,
                output: Some(reg(0x8)),
                inputs: vec![reg(0x8), const_vn(1)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 3,
                opcode: PcodeOpcode::CBranch,
                address: rep,
                output: None,
                inputs: vec![ram(rep), flag(0x206)],
                asm_mnemonic: None,
            },
            op_at(4, PcodeOpcode::Return, after, vec![]),
        ];

        let blocks = build_cfg_blocks_from_ops(entry, ops, &BTreeSet::new());
        // entry, rep exit-test, rep body+back-edge, after
        assert_eq!(
            blocks.len(),
            4,
            "expected split at leading CBranch: {blocks:#?}"
        );
        assert_eq!(blocks[1].start_address, rep);
        assert_eq!(blocks[1].ops.last().map(|o| o.seq_num), Some(1));
        assert_eq!(blocks[1].successors, vec![2, 3]);
        assert_eq!(blocks[2].start_address, rep);
        assert_eq!(blocks[2].ops.last().map(|o| o.seq_num), Some(3));
        assert_eq!(blocks[2].successors, vec![1, 3]);
    }
}
