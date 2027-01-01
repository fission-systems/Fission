//! Block-level control-flow facts derived from lifted p-code.
//!
//! The successor map built here is the one NIR structuring uses, and
//! [`structuring_cfg_edges`] exports it keyed by address for the parity probes
//! in [`crate::cfg`]. Nothing in this module reads the midend IR, call
//! summaries, or a loaded binary; those callers live in `fission-pcode`.

use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

type HashMap<K, V> = std::collections::HashMap<K, V, rustc_hash::FxBuildHasher>;

const DUPLICATE_BLOCK_KEY_TAG: u64 = 0x8000_0000_0000_0000;
const DUPLICATE_BLOCK_KEY_ADDRESS_MASK: u64 = 0x0000_ffff_ffff_ffff;

/// Maps each block start address to the index of the first block that starts there.
pub fn build_address_to_index_map(pcode: &PcodeFunction) -> HashMap<u64, usize> {
    let mut address_to_index = HashMap::default();
    for (idx, block) in pcode.blocks.iter().enumerate() {
        address_to_index.entry(block.start_address).or_insert(idx);
    }
    address_to_index
}

/// Returns one target key per block.
///
/// Invariant: the returned keys are pairwise distinct. A block's key is its
/// full start address when it is the first block at that address, so branch
/// targets (raw 64-bit addresses) keep resolving through the same namespace.
/// A later block at the same address gets a duplicate key from
/// [`encode_duplicate_block_key`] as a *preferred candidate*; the candidate is
/// then moved to the next free key if it is already taken. Every first-occurrence
/// start address is reserved up front, so a duplicate key can never alias a
/// real block that happens to start later in the function.
pub fn build_block_target_keys(pcode: &PcodeFunction) -> Vec<u64> {
    let mut used: std::collections::HashSet<u64, rustc_hash::FxBuildHasher> =
        std::collections::HashSet::default();
    used.extend(pcode.blocks.iter().map(|block| block.start_address));
    let mut seen: HashMap<u64, u32> = HashMap::default();
    pcode
        .blocks
        .iter()
        .map(|block| {
            let ordinal = seen.entry(block.start_address).or_insert(0);
            let key = if *ordinal == 0 {
                block.start_address
            } else {
                let key = first_free_duplicate_key(block.start_address, *ordinal, |candidate| {
                    used.contains(&candidate)
                });
                used.insert(key);
                key
            };
            *ordinal += 1;
            key
        })
        .collect()
}

/// Encodes a start address and a nonzero duplicate ordinal into a preferred block key.
///
/// The encoding keeps only the low 48 address bits and 15 ordinal bits, so it
/// is **not injective**; callers that need a unique identity must go through
/// [`build_block_target_keys`] or [`allocate_virtual_block_target_key`], which
/// resolve collisions. The tag bit keeps the result out of the address range
/// below 2^63 that real block starts normally occupy.
pub fn encode_duplicate_block_key(start_address: u64, ordinal: u32) -> u64 {
    debug_assert!(ordinal > 0);
    DUPLICATE_BLOCK_KEY_TAG
        | ((u64::from(ordinal) & 0x7fff) << 48)
        | (start_address & DUPLICATE_BLOCK_KEY_ADDRESS_MASK)
}

/// First duplicate key at or after the preferred encoding for which `is_used` is false.
///
/// Probing walks the 63-bit payload below the tag bit, wrapping inside it, so
/// every probe is a tagged key. The payload space has 2^63 values and
/// `is_used` can reject only finitely many of them, so a free key always
/// exists; callers pass a set whose size is bounded by the function's block
/// count, and the probe count is bounded by that size plus one.
fn first_free_duplicate_key(
    start_address: u64,
    ordinal: u32,
    is_used: impl Fn(u64) -> bool,
) -> u64 {
    const PAYLOAD_MASK: u64 = !DUPLICATE_BLOCK_KEY_TAG;
    let mut key = encode_duplicate_block_key(start_address, ordinal);
    loop {
        if !is_used(key) {
            return key;
        }
        key = DUPLICATE_BLOCK_KEY_TAG | (key.wrapping_add(1) & PAYLOAD_MASK);
    }
}

/// Allocate a deterministic target identity for a node-split clone.
///
/// A clone has the same p-code start address as its source, but it is a
/// distinct CFG node and therefore needs a distinct emitted label. Start with
/// the first duplicate ordinal after the real blocks at that address and take
/// the first key not already in `existing_keys`. The result never equals a key
/// already allocated, including real block start addresses, and the search
/// terminates because the tagged key space is far larger than any function.
/// This keeps clone labels in the same namespace as duplicate-address block
/// labels without relying on a synthetic address or a function-specific rule.
pub fn allocate_virtual_block_target_key(
    pcode: &PcodeFunction,
    existing_keys: &[u64],
    original_idx: usize,
) -> u64 {
    let start_address = pcode
        .blocks
        .get(original_idx)
        .map(|block| block.start_address)
        .unwrap_or(0);
    let ordinal = pcode
        .blocks
        .iter()
        .filter(|block| block.start_address == start_address)
        .count()
        .max(1) as u32;
    first_free_duplicate_key(start_address, ordinal, |candidate| {
        existing_keys.contains(&candidate)
    })
}

/// Map a code address onto the block that actually contains it.
///
/// A branch may target the middle of a block, so the candidate is the greatest
/// block start at or below `address`. That candidate is only correct if the
/// address is genuinely covered by the block: a tail call (`jmp other_func`)
/// leaves the function entirely, and without the coverage check its target
/// silently collapses onto the last block that happens to start below it --
/// for a single-block leaf function, onto the function's own entry, turning
/// `return other(x)` into `goto entry`.
///
/// Coverage is exact rather than a range test: every instruction in a block
/// stamps its address onto the ops it lowers to, and a branch can only target
/// an instruction boundary.
pub fn canonical_block_start_for_address(pcode: &PcodeFunction, address: u64) -> Option<u64> {
    let mut starts = pcode
        .blocks
        .iter()
        .map(|block| block.start_address)
        .collect::<Vec<_>>();
    starts.sort_unstable();
    starts.dedup();

    let idx = starts.partition_point(|start| *start <= address);
    let start = idx.checked_sub(1).map(|idx| starts[idx])?;
    if start == address {
        return Some(start);
    }
    pcode
        .blocks
        .iter()
        .filter(|block| block.start_address == start)
        .any(|block| block.ops.iter().any(|op| op.address == address))
        .then_some(start)
}

/// Returns the index of the block that contains `address`, if any.
pub fn canonical_block_index_for_address(
    pcode: &PcodeFunction,
    address_to_index: &HashMap<u64, usize>,
    address: u64,
) -> Option<usize> {
    let canonical = canonical_block_start_for_address(pcode, address)?;
    address_to_index.get(&canonical).copied()
}

/// Returns the number of blocks beyond the first at each start address.
pub fn duplicate_block_start_count(pcode: &PcodeFunction) -> usize {
    pcode
        .blocks
        .len()
        .saturating_sub(build_address_to_index_map(pcode).len())
}

/// Builds the successor index list for each block from its terminator, the layout fallthrough, and recorded indirect successors.
pub fn build_successor_index_map(
    pcode: &PcodeFunction,
    address_to_index: &HashMap<u64, usize>,
    layout_fallthrough: &[Option<usize>],
) -> Vec<Vec<usize>> {
    let block_id_to_position: HashMap<u32, usize> = pcode
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.index, position))
        .collect();
    pcode
        .blocks
        .iter()
        .enumerate()
        .map(|(idx, block)| {
            let mut succs = Vec::new();
            match block_terminator_op(block) {
                Some(op) if op.opcode == PcodeOpcode::Return => {}
                Some(op) if op.opcode == PcodeOpcode::Branch && op.inputs.len() == 1 => {
                    if let Some(target_idx) = op.inputs.first().and_then(|input| {
                        resolve_branch_target_index(pcode, address_to_index, idx, op, input)
                    }) {
                        succs.push(target_idx);
                    }
                }
                Some(op)
                    if op.opcode == PcodeOpcode::CBranch
                        || (op.opcode == PcodeOpcode::Branch && op.inputs.len() >= 2) =>
                {
                    if let Some(target_idx) = op.inputs.first().and_then(|input| {
                        resolve_branch_target_index(pcode, address_to_index, idx, op, input)
                    }) {
                        succs.push(target_idx);
                    }
                    if let Some(next_idx) = layout_fallthrough[idx] {
                        succs.push(next_idx);
                    }
                }
                Some(op) if op.opcode == PcodeOpcode::BranchInd => {
                    // Indirect-branch discovery runs after lifting and records
                    // proven targets on the block as logical block IDs. The
                    // opcode itself carries only the computed destination, so
                    // reconstructing this edge map from the terminator alone
                    // silently disconnects every jump-table case.
                    succs.extend(
                        block
                            .successors
                            .iter()
                            .filter_map(|successor| block_id_to_position.get(successor).copied()),
                    );
                }
                _ => {
                    if let Some(next_idx) = layout_fallthrough[idx]
                        && !block_ends_in_terminal_userop(pcode, block)
                    {
                        succs.push(next_idx);
                    }
                }
            }
            succs.sort_unstable();
            succs.dedup();
            succs
        })
        .collect()
}

/// Whether control ends with the last instruction of `block`: a user-defined
/// operation, such as the system call that exits, with nothing after it.
///
/// The lifter records every edge it follows, falling through included, so in
/// what it lifted such a block runs into no other, whichever is next in the
/// layout. A function in which no block has a successor does not record them
/// (it was built by hand), and tells nothing.
pub fn block_ends_in_terminal_userop(
    pcode: &PcodeFunction,
    block: &crate::pcode::PcodeBasicBlock,
) -> bool {
    let Some(last) = block.ops.last() else {
        return false;
    };
    block.successors.is_empty()
        && block
            .ops
            .iter()
            .rev()
            .take_while(|op| op.address == last.address)
            .any(|op| op.opcode == PcodeOpcode::CallOther)
        && block_terminator_op(block).is_none()
        && pcode
            .blocks
            .iter()
            .any(|block| !block.successors.is_empty())
}

/// Builds the predecessor index list for each block from a successor list.
pub fn build_predecessor_index_map(successors: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let mut predecessors = vec![Vec::new(); successors.len()];
    for (idx, succs) in successors.iter().enumerate() {
        for succ in succs {
            predecessors[*succ].push(idx);
        }
    }
    predecessors
}

/// Returns the index of the next block in layout order for each block, or `None` for the last block.
pub fn build_layout_fallthrough_map(pcode: &PcodeFunction) -> Vec<Option<usize>> {
    (0..pcode.blocks.len())
        .map(|idx| (idx + 1 < pcode.blocks.len()).then_some(idx + 1))
        .collect()
}

/// Returns the control-flow op that terminates `block`, ignoring instruction-local branches.
pub fn block_terminator_op(block: &crate::pcode::PcodeBasicBlock) -> Option<&PcodeOp> {
    let idx = block.ops.iter().enumerate().rposition(|(idx, op)| {
        let is_control = matches!(
            op.opcode,
            PcodeOpcode::Branch
                | PcodeOpcode::CBranch
                | PcodeOpcode::BranchInd
                | PcodeOpcode::Return
        );
        is_control && !is_instruction_local_branch(block, idx, op)
    })?;
    block.ops.get(idx)
}

/// Whether a branch stays inside its own instruction, forward (a conditional
/// move's skip) or backward (the scan loop of a bit-scan instruction).
/// Neither is a basic-block terminator.
pub fn is_instruction_local_branch(
    block: &crate::pcode::PcodeBasicBlock,
    op_idx: usize,
    op: &PcodeOp,
) -> bool {
    is_instruction_local_forward_branch(block, op_idx, op)
        || (matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
            && op.inputs.first().is_some_and(|target| {
                same_block_backward_branch_target_op_idx(block, op_idx, op, target).is_some()
            }))
}

/// For each op of `block`, whether an instruction-local branch of the block
/// transfers control to it.
///
/// Such an op is a merge point in the middle of the block: it is reached by
/// falling through from the op before it and by the jump. A forward target
/// ends a region that only some executions run; a backward target heads a
/// region that runs again. A block-local analysis scanning the ops in layout
/// order therefore cannot carry a fact across one -- what it learned on the
/// way down did not necessarily happen, or no longer holds on the next pass.
///
/// A skip to the end of the block (see
/// [`same_block_forward_branch_target_op_idx`]) has no target op and sets no
/// flag: the region it guards runs to the block's last op.
pub fn instruction_local_branch_targets(block: &crate::pcode::PcodeBasicBlock) -> Vec<bool> {
    let mut is_target = vec![false; block.ops.len()];
    for (op_idx, op) in block.ops.iter().enumerate() {
        if !matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
            continue;
        }
        let Some(target) = op.inputs.first() else {
            continue;
        };
        let forward =
            same_block_forward_branch_target_op_idx(block, op_idx, block.ops.len(), op, target);
        let backward = same_block_backward_branch_target_op_idx(block, op_idx, op, target);
        for target_idx in forward.into_iter().chain(backward) {
            if let Some(flag) = is_target.get_mut(target_idx) {
                *flag = true;
            }
        }
    }
    is_target
}

/// Resolve a branch back to an earlier op of the same instruction, the loop
/// edge SLEIGH emits for instructions that iterate internally (x86 `BSR`,
/// `BSF`, `TZCNT`, `LZCNT`).
///
/// A loop that is the whole block, its last op branching to its first, is no
/// such edge: that op is the block's terminator and the block is its own
/// successor.
pub fn same_block_backward_branch_target_op_idx(
    block: &crate::pcode::PcodeBasicBlock,
    from_op_idx: usize,
    op: &PcodeOp,
    target_vn: &Varnode,
) -> Option<usize> {
    let target_seq = instruction_local_branch_target_seq(op, target_vn)?;
    if target_seq >= op.seq_num {
        return None;
    }
    block
        .ops
        .get(..from_op_idx)?
        .iter()
        .rposition(|candidate| candidate.address == op.address && candidate.seq_num == target_seq)
        .filter(|&target_idx| target_idx > 0 || from_op_idx + 1 < block.ops.len())
}

/// Whether a branch is an instruction-local skip rather than a basic-block
/// terminator. SLEIGH represents conditional moves and similar instruction
/// internals as a forward `Branch`/`CBranch` followed by more p-code in the
/// same block. Treating that branch as an inter-block terminator resolves its
/// target back onto the current block and fabricates a CFG self-edge.
pub fn is_instruction_local_forward_branch(
    block: &crate::pcode::PcodeBasicBlock,
    op_idx: usize,
    op: &PcodeOp,
) -> bool {
    matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
        && op.inputs.first().is_some_and(|target| {
            same_block_forward_branch_target_op_idx(block, op_idx, block.ops.len(), op, target)
                .is_some()
        })
}

/// Return the constant value of `vn` if it is a constant varnode.
pub fn const_offset(vn: &Varnode) -> Option<i64> {
    if vn.is_constant {
        Some(vn.constant_val)
    } else {
        None
    }
}

/// Interpret the constant as a signed displacement at the varnode's width.
/// Use `const_offset` instead for raw addresses, sizes and unsigned constants.
///
/// A 32-bit lift stores `[ebp-0x42c]` as the four-byte constant `0xfffffbd4`.
/// Read unsigned it is a stack offset four gigabytes up, which a stack-slot
/// consumer turns into a formal parameter index near 2^30. A constant of 8
/// bytes or wider (or of width 0) is returned as stored.
pub fn signed_const_displacement(vn: &Varnode) -> Option<i64> {
    let raw = const_offset(vn)?;
    let bits = vn.size.checked_mul(8)?;
    if !(1..64).contains(&bits) {
        return Some(raw);
    }
    let mask = (1_u64 << bits) - 1;
    let value = (raw as u64) & mask;
    let sign_bit = 1_u64 << (bits - 1);
    Some(if value & sign_bit == 0 {
        value as i64
    } else {
        (value | !mask) as i64
    })
}

/// Return the code address targeted by branch varnode `vn`, if it can be
/// determined under the function's explicit [`PcodeSpaceNumbering`].
///
/// A direct branch target is a non-constant varnode in an address space whose
/// offset is the destination address, including address 0. Registers and
/// temporaries are computed values, not static addresses. The space-numbering
/// parameter resolves the space-3 collision between legacy temporaries and
/// Rust-Sleigh RAM instead of guessing from the numeric id.
pub fn branch_target_address(
    vn: &Varnode,
    numbering: crate::space::PcodeSpaceNumbering,
) -> Option<u64> {
    if vn.is_constant {
        if vn.offset != 0 {
            Some(vn.offset)
        } else if vn.constant_val >= 0 {
            Some(vn.constant_val as u64)
        } else {
            None
        }
    } else if numbering.is_address_space(vn.space_id) {
        Some(vn.offset)
    } else {
        None
    }
}

/// Resolve the basic-block index targeted by branch varnode `vn` within `pcode`.
pub fn resolve_branch_target_index(
    pcode: &PcodeFunction,
    address_to_index: &HashMap<u64, usize>,
    _block_idx: usize,
    op: &PcodeOp,
    vn: &Varnode,
) -> Option<usize> {
    resolve_instruction_local_branch_target_index(pcode, op, vn).or_else(|| {
        let numbering = crate::space::PcodeSpaceNumbering::detect(pcode);
        let target = branch_target_address(vn, numbering)?;
        canonical_block_index_for_address(pcode, address_to_index, target)
    })
}

/// Compute the sequence number targeted by an instruction-local branch.
pub fn instruction_local_branch_target_seq(op: &PcodeOp, vn: &Varnode) -> Option<u32> {
    if vn.space_id != 0 || !vn.is_constant {
        return None;
    }
    // Ghidra snippet emulation interprets relative branch offsets as signed int32.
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

/// Resolve a forward branch that stays inside `block` to a later op index.
///
/// Two SLEIGH encodings appear for cmov / instruction-local control flow:
/// 1. Relative p-code deltas in the constant space (`space_id == 0`, `is_constant`)
/// 2. Absolute instruction addresses in the code space (e.g. x86 cmov: CBranch
///    to the next instruction address, `is_constant == false`, non-zero offset)
///
/// Case (2) is common on x86 after epilogue-reordered cmov sequences and must
/// not be dropped: otherwise the guarded Copy always executes and collapses
/// clamps / min/max to the last unconditional assignment.
pub fn same_block_forward_branch_target_op_idx(
    block: &crate::pcode::PcodeBasicBlock,
    from_op_idx: usize,
    end_idx: usize,
    op: &PcodeOp,
    target_vn: &Varnode,
) -> Option<usize> {
    if from_op_idx >= end_idx || from_op_idx >= block.ops.len() {
        return None;
    }
    let search = &block.ops[from_op_idx + 1..end_idx.min(block.ops.len())];
    if search.is_empty() {
        return None;
    }

    if let Some(target_seq) = instruction_local_branch_target_seq(op, target_vn) {
        if let Some(pos) = search
            .iter()
            .position(|candidate| candidate.seq_num == target_seq)
        {
            return Some(from_op_idx + 1 + pos);
        }
    }

    let target_addr = branch_target_address(
        target_vn,
        crate::space::PcodeSpaceNumbering::detect_block(block),
    )?;
    let from_addr = op.address;
    // Only treat absolute targets as same-block skips when they land strictly
    // after the current instruction address (cmov fall-through to the next
    // machine instruction). Same-address relative micro-op skips stay on the
    // seq-delta path above.
    if target_addr <= from_addr {
        return None;
    }
    if let Some(pos) = search
        .iter()
        .position(|candidate| candidate.address == target_addr)
    {
        return Some(from_op_idx + 1 + pos);
    }
    // Tail-of-block cmov: SLEIGH often targets the *next basic block's* start
    // address (epilogue / ret) while the guarded Copy still sits at the end of
    // *this* block at the *same machine address* as the CBranch. Require:
    // - remaining ops share `from_addr` (cmov micro-ops of one insn)
    // - target is not an op address in this block
    // - target is strictly after from_addr
    //
    // Example (saturating_add cmovl):
    //   block_k @ 0x40169f: CBranch -> 0x4016a2; Copy eax <- INT_MIN
    //   block_k+1 @ 0x4016a2: pop/ret
    let limit = end_idx.min(block.ops.len());
    if from_op_idx + 1 < limit
        && search
            .iter()
            .all(|candidate| candidate.address == from_addr)
        && !block
            .ops
            .iter()
            .any(|candidate| candidate.address == target_addr)
    {
        return Some(limit);
    }
    None
}

fn resolve_instruction_local_branch_target_index(
    pcode: &PcodeFunction,
    op: &PcodeOp,
    vn: &Varnode,
) -> Option<usize> {
    let target_seq = instruction_local_branch_target_seq(op, vn)?;

    pcode
        .blocks
        .iter()
        .enumerate()
        .find(|(_, block)| {
            block
                .ops
                .first()
                .is_some_and(|first| first.address == op.address && first.seq_num == target_seq)
        })
        .map(|(idx, _)| idx)
        .or_else(|| {
            pcode
                .blocks
                .iter()
                .enumerate()
                .find(|(_, block)| {
                    block.start_address == op.address
                        && block
                            .ops
                            .iter()
                            .any(|candidate| candidate.seq_num == target_seq)
                })
                .map(|(idx, _)| idx)
        })
        .or_else(|| {
            // An instruction in a delay slot ends at the transfer the slot
            // belongs to, which has a lower address. That address also names
            // the block of the ops the transfer ran before the slot.
            pcode.blocks.iter().position(|block| {
                block
                    .ops
                    .first()
                    .is_some_and(|first| first.seq_num == target_seq && first.address < op.address)
            })
        })
        .or_else(|| {
            // CROSSBUILD lifts earlier instruction phases into the packet's
            // final word. A relative branch emitted with the tail's address
            // can target an op in a later block; sequence numbers are global,
            // so resolve the owning block by the target op's sequence.
            pcode
                .blocks
                .iter()
                .enumerate()
                .find(|(_, block)| {
                    // A block whose start address is shared with another
                    // block (a synthetic duplicate-start join) is not a
                    // distinct branch destination; only a unique block can
                    // be the target of a lifted relative branch.
                    pcode
                        .blocks
                        .iter()
                        .filter(|other| other.start_address == block.start_address)
                        .count()
                        == 1
                        && block
                            .ops
                            .iter()
                            .any(|candidate| candidate.seq_num == target_seq)
                })
                .map(|(idx, _)| idx)
        })
}

/// Format a human-readable label for a block identified by `address`.
pub fn block_label(address: u64) -> String {
    if address & DUPLICATE_BLOCK_KEY_TAG != 0 {
        let ordinal = (address >> 48) & 0x7fff;
        let raw = address & DUPLICATE_BLOCK_KEY_ADDRESS_MASK;
        format!("block_{raw:x}_dup{ordinal}")
    } else {
        format!("block_{:x}", address)
    }
}

/// Address-keyed CFG edges using the same successor map as NIR structuring.
pub fn structuring_cfg_edges(pcode: &PcodeFunction) -> Vec<crate::cfg::AddressEdge> {
    let address_to_index = build_address_to_index_map(pcode);
    let layout_fallthrough = build_layout_fallthrough_map(pcode);
    let successors = build_successor_index_map(pcode, &address_to_index, &layout_fallthrough);
    let mut edges = Vec::new();
    for (idx, succs) in successors.iter().enumerate() {
        let Some(from) = pcode.blocks.get(idx) else {
            continue;
        };
        for succ in succs {
            let Some(to) = pcode.blocks.get(*succ) else {
                continue;
            };
            edges.push(crate::cfg::AddressEdge {
                from: from.start_address,
                to: to.start_address,
            });
        }
    }
    edges.sort_unstable();
    edges.dedup();
    edges
}

/// One strongly connected component in a reachable CFG condensation DAG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SccComponent {
    /// Block indices belonging to this SCC in deterministic intra-SCC reverse post-order.
    pub nodes: Vec<usize>,
    /// `true` when this component contains a cycle (`nodes.len() > 1` or a self-loop `u -> u`).
    pub is_cyclic: bool,
}

/// Reachable strongly-connected-component condensation of a directed CFG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachableSccCondensation {
    /// Strongly connected components in topological order starting from the entry SCC.
    pub components: Vec<SccComponent>,
    /// Maps each block index to its component index in [`Self::components`], or `None` if unreachable.
    pub component_of: Vec<Option<usize>>,
    /// Number of reachable nodes starting from the entry node.
    pub reachable_nodes: usize,
    /// Number of in-bounds directed edges originating from reachable nodes.
    pub reachable_edges: usize,
}

impl ReachableSccCondensation {
    /// Approximate heap memory retained by this condensation in bytes.
    pub fn estimated_memory_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.component_of.capacity() * std::mem::size_of::<Option<usize>>()
            + self.components.capacity() * std::mem::size_of::<SccComponent>()
            + self
                .components
                .iter()
                .map(|c| c.nodes.capacity() * std::mem::size_of::<usize>())
                .sum::<usize>()
    }
}

/// Computes the reachable SCC condensation of a CFG in iterative `O(V + E)` time and `O(V)` space.
///
/// Out-of-bounds successor targets (`>= node_count`) are ignored. Returned components are ordered
/// topologically from the entry component (`component_of[entry] == Some(0)` when valid), and nodes
/// inside cyclic components are ordered in deterministic reverse post-order starting from sorted
/// component entry headers.
pub fn compute_reachable_scc_condensation(
    node_count: usize,
    entry: usize,
    successors: &[Vec<usize>],
) -> ReachableSccCondensation {
    if node_count == 0 || entry >= node_count || successors.len() < node_count {
        return ReachableSccCondensation {
            components: Vec::new(),
            component_of: vec![None; node_count],
            reachable_nodes: 0,
            reachable_edges: 0,
        };
    }

    struct TarjanFrame {
        node: usize,
        edge_idx: usize,
    }

    let mut index_of = vec![None; node_count];
    let mut lowlink = vec![0usize; node_count];
    let mut on_stack = vec![false; node_count];
    let mut scc_stack = Vec::new();
    let mut dfs_stack = Vec::new();
    let mut raw_components: Vec<Vec<usize>> = Vec::new();
    let mut next_index = 0usize;
    let mut reachable_nodes = 0usize;
    let mut reachable_edges = 0usize;

    index_of[entry] = Some(0);
    lowlink[entry] = 0;
    next_index = 1;
    reachable_nodes = 1;
    on_stack[entry] = true;
    scc_stack.push(entry);
    dfs_stack.push(TarjanFrame {
        node: entry,
        edge_idx: 0,
    });

    while let Some(top) = dfs_stack.last_mut() {
        let u = top.node;
        let succs = &successors[u];
        if top.edge_idx < succs.len() {
            let v = succs[top.edge_idx];
            top.edge_idx += 1;
            if v >= node_count {
                continue;
            }
            reachable_edges += 1;
            if index_of[v].is_none() {
                let idx = next_index;
                next_index += 1;
                index_of[v] = Some(idx);
                lowlink[v] = idx;
                on_stack[v] = true;
                scc_stack.push(v);
                reachable_nodes += 1;
                dfs_stack.push(TarjanFrame {
                    node: v,
                    edge_idx: 0,
                });
            } else if on_stack[v] {
                if let Some(v_idx) = index_of[v] {
                    lowlink[u] = lowlink[u].min(v_idx);
                }
            }
        } else {
            let u_low = lowlink[u];
            let u_idx = index_of[u].unwrap_or(0);
            dfs_stack.pop();
            if let Some(parent) = dfs_stack.last() {
                lowlink[parent.node] = lowlink[parent.node].min(u_low);
            }
            if u_low == u_idx {
                let mut component = Vec::new();
                while let Some(w) = scc_stack.pop() {
                    on_stack[w] = false;
                    component.push(w);
                    if w == u {
                        break;
                    }
                }
                raw_components.push(component);
            }
        }
    }

    // Tarjan emits SCCs in reverse topological order; reversing puts entry first.
    raw_components.reverse();

    let mut component_of = vec![None; node_count];
    for (comp_idx, nodes) in raw_components.iter().enumerate() {
        for &node in nodes {
            component_of[node] = Some(comp_idx);
        }
    }

    let mut scc_entries = vec![Vec::new(); raw_components.len()];
    if let Some(entry_comp) = component_of[entry] {
        scc_entries[entry_comp].push(entry);
    }
    for u in 0..node_count {
        let Some(cu) = component_of[u] else {
            continue;
        };
        for &v in &successors[u] {
            if v < node_count {
                if let Some(cv) = component_of[v] {
                    if cu != cv {
                        scc_entries[cv].push(v);
                    }
                }
            }
        }
    }

    let mut rpo_seen = vec![false; node_count];
    let mut rpo_stack: Vec<(usize, usize)> = Vec::new();
    let mut components = Vec::with_capacity(raw_components.len());

    for (comp_idx, mut nodes) in raw_components.into_iter().enumerate() {
        if nodes.len() <= 1 {
            let is_cyclic = nodes
                .first()
                .is_some_and(|&u| successors[u].iter().any(|&v| v == u));
            components.push(SccComponent { nodes, is_cyclic });
            continue;
        }

        nodes.sort_unstable();
        let entries = &mut scc_entries[comp_idx];
        entries.sort_unstable();
        entries.dedup();

        let mut postorder = Vec::with_capacity(nodes.len());
        for start in entries.iter().copied().chain(nodes.iter().copied()) {
            if rpo_seen[start] {
                continue;
            }
            rpo_seen[start] = true;
            rpo_stack.push((start, 0));
            while let Some((u, edge_idx)) = rpo_stack.last_mut() {
                let succs = &successors[*u];
                if *edge_idx < succs.len() {
                    let v = succs[*edge_idx];
                    *edge_idx += 1;
                    if v < node_count && component_of[v] == Some(comp_idx) && !rpo_seen[v] {
                        rpo_seen[v] = true;
                        rpo_stack.push((v, 0));
                    }
                } else {
                    if let Some((finished, _)) = rpo_stack.pop() {
                        postorder.push(finished);
                    }
                }
            }
        }
        postorder.reverse();
        components.push(SccComponent {
            nodes: postorder,
            is_cyclic: true,
        });
    }

    ReachableSccCondensation {
        components,
        component_of,
        reachable_nodes,
        reachable_edges,
    }
}

#[cfg(test)]
mod same_block_forward_tests {
    use super::*;
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

    fn op(seq: u32, addr: u64, opcode: PcodeOpcode, inputs: Vec<Varnode>) -> PcodeOp {
        PcodeOp {
            seq_num: seq,
            opcode,
            address: addr,
            output: None,
            inputs,
            asm_mnemonic: None,
        }
    }

    #[test]
    fn tail_call_target_outside_the_function_does_not_resolve() {
        // `jmp other_func` leaves the function: with only one block, the
        // greatest-start-below rule would hand back the entry, turning the
        // tail call into `goto entry` -- a fabricated self-loop.
        let pcode = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0xf110,
                successors: vec![],
                ops: vec![
                    op(0, 0xf114, PcodeOpcode::Copy, vec![]),
                    op(1, 0xf124, PcodeOpcode::Branch, vec![]),
                ],
            }],
        };
        assert_eq!(canonical_block_start_for_address(&pcode, 0x15380), None);
        assert_eq!(
            canonical_block_start_for_address(&pcode, 0xf110),
            Some(0xf110)
        );
    }

    #[test]
    fn branch_into_the_middle_of_a_block_still_resolves() {
        let pcode = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x4000,
                successors: vec![],
                ops: vec![
                    op(0, 0x4000, PcodeOpcode::Copy, vec![]),
                    op(1, 0x4008, PcodeOpcode::Copy, vec![]),
                    op(2, 0x400c, PcodeOpcode::Return, vec![]),
                ],
            }],
        };
        assert_eq!(
            canonical_block_start_for_address(&pcode, 0x4008),
            Some(0x4000)
        );
        assert_eq!(canonical_block_start_for_address(&pcode, 0x4010), None);
    }

    #[test]
    fn absolute_code_space_forward_target_resolves() {
        let target = Varnode {
            space_id: 3,
            offset: 0x4010,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let cond = Varnode {
            space_id: 2,
            offset: 1,
            size: 1,
            is_constant: false,
            constant_val: 0,
        };
        let block = PcodeBasicBlock {
            index: 0,
            start_address: 0x4000,
            successors: vec![],
            ops: vec![
                op(0, 0x4000, PcodeOpcode::Copy, vec![]),
                op(1, 0x400c, PcodeOpcode::CBranch, vec![target.clone(), cond]),
                op(2, 0x400c, PcodeOpcode::Copy, vec![]),
                op(3, 0x4010, PcodeOpcode::Return, vec![]),
            ],
        };
        let idx = same_block_forward_branch_target_op_idx(
            &block,
            1,
            block.ops.len(),
            &block.ops[1],
            &target,
        );
        assert_eq!(idx, Some(3), "expected absolute next-insn target");
    }

    #[test]
    fn absolute_tail_of_block_cmov_skip_resolves_to_block_end() {
        let target = Varnode {
            space_id: 3,
            offset: 0x4016a2,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let cond = Varnode {
            space_id: 2,
            offset: 1,
            size: 1,
            is_constant: false,
            constant_val: 0,
        };
        let eax = Varnode {
            space_id: 4,
            offset: 0,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let imm = Varnode::constant(i64::from(i32::MIN), 4);
        let block = PcodeBasicBlock {
            index: 3,
            start_address: 0x401698,
            successors: vec![4],
            ops: vec![
                op(0, 0x401698, PcodeOpcode::Copy, vec![]),
                op(
                    1,
                    0x40169f,
                    PcodeOpcode::CBranch,
                    vec![target.clone(), cond],
                ),
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Copy,
                    address: 0x40169f,
                    output: Some(eax),
                    inputs: vec![imm],
                    asm_mnemonic: None,
                },
            ],
        };
        let idx = same_block_forward_branch_target_op_idx(
            &block,
            1,
            block.ops.len(),
            &block.ops[1],
            &target,
        );
        assert_eq!(
            idx,
            Some(block.ops.len()),
            "tail cmov should skip remaining ops through block end"
        );
    }

    #[test]
    fn same_block_forward_branch_does_not_create_cfg_self_edge() {
        let target = Varnode {
            space_id: 3,
            offset: 0x4008,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let cond = Varnode {
            space_id: 2,
            offset: 1,
            size: 1,
            is_constant: false,
            constant_val: 0,
        };
        let pcode = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x4000,
                    successors: vec![1],
                    ops: vec![
                        op(0, 0x4000, PcodeOpcode::Copy, vec![]),
                        op(1, 0x4004, PcodeOpcode::CBranch, vec![target, cond]),
                        // The guarded cmov body and its target are still in
                        // this PcodeBasicBlock. The block's real successor is
                        // the following block, not block 0 itself.
                        op(2, 0x4004, PcodeOpcode::Copy, vec![]),
                        op(3, 0x4008, PcodeOpcode::Copy, vec![]),
                    ],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x4010,
                    successors: vec![],
                    ops: vec![op(4, 0x4010, PcodeOpcode::Return, vec![])],
                },
            ],
        };
        let address_to_index = build_address_to_index_map(&pcode);
        let layout_fallthrough = build_layout_fallthrough_map(&pcode);

        assert_eq!(
            build_successor_index_map(&pcode, &address_to_index, &layout_fallthrough),
            vec![vec![1], vec![]],
            "instruction-local forward branch must not become a function CFG self-edge"
        );
    }

    #[test]
    fn backward_branch_at_block_boundary_remains_a_cfg_edge() {
        let target = Varnode {
            space_id: 3,
            offset: 0x5000,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let cond = Varnode {
            space_id: 2,
            offset: 1,
            size: 1,
            is_constant: false,
            constant_val: 0,
        };
        let pcode = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x5000,
                    successors: vec![1],
                    ops: vec![op(0, 0x5000, PcodeOpcode::CBranch, vec![target, cond])],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x5010,
                    successors: vec![],
                    ops: vec![op(1, 0x5010, PcodeOpcode::Return, vec![])],
                },
            ],
        };
        let address_to_index = build_address_to_index_map(&pcode);
        let layout_fallthrough = build_layout_fallthrough_map(&pcode);

        assert_eq!(
            build_successor_index_map(&pcode, &address_to_index, &layout_fallthrough),
            vec![vec![0, 1], vec![]],
            "a backward branch to the block header is a real loop edge"
        );
    }

    #[test]
    fn a_block_that_is_one_instructions_loop_is_its_own_successor() {
        let back = vec![Varnode::constant(-1, 4), Varnode::constant(1, 1)];
        let block = |index, ops: Vec<PcodeOp>| PcodeBasicBlock {
            index,
            start_address: ops[0].address,
            successors: vec![],
            ops,
        };
        let pcode = PcodeFunction {
            blocks: vec![
                block(0, vec![op(0, 0x5000, PcodeOpcode::Copy, vec![])]),
                block(
                    1,
                    vec![
                        op(1, 0x5000, PcodeOpcode::Store, vec![]),
                        op(2, 0x5000, PcodeOpcode::CBranch, back),
                    ],
                ),
                block(2, vec![op(3, 0x5006, PcodeOpcode::Return, vec![])]),
            ],
        };
        assert_eq!(
            build_successor_index_map(
                &pcode,
                &build_address_to_index_map(&pcode),
                &build_layout_fallthrough_map(&pcode)
            ),
            vec![vec![1], vec![1, 2], vec![]]
        );
    }
}

#[cfg(test)]
mod indirect_successor_tests {
    use super::*;
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

    fn branch_ind_block(index: u32, start_address: u64, successors: Vec<u32>) -> PcodeBasicBlock {
        PcodeBasicBlock {
            index,
            start_address,
            successors,
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::BranchInd,
                address: start_address,
                output: None,
                inputs: vec![Varnode::constant(0, 8)],
                asm_mnemonic: None,
            }],
        }
    }

    /// `if (a) { cold } exit()`, with the cold path laid out after the system
    /// call that exits: the call does not run into it.
    #[test]
    fn a_terminal_userop_does_not_fall_through_to_the_next_block() {
        let block = |index: u32, address: u64, opcode, successors: Vec<u32>| PcodeBasicBlock {
            index,
            start_address: address,
            successors,
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode,
                address,
                output: None,
                inputs: vec![Varnode::constant(5, 4)],
                asm_mnemonic: None,
            }],
        };
        let successors = |pcode: &PcodeFunction| {
            let addresses = build_address_to_index_map(pcode);
            build_successor_index_map(pcode, &addresses, &build_layout_fallthrough_map(pcode))
        };
        let mut pcode = PcodeFunction {
            blocks: vec![
                block(0, 0x1000, PcodeOpcode::Copy, vec![1]),
                block(1, 0x1010, PcodeOpcode::CallOther, vec![]),
                block(2, 0x1020, PcodeOpcode::Copy, vec![1]),
            ],
        };
        assert_eq!(successors(&pcode)[..2], [vec![1], vec![]]);
        assert!(
            structuring_cfg_edges(&pcode)
                .iter()
                .all(|edge| edge.from != 0x1010)
        );

        // Any other system call returns, and the lifter followed it.
        pcode.blocks[1].successors = vec![2];
        assert_eq!(successors(&pcode)[..2], [vec![1], vec![2]]);

        // No block records a successor: only the layout is known.
        for block in &mut pcode.blocks {
            block.successors.clear();
        }
        assert_eq!(successors(&pcode)[..2], [vec![1], vec![2]]);
    }

    #[test]
    fn branch_ind_preserves_explicit_successors_with_non_contiguous_ids() {
        let pcode = PcodeFunction {
            blocks: vec![
                branch_ind_block(10, 0x1000, vec![30, 30, 999]),
                PcodeBasicBlock {
                    index: 20,
                    start_address: 0x1010,
                    successors: vec![],
                    ops: vec![PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Return,
                        address: 0x1010,
                        output: None,
                        inputs: vec![],
                        asm_mnemonic: None,
                    }],
                },
                PcodeBasicBlock {
                    index: 30,
                    start_address: 0x1020,
                    successors: vec![],
                    ops: vec![],
                },
            ],
        };
        let address_to_index = build_address_to_index_map(&pcode);
        let successors =
            build_successor_index_map(&pcode, &address_to_index, &[Some(1), None, None]);

        assert_eq!(successors, vec![vec![2], vec![], vec![]]);
        assert_eq!(
            structuring_cfg_edges(&pcode),
            vec![crate::cfg::AddressEdge {
                from: 0x1000,
                to: 0x1020,
            }]
        );
    }
}

#[cfg(test)]
mod scc_condensation_tests {
    use super::*;

    #[test]
    fn long_15k_acyclic_chain_is_iterative_and_topological() {
        let n = 15_000usize;
        let successors: Vec<Vec<usize>> = (0..n)
            .map(|i| if i + 1 < n { vec![i + 1] } else { vec![] })
            .collect();

        let cond = compute_reachable_scc_condensation(n, 0, &successors);
        assert_eq!(cond.reachable_nodes, n);
        assert_eq!(cond.reachable_edges, n - 1);
        assert_eq!(cond.components.len(), n);
        assert!(cond.components.iter().all(|c| !c.is_cyclic));
        for i in 0..n {
            assert_eq!(cond.component_of[i], Some(i));
            assert_eq!(cond.components[i].nodes, vec![i]);
        }
    }

    #[test]
    fn diamond_nested_loop_self_loop_and_irreducible_sccs_order_correctly() {
        // 0 -> {1, 2}
        // 1 <-> 2 (irreducible 2-entry loop), 1 -> 1 (self-edge irrelevant), 2 -> 3
        // 3 -> 3 (singleton self-loop), 3 -> 4 (exit)
        // 5 -> 6 (unreachable)
        let successors = vec![
            vec![1, 2],
            vec![2],
            vec![1, 3],
            vec![3, 4],
            vec![],
            vec![6],
            vec![5],
        ];
        let cond = compute_reachable_scc_condensation(7, 0, &successors);
        assert_eq!(cond.reachable_nodes, 5);
        assert_eq!(cond.component_of[5], None);
        assert_eq!(cond.component_of[6], None);

        assert_eq!(cond.components.len(), 4);
        assert_eq!(cond.components[0].nodes, vec![0]);
        assert!(!cond.components[0].is_cyclic);

        assert!(cond.components[1].is_cyclic);
        assert_eq!(cond.components[1].nodes.len(), 2);
        assert!(cond.components[1].nodes.contains(&1));
        assert!(cond.components[1].nodes.contains(&2));

        assert_eq!(cond.components[2].nodes, vec![3]);
        assert!(cond.components[2].is_cyclic);

        assert_eq!(cond.components[3].nodes, vec![4]);
        assert!(!cond.components[3].is_cyclic);

        for (u, succs) in successors.iter().enumerate() {
            let Some(cu) = cond.component_of[u] else {
                continue;
            };
            for &v in succs {
                if let Some(cv) = cond.component_of[v] {
                    assert!(cu <= cv, "inter-SCC edge {u}->{v} broke topological order");
                }
            }
        }
    }
}

#[cfg(test)]
mod block_target_key_tests {
    use super::*;
    use crate::pcode::{PcodeBasicBlock, PcodeFunction};
    use std::collections::HashSet;

    fn function_at(starts: &[u64]) -> PcodeFunction {
        PcodeFunction {
            blocks: starts
                .iter()
                .enumerate()
                .map(|(index, start)| PcodeBasicBlock {
                    index: index as u32,
                    start_address: *start,
                    successors: Vec::new(),
                    ops: Vec::new(),
                })
                .collect(),
        }
    }

    fn assert_pairwise_distinct(keys: &[u64]) {
        let distinct: HashSet<u64> = keys.iter().copied().collect();
        assert_eq!(distinct.len(), keys.len(), "duplicate keys in {keys:x?}");
    }

    #[test]
    fn duplicates_differing_only_above_bit_47_keep_distinct_keys() {
        let pcode = function_at(&[
            0x0000_0000_0000_1000,
            0x0000_0000_0000_1000,
            0x0001_0000_0000_1000,
            0x0001_0000_0000_1000,
        ]);
        let keys = build_block_target_keys(&pcode);
        assert_pairwise_distinct(&keys);
        // First occurrences keep the full 64-bit address.
        assert_eq!(keys[0], 0x0000_0000_0000_1000);
        assert_eq!(keys[2], 0x0001_0000_0000_1000);
        assert_eq!(keys, build_block_target_keys(&pcode), "deterministic");
    }

    #[test]
    fn duplicate_ordinal_past_fifteen_bits_does_not_alias_ordinal_one() {
        // Ordinal 0x8000 and 0x8001 used to wrap onto ordinals 0 and 1.
        let pcode = function_at(&vec![0x1000; 0x8002]);
        let keys = build_block_target_keys(&pcode);
        assert_eq!(keys.len(), 0x8002);
        assert_pairwise_distinct(&keys);
    }

    #[test]
    fn duplicate_key_never_aliases_a_real_block_start() {
        // A real block that starts exactly at the encoded duplicate key of an
        // earlier block must keep its own identity.
        let aliased = encode_duplicate_block_key(0x1000, 1);
        let pcode = function_at(&[0x1000, 0x1000, aliased]);
        let keys = build_block_target_keys(&pcode);
        assert_pairwise_distinct(&keys);
        assert_eq!(keys[2], aliased, "first occurrence keeps its address");
        assert_ne!(keys[1], aliased);
    }

    #[test]
    fn virtual_keys_avoid_every_existing_key_including_wrapped_ordinals() {
        let pcode = function_at(&[0x1000, 0x1000]);
        let mut keys = build_block_target_keys(&pcode);
        // Occupy the whole ordinal window so the probe must leave it.
        for ordinal in 1..=0x7fff {
            keys.push(encode_duplicate_block_key(0x1000, ordinal));
        }
        let before = keys.len();
        let virtual_key = allocate_virtual_block_target_key(&pcode, &keys, 0);
        assert!(!keys.contains(&virtual_key));
        keys.push(virtual_key);
        let second = allocate_virtual_block_target_key(&pcode, &keys, 0);
        assert!(!keys.contains(&second));
        assert_ne!(virtual_key, second);
        assert_eq!(keys.len(), before + 1);
    }

    #[test]
    fn virtual_keys_for_addresses_differing_above_bit_47_are_distinct() {
        let pcode = function_at(&[0x1000, 0x0001_0000_0000_1000]);
        let mut keys = build_block_target_keys(&pcode);
        let a = allocate_virtual_block_target_key(&pcode, &keys, 0);
        keys.push(a);
        let b = allocate_virtual_block_target_key(&pcode, &keys, 1);
        assert_ne!(a, b);
        assert!(!keys[..2].contains(&a) && !keys[..2].contains(&b));
    }
}

#[cfg(test)]
mod signed_const_displacement_tests {
    use super::*;

    #[test]
    fn sign_extends_at_the_varnode_width() {
        assert_eq!(
            signed_const_displacement(&Varnode::constant(0xffff_fbd4, 4)),
            Some(-0x42c)
        );
        assert_eq!(
            signed_const_displacement(&Varnode::constant(0x7fff_fffc, 4)),
            Some(0x7fff_fffc)
        );
        assert_eq!(
            signed_const_displacement(&Varnode::constant(0xf0, 1)),
            Some(-0x10)
        );
        assert_eq!(
            signed_const_displacement(&Varnode::constant(0xfff0, 2)),
            Some(-0x10)
        );
        assert_eq!(
            signed_const_displacement(&Varnode::constant(-0x10, 8)),
            Some(-0x10)
        );
    }

    #[test]
    fn non_constants_have_no_displacement() {
        let register = Varnode {
            space_id: 1,
            offset: 0x10,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        assert_eq!(signed_const_displacement(&register), None);
    }
}

#[cfg(test)]
mod branch_target_address_tests {
    use super::*;
    use crate::space::PcodeSpaceNumbering;

    fn nonconstant(space_id: u64, offset: u64) -> Varnode {
        Varnode {
            space_id,
            offset,
            size: 4,
            is_constant: false,
            constant_val: 0,
        }
    }

    #[test]
    fn address_zero_follows_the_function_space_numbering() {
        let runtime = PcodeSpaceNumbering::RustSleigh;
        assert_eq!(branch_target_address(&nonconstant(3, 0), runtime), Some(0));
        assert_eq!(
            branch_target_address(&nonconstant(3, 0x24), runtime),
            Some(0x24)
        );
        assert_eq!(branch_target_address(&nonconstant(4, 0), runtime), None);
        assert_eq!(branch_target_address(&nonconstant(5, 0), runtime), None);
        assert_eq!(branch_target_address(&nonconstant(2, 0), runtime), None);

        let legacy = PcodeSpaceNumbering::Legacy;
        assert_eq!(
            branch_target_address(&nonconstant(3, 0), legacy),
            None,
            "space 3 is a legacy temporary, not RAM address 0"
        );
        assert_eq!(branch_target_address(&nonconstant(3, 0x24), legacy), None);
        assert_eq!(branch_target_address(&nonconstant(0, 0), legacy), Some(0));
        assert_eq!(branch_target_address(&nonconstant(1, 0), legacy), None);

        let unknown = PcodeSpaceNumbering::Unknown;
        assert_eq!(branch_target_address(&nonconstant(3, 0), unknown), None);
        assert_eq!(branch_target_address(&nonconstant(0, 0), unknown), Some(0));
        assert_eq!(branch_target_address(&nonconstant(4, 0), unknown), None);
    }

    #[test]
    fn detection_distinguishes_runtime_ram_from_legacy_unique_space_three() {
        let runtime_target = Varnode {
            space_id: 3,
            offset: 0,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let runtime_reg = Varnode {
            space_id: 4,
            offset: 0,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let runtime = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0,
                    output: None,
                    inputs: vec![runtime_target, runtime_reg],
                    asm_mnemonic: None,
                }],
            }],
        };
        assert_eq!(
            PcodeSpaceNumbering::detect(&runtime),
            PcodeSpaceNumbering::RustSleigh
        );

        let legacy_temp = Varnode {
            space_id: 3,
            offset: 0,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let legacy_reg = Varnode {
            space_id: 1,
            offset: 0,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let legacy = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::BranchInd,
                    address: 0,
                    output: None,
                    inputs: vec![legacy_temp, legacy_reg],
                    asm_mnemonic: None,
                }],
            }],
        };
        assert_eq!(
            PcodeSpaceNumbering::detect(&legacy),
            PcodeSpaceNumbering::Legacy
        );
    }
}
