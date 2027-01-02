//! CFG normalization for `builder_v2`: splits mid-block branches and returns,
//! attaches LSDA landing-pad edges, and compacts to reachable blocks.
//!
//! Works identically across every ISA and SLEIGH encoding (relative
//! instruction-local deltas and absolute code-space skip targets, including
//! x86 `cmov`, AArch64 `csel`, Thumb-2 IT blocks, and branch delay slots).

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use crate::midend::HashMap;

use fission_loader::loader::LoadedBinary;
use fission_midend_core::ir::{MlilPreviewOptions, PreviewTypeContext};
use fission_pcode_ir::block_cfg::{
    block_ends_in_terminal_userop, build_address_to_index_map, build_block_target_keys,
    build_layout_fallthrough_map, canonical_block_index_for_address, encode_duplicate_block_key,
    instruction_local_branch_target_seq, resolve_branch_target_index,
    same_block_backward_branch_target_op_idx, same_block_forward_branch_target_op_idx,
};
use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode};

/// Explicit terminator resolved during CFG splitting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SplitTermTarget {
    Jump(usize),
    Branch { taken: usize, fallthrough: usize },
    Return,
    TailBranch { addr: u64 },
    IndirectBranch { targets: Vec<usize> },
    Fallthrough(Option<usize>),
}

/// Normalized, reachable-only CFG handed to scalar SSA and flat lowering.
#[derive(Debug, Clone)]
pub(super) struct SplitCfg {
    pub pcode: PcodeFunction,
    pub successors: Vec<Vec<usize>>,
    pub predecessors: Vec<Vec<usize>>,
    pub target_keys: Vec<u64>,
    pub term_targets: Vec<SplitTermTarget>,
    pub landing_pads: Vec<usize>,
    /// Per reachable block: whether every other indirect branch in the unpruned
    /// input CFG owns a disjoint non-empty successor set from this block.
    pub indirect_dispatch_owns_successors: Vec<bool>,
}

struct RawSubBlock {
    orig_idx: usize,
    start_address: u64,
    ops: Vec<PcodeOp>,
    ends_orig_block: bool,
    target_key: u64,
    orig_successors: Vec<u32>,
}

fn next_free_key(used: &mut HashSet<u64>, start_address: u64, ordinal: &mut u32) -> u64 {
    const TAG: u64 = 0x8000_0000_0000_0000;
    const MASK: u64 = !TAG;
    loop {
        let mut candidate = encode_duplicate_block_key(start_address, (*ordinal).max(1));
        *ordinal = ordinal.saturating_add(1);
        for _ in 0..=used.len() {
            if used.insert(candidate) {
                return candidate;
            }
            candidate = TAG | (candidate.wrapping_add(1) & MASK);
        }
    }
}

fn is_control_split_op(op: &PcodeOp) -> bool {
    matches!(
        op.opcode,
        PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::Return | PcodeOpcode::BranchInd
    )
}

fn split_boundaries(block: &PcodeBasicBlock) -> Vec<usize> {
    let len = block.ops.len();
    if len == 0 {
        return vec![0];
    }
    let mut bounds = BTreeSet::new();
    bounds.insert(0);
    bounds.insert(len);
    for (op_idx, op) in block.ops.iter().enumerate() {
        if !is_control_split_op(op) {
            continue;
        }
        if op_idx + 1 < len {
            bounds.insert(op_idx + 1);
        }
        if matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
            && let Some(target_vn) = op.inputs.first()
        {
            if let Some(target_idx) =
                same_block_forward_branch_target_op_idx(block, op_idx, len, op, target_vn)
            {
                bounds.insert(target_idx);
            }
            if let Some(target_idx) =
                same_block_backward_branch_target_op_idx(block, op_idx, op, target_vn)
            {
                bounds.insert(target_idx);
            }
        }
    }
    bounds.into_iter().collect()
}

fn resolve_target_subblock(
    orig_pcode: &PcodeFunction,
    orig_addr_to_idx: &HashMap<u64, usize>,
    orig_block_idx: usize,
    op: &PcodeOp,
    sub_by_seq: &HashMap<u32, usize>,
    sub_by_addr: &BTreeMap<u64, usize>,
    orig_first_sub: &[usize],
) -> Option<usize> {
    let target_vn = op.inputs.first()?;
    if let Some(target_seq) = instruction_local_branch_target_seq(op, target_vn)
        && let Some(&sub_idx) = sub_by_seq.get(&target_seq)
    {
        return Some(sub_idx);
    }
    if !target_vn.is_constant
        && let Some(&sub_idx) = sub_by_addr.get(&target_vn.offset)
    {
        return Some(sub_idx);
    }
    let resolved_orig =
        resolve_branch_target_index(orig_pcode, orig_addr_to_idx, orig_block_idx, op, target_vn)?;
    orig_first_sub.get(resolved_orig).copied()
}

/// Split mid-block branches/returns, attach LSDA edges, and compact to reachable blocks.
pub(super) fn split_and_normalize_cfg(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    binary: Option<&LoadedBinary>,
    type_context: Option<&PreviewTypeContext>,
) -> SplitCfg {
    if pcode.blocks.is_empty() {
        return SplitCfg {
            pcode: PcodeFunction { blocks: Vec::new() },
            successors: Vec::new(),
            predecessors: Vec::new(),
            target_keys: Vec::new(),
            term_targets: Vec::new(),
            landing_pads: Vec::new(),
            indirect_dispatch_owns_successors: Vec::new(),
        };
    }

    let orig_addr_to_idx = build_address_to_index_map(pcode);
    let orig_fallthrough = build_layout_fallthrough_map(pcode);
    let orig_keys = build_block_target_keys(pcode);
    let orig_id_to_idx: HashMap<u32, usize> = pcode
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.index, i))
        .collect();

    let mut used_keys: HashSet<u64> = orig_keys.iter().copied().collect();
    let mut sub_blocks: Vec<RawSubBlock> = Vec::new();
    let mut orig_first_sub = vec![0usize; pcode.blocks.len()];
    let mut sub_by_seq: HashMap<u32, usize> = HashMap::default();
    let mut sub_by_addr: BTreeMap<u64, usize> = BTreeMap::new();

    for (orig_idx, block) in pcode.blocks.iter().enumerate() {
        orig_first_sub[orig_idx] = sub_blocks.len();
        let bounds = split_boundaries(block);
        let mut dup_ordinal = 1u32;
        if bounds.len() <= 1 {
            let sub_idx = sub_blocks.len();
            sub_by_addr.entry(block.start_address).or_insert(sub_idx);
            sub_blocks.push(RawSubBlock {
                orig_idx,
                start_address: block.start_address,
                ops: Vec::new(),
                ends_orig_block: true,
                target_key: orig_keys[orig_idx],
                orig_successors: block.successors.clone(),
            });
            continue;
        }
        let last_piece = bounds.len() - 2;
        for (piece_idx, pair) in bounds.windows(2).enumerate() {
            let (start, end) = (pair[0], pair[1]);
            let ops = block.ops[start..end].to_vec();
            let start_address = if piece_idx == 0 {
                block.start_address
            } else {
                ops.first().map_or(block.start_address, |op| op.address)
            };
            let sub_idx = sub_blocks.len();
            for op in &ops {
                sub_by_seq.entry(op.seq_num).or_insert(sub_idx);
            }
            sub_by_addr.entry(start_address).or_insert(sub_idx);
            if piece_idx == 0 {
                sub_by_addr.entry(block.start_address).or_insert(sub_idx);
            }
            let target_key = if piece_idx == 0 {
                orig_keys[orig_idx]
            } else {
                next_free_key(&mut used_keys, start_address, &mut dup_ordinal)
            };
            let ends_orig_block = piece_idx == last_piece;
            sub_blocks.push(RawSubBlock {
                orig_idx,
                start_address,
                ops,
                ends_orig_block,
                target_key,
                orig_successors: if ends_orig_block {
                    block.successors.clone()
                } else {
                    Vec::new()
                },
            });
        }
    }

    let sub_count = sub_blocks.len();
    let mut raw_terms = Vec::with_capacity(sub_count);
    let mut raw_succs = vec![Vec::<usize>::new(); sub_count];
    let mut raw_landing_pads = BTreeSet::new();

    let mut tail_branch_sub_by_addr: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (idx, sub) in sub_blocks.iter().enumerate() {
        if let [only] = sub.ops.as_slice()
            && only.opcode == PcodeOpcode::Branch
            && only.inputs.len() == 1
            && !only.inputs[0].is_constant
            && resolve_target_subblock(
                pcode,
                &orig_addr_to_idx,
                sub.orig_idx,
                only,
                &sub_by_seq,
                &sub_by_addr,
                &orig_first_sub,
            )
            .is_none()
        {
            tail_branch_sub_by_addr
                .entry(only.inputs[0].offset)
                .or_default()
                .push(idx);
        }
    }
    for (sub_idx, sub) in sub_blocks.iter().enumerate() {
        let fallthrough = if !sub.ends_orig_block {
            (sub_idx + 1 < sub_count).then_some(sub_idx + 1)
        } else {
            orig_fallthrough[sub.orig_idx].and_then(|orig_ft| orig_first_sub.get(orig_ft).copied())
        };
        let last_op = sub.ops.last();
        let term = match last_op {
            Some(op) if op.opcode == PcodeOpcode::Return => SplitTermTarget::Return,
            Some(op) if op.opcode == PcodeOpcode::Branch && op.inputs.len() == 1 => {
                if let Some(target) = resolve_target_subblock(
                    pcode,
                    &orig_addr_to_idx,
                    sub.orig_idx,
                    op,
                    &sub_by_seq,
                    &sub_by_addr,
                    &orig_first_sub,
                ) {
                    SplitTermTarget::Jump(target)
                } else {
                    let addr = op.inputs.first().map_or(0, |vn| vn.offset);
                    SplitTermTarget::TailBranch { addr }
                }
            }
            Some(op)
                if op.opcode == PcodeOpcode::CBranch
                    || (op.opcode == PcodeOpcode::Branch && op.inputs.len() >= 2) =>
            {
                let mut taken = resolve_target_subblock(
                    pcode,
                    &orig_addr_to_idx,
                    sub.orig_idx,
                    op,
                    &sub_by_seq,
                    &sub_by_addr,
                    &orig_first_sub,
                );
                if taken.is_none()
                    && let Some(target_vn) = op.inputs.first()
                    && !target_vn.is_constant
                {
                    let target_addr = target_vn.offset;
                    let orig_succ_subs: Vec<usize> = sub
                        .orig_successors
                        .iter()
                        .filter_map(|id| orig_first_sub.get(*orig_id_to_idx.get(id)?).copied())
                        .collect();
                    taken = tail_branch_sub_by_addr.get(&target_addr).and_then(|cands| {
                        cands
                            .iter()
                            .copied()
                            .find(|c| orig_succ_subs.contains(c))
                            .or_else(|| cands.first().copied())
                    });
                }
                match (taken, fallthrough) {
                    (Some(taken), Some(ft)) => SplitTermTarget::Branch {
                        taken,
                        fallthrough: ft,
                    },
                    (Some(taken), None) => SplitTermTarget::Jump(taken),
                    (None, Some(ft)) => SplitTermTarget::Fallthrough(Some(ft)),
                    (None, None) => SplitTermTarget::Fallthrough(None),
                }
            }
            Some(op) if op.opcode == PcodeOpcode::BranchInd => {
                let mut targets: Vec<usize> = sub
                    .orig_successors
                    .iter()
                    .filter_map(|succ_id| {
                        let orig_dst = *orig_id_to_idx.get(succ_id)?;
                        orig_first_sub.get(orig_dst).copied()
                    })
                    .collect();
                targets.sort_unstable();
                targets.dedup();
                SplitTermTarget::IndirectBranch { targets }
            }
            _ => {
                let orig_block = &pcode.blocks[sub.orig_idx];
                if sub.ends_orig_block
                    && (block_ends_in_terminal_userop(pcode, orig_block)
                        || crate::midend::cfg::block_ends_in_proven_noreturn_call(
                            orig_block,
                            options,
                            binary,
                            type_context,
                        ))
                {
                    SplitTermTarget::Fallthrough(None)
                } else {
                    SplitTermTarget::Fallthrough(fallthrough)
                }
            }
        };

        match &term {
            SplitTermTarget::Jump(t) => raw_succs[sub_idx].push(*t),
            SplitTermTarget::Branch { taken, fallthrough } => {
                raw_succs[sub_idx].push(*taken);
                raw_succs[sub_idx].push(*fallthrough);
            }
            SplitTermTarget::IndirectBranch { targets } => {
                raw_succs[sub_idx].extend(targets.iter().copied());
            }
            SplitTermTarget::Fallthrough(Some(ft)) => raw_succs[sub_idx].push(*ft),
            SplitTermTarget::Return
            | SplitTermTarget::TailBranch { .. }
            | SplitTermTarget::Fallthrough(None) => {}
        }
        raw_terms.push(term);
    }

    // Evaluate indirect-branch ownership on the unpruned CFG before unreachable
    // blocks are compacted away, matching the decoder's confirmation contract.
    let unpruned_indirect_owns: Vec<bool> = (0..sub_count)
        .map(|dispatch| {
            let own: BTreeSet<usize> = match raw_terms.get(dispatch) {
                Some(SplitTermTarget::IndirectBranch { targets }) if !targets.is_empty() => {
                    targets.iter().copied().collect()
                }
                _ => return false,
            };
            raw_terms
                .iter()
                .enumerate()
                .filter(|(idx, term)| {
                    *idx != dispatch
                        && (matches!(term, SplitTermTarget::IndirectBranch { .. })
                            || sub_blocks.get(*idx).is_some_and(|b| {
                                b.ops.iter().any(|op| op.opcode == PcodeOpcode::BranchInd)
                            }))
                })
                .all(|(_, term)| {
                    let other: BTreeSet<usize> = match term {
                        SplitTermTarget::IndirectBranch { targets } => {
                            targets.iter().copied().collect()
                        }
                        _ => BTreeSet::new(),
                    };
                    !other.is_empty() && !other.is_superset(&own) && !own.is_superset(&other)
                })
        })
        .collect();

    // Attach LSDA landing-pad edges using the shared helper in `cfg.rs`.
    let lsda_edges = crate::midend::cfg::lsda_extra_edges(pcode, &orig_addr_to_idx, binary);
    for (orig_from, orig_to) in lsda_edges {
        if let (Some(&from_sub), Some(&to_sub)) =
            (orig_first_sub.get(orig_from), orig_first_sub.get(orig_to))
        {
            raw_succs[from_sub].push(to_sub);
            raw_landing_pads.insert(to_sub);
        }
    }
    if let Some(binary) = binary
        && let Some(entry_address) = pcode.blocks.first().map(|b| b.start_address)
        && let Some(info) = binary.eh_lsda.get(&entry_address)
    {
        for call_site in &info.call_sites {
            if let Some(pad_addr) = call_site.landing_pad
                && let Some(orig_pad) =
                    canonical_block_index_for_address(pcode, &orig_addr_to_idx, pad_addr)
                && let Some(&sub_pad) = orig_first_sub.get(orig_pad)
            {
                raw_landing_pads.insert(sub_pad);
            }
        }
    }

    // BFS reachability from entry 0 and any landing pads.
    let mut reachable = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(0usize);
    for &pad in &raw_landing_pads {
        queue.push_back(pad);
    }
    while let Some(idx) = queue.pop_front() {
        if idx >= sub_count || !reachable.insert(idx) {
            continue;
        }
        for &succ in &raw_succs[idx] {
            if succ < sub_count {
                queue.push_back(succ);
            }
        }
    }

    let mut old_to_new = vec![usize::MAX; sub_count];
    let mut new_to_old = Vec::with_capacity(reachable.len());
    for old in reachable {
        old_to_new[old] = new_to_old.len();
        new_to_old.push(old);
    }

    let remap =
        |old: usize| -> Option<usize> { old_to_new.get(old).copied().filter(|&v| v != usize::MAX) };

    let new_count = new_to_old.len();
    let mut blocks = Vec::with_capacity(new_count);
    let mut successors = vec![Vec::new(); new_count];
    let mut target_keys = Vec::with_capacity(new_count);
    let mut term_targets = Vec::with_capacity(new_count);

    for (new_idx, &old_idx) in new_to_old.iter().enumerate() {
        let sub = &sub_blocks[old_idx];
        let mut succs: Vec<usize> = raw_succs[old_idx]
            .iter()
            .filter_map(|&s| remap(s))
            .collect();
        succs.sort_unstable();
        succs.dedup();

        let term = match &raw_terms[old_idx] {
            SplitTermTarget::Jump(t) => match remap(*t) {
                Some(nt) => SplitTermTarget::Jump(nt),
                None => SplitTermTarget::Fallthrough(None),
            },
            SplitTermTarget::Branch { taken, fallthrough } => {
                match (remap(*taken), remap(*fallthrough)) {
                    (Some(t), Some(f)) => SplitTermTarget::Branch {
                        taken: t,
                        fallthrough: f,
                    },
                    (Some(t), None) => SplitTermTarget::Jump(t),
                    (None, Some(f)) => SplitTermTarget::Fallthrough(Some(f)),
                    (None, None) => SplitTermTarget::Fallthrough(None),
                }
            }
            SplitTermTarget::Return => SplitTermTarget::Return,
            SplitTermTarget::TailBranch { addr } => SplitTermTarget::TailBranch { addr: *addr },
            SplitTermTarget::IndirectBranch { targets } => SplitTermTarget::IndirectBranch {
                targets: targets.iter().filter_map(|&t| remap(t)).collect(),
            },
            SplitTermTarget::Fallthrough(opt) => SplitTermTarget::Fallthrough(opt.and_then(remap)),
        };

        blocks.push(PcodeBasicBlock {
            index: new_idx as u32,
            start_address: sub.start_address,
            successors: succs.iter().map(|&s| s as u32).collect(),
            ops: sub.ops.clone(),
        });
        successors[new_idx] = succs;
        target_keys.push(sub.target_key);
        term_targets.push(term);
    }

    let mut predecessors = vec![Vec::new(); new_count];
    for (src, succs) in successors.iter().enumerate() {
        for &dst in succs {
            predecessors[dst].push(src);
        }
    }
    for preds in &mut predecessors {
        preds.sort_unstable();
        preds.dedup();
    }

    let landing_pads: Vec<usize> = raw_landing_pads
        .into_iter()
        .filter_map(remap)
        .filter(|&idx| idx != 0)
        .collect();
    let indirect_dispatch_owns_successors: Vec<bool> = new_to_old
        .iter()
        .map(|&old| unpruned_indirect_owns.get(old).copied().unwrap_or(false))
        .collect();

    SplitCfg {
        pcode: PcodeFunction { blocks },
        successors,
        predecessors,
        target_keys,
        term_targets,
        landing_pads,
        indirect_dispatch_owns_successors,
    }
}
