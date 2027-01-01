//! Deterministic parallel-copy serialization and critical-edge splitting for `builder_v2`.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use fission_midend_core::ir::{
    BindingId, NirScalarSsa, NirType, SSA_ENTRY_PREDECESSOR, SsaValueId, StmtOrigin,
};
use fission_midend_prehir::{BlockId, FlatBlock, FlatTerm, PreHirExpr, PreHirLValue, PreHirStmt};
use fission_pcode_ir::block_cfg::encode_duplicate_block_key;

use super::storage::V2Tables;

/// Serialize a simultaneous parallel copy `(dst, src, ty)` into sequential assignments.
///
/// Self-copies (`dst == src`) are dropped. Dependency cycles are broken with a
/// fresh temporary binding allocated through `tables`.
pub(super) fn serialize_parallel_copies(
    copies: &[(BindingId, BindingId, NirType)],
    tables: &mut V2Tables,
    origin: StmtOrigin,
) -> Vec<PreHirStmt> {
    let mut pending: Vec<(BindingId, BindingId, NirType)> = copies
        .iter()
        .filter(|(dst, src, _)| dst != src)
        .cloned()
        .collect();
    pending.sort_by_key(|(dst, src, _)| (*dst, *src));
    pending.dedup_by_key(|(dst, src, _)| (*dst, *src));

    let mut stmts = Vec::with_capacity(pending.len());
    while !pending.is_empty() {
        // Find a copy whose destination is not read as a source by any remaining copy.
        let ready = pending
            .iter()
            .position(|(dst, _, _)| !pending.iter().any(|(_, src, _)| src == dst));
        if let Some(idx) = ready {
            let (dst, src, _) = pending.remove(idx);
            stmts.push(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(tables.binding_name(dst).to_string()),
                rhs: PreHirExpr::Var(tables.binding_name(src).to_string()),
                origin,
            });
        } else {
            // Break the first remaining cycle with a temporary copy of its source.
            let (_, src, ty) = pending[0].clone();
            let byte_size = match &ty {
                NirType::Int { bits, .. } | NirType::Float { bits } => bits.div_ceil(8).max(1),
                NirType::Bool => 1,
                NirType::Ptr(_) => 8,
                NirType::Aggregate { size, .. } => (*size).max(1),
                NirType::Vector(v) => u32::try_from(v.bytes()).unwrap_or(8).max(1),
                NirType::Unknown => 8,
            };
            let tmp_id = tables.alloc_temp(byte_size, ty.clone());
            stmts.push(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(tables.binding_name(tmp_id).to_string()),
                rhs: PreHirExpr::Var(tables.binding_name(src).to_string()),
                origin,
            });
            for entry in &mut pending {
                if entry.1 == src {
                    entry.1 = tmp_id;
                }
            }
        }
    }
    stmts
}

fn alloc_synthetic_key(used: &mut HashSet<u64>, seed_addr: u64, next_ordinal: &mut u32) -> u64 {
    const TAG: u64 = 0x8000_0000_0000_0000;
    const MASK: u64 = !TAG;
    loop {
        let mut candidate = encode_duplicate_block_key(seed_addr, (*next_ordinal).max(1));
        *next_ordinal = next_ordinal.saturating_add(1);
        for _ in 0..=used.len() {
            if used.insert(candidate) {
                return candidate;
            }
            candidate = TAG | (candidate.wrapping_add(1) & MASK);
        }
    }
}

fn shift_term(term: &mut FlatTerm, delta: u32) {
    match term {
        FlatTerm::Jump { target } => target.0 += delta,
        FlatTerm::Branch {
            then_target,
            else_target,
            ..
        } => {
            then_target.0 += delta;
            else_target.0 += delta;
        }
        FlatTerm::Switch { cases, default, .. } => {
            for case in cases {
                case.target.0 += delta;
            }
            if let Some(d) = default {
                d.0 += delta;
            }
        }
        FlatTerm::Return { .. } | FlatTerm::Leave { .. } | FlatTerm::Trap { .. } => {}
    }
}

/// Materialize `ssa.out_of_ssa_copies` and `entry_inits` onto `blocks`,
/// inserting synthetic pre-entry and critical-edge blocks where required.
pub(super) fn place_edge_copies(
    ssa: &NirScalarSsa,
    live_values: &BTreeSet<SsaValueId>,
    tables: &mut V2Tables,
    blocks: &mut Vec<FlatBlock>,
    landing_pads: &mut Vec<BlockId>,
    entry_inits: Vec<PreHirStmt>,
) {
    let mut by_edge: BTreeMap<(u32, u32), Vec<(BindingId, BindingId, NirType)>> = BTreeMap::new();
    for copy in &ssa.out_of_ssa_copies {
        if !live_values.contains(&copy.destination) {
            continue;
        }
        let (Some(src_id), Some(dst_id)) = (
            tables.binding_for_value(copy.source),
            tables.binding_for_value(copy.destination),
        ) else {
            continue;
        };
        if src_id == dst_id {
            continue;
        }
        let ty = tables.binding_type(dst_id).clone();
        by_edge
            .entry((copy.predecessor, copy.successor))
            .or_default()
            .push((dst_id, src_id, ty));
    }

    let mut used_keys: HashSet<u64> = blocks.iter().map(|b| b.target_key).collect();
    let mut next_ordinal = 1u32;

    // Entry-header loop: insert synthetic BlockId(0) carrying entry_inits and
    // virtual caller-edge phi copies so block 0's loop back-edge never replays them.
    let entry_copies = by_edge
        .remove(&(SSA_ENTRY_PREDECESSOR, 0))
        .unwrap_or_default();
    if !entry_copies.is_empty() {
        let seed_addr = blocks.first().map_or(0, |b| b.start_address);
        let mut pre_stmts = entry_inits;
        pre_stmts.extend(serialize_parallel_copies(
            &entry_copies,
            tables,
            StmtOrigin::NONE,
        ));
        let pre_key = alloc_synthetic_key(&mut used_keys, seed_addr, &mut next_ordinal);
        for block in blocks.iter_mut() {
            block.id.0 += 1;
            shift_term(&mut block.term, 1);
        }
        for pad in landing_pads.iter_mut() {
            pad.0 += 1;
        }
        let pre_block = FlatBlock {
            id: BlockId(0),
            target_key: pre_key,
            start_address: seed_addr,
            stmts: pre_stmts,
            term: FlatTerm::Jump { target: BlockId(1) },
            only_computes: true,
            is_synthetic_edge_block: true,
        };
        blocks.insert(0, pre_block);

        // Shift remaining edge keys by +1 to match shifted block indices.
        by_edge = by_edge
            .into_iter()
            .map(|((pred, succ), list)| {
                let p = if pred == SSA_ENTRY_PREDECESSOR {
                    SSA_ENTRY_PREDECESSOR
                } else {
                    pred + 1
                };
                let s = succ + 1;
                ((p, s), list)
            })
            .collect();
    } else if !entry_inits.is_empty()
        && let Some(entry_block) = blocks.first_mut()
    {
        let mut combined = entry_inits;
        combined.append(&mut entry_block.stmts);
        entry_block.stmts = combined;
    }

    // Place edge copies inline for unconditional Jumps, and split critical edges
    // on Branch/Switch arms by appending synthetic edge blocks.
    let original_len = blocks.len();
    let mut synthetic_blocks = Vec::new();
    for block_idx in 0..original_len {
        let pred = block_idx as u32;
        let seed_addr = blocks[block_idx].start_address;
        let term = blocks[block_idx].term.clone();
        match term {
            FlatTerm::Jump { target } => {
                if let Some(copies) = by_edge.get(&(pred, target.0)) {
                    let stmts = serialize_parallel_copies(copies, tables, StmtOrigin::NONE);
                    blocks[block_idx].stmts.extend(stmts);
                }
            }
            FlatTerm::Branch {
                cond,
                origin,
                mut then_target,
                mut else_target,
            } => {
                if then_target == else_target {
                    if let Some(copies) = by_edge.get(&(pred, then_target.0)) {
                        let stmts = serialize_parallel_copies(copies, tables, StmtOrigin::NONE);
                        let new_id = BlockId((original_len + synthetic_blocks.len()) as u32);
                        let key = alloc_synthetic_key(&mut used_keys, seed_addr, &mut next_ordinal);
                        synthetic_blocks.push(FlatBlock {
                            id: new_id,
                            target_key: key,
                            start_address: seed_addr,
                            stmts,
                            term: FlatTerm::Jump {
                                target: then_target,
                            },
                            only_computes: true,
                            is_synthetic_edge_block: true,
                        });
                        then_target = new_id;
                        else_target = new_id;
                    }
                } else {
                    if let Some(copies) = by_edge.get(&(pred, then_target.0)) {
                        let stmts = serialize_parallel_copies(copies, tables, StmtOrigin::NONE);
                        let new_id = BlockId((original_len + synthetic_blocks.len()) as u32);
                        let key = alloc_synthetic_key(&mut used_keys, seed_addr, &mut next_ordinal);
                        synthetic_blocks.push(FlatBlock {
                            id: new_id,
                            target_key: key,
                            start_address: seed_addr,
                            stmts,
                            term: FlatTerm::Jump {
                                target: then_target,
                            },
                            only_computes: true,
                            is_synthetic_edge_block: true,
                        });
                        then_target = new_id;
                    }
                    if let Some(copies) = by_edge.get(&(pred, else_target.0)) {
                        let stmts = serialize_parallel_copies(copies, tables, StmtOrigin::NONE);
                        let new_id = BlockId((original_len + synthetic_blocks.len()) as u32);
                        let key = alloc_synthetic_key(&mut used_keys, seed_addr, &mut next_ordinal);
                        synthetic_blocks.push(FlatBlock {
                            id: new_id,
                            target_key: key,
                            start_address: seed_addr,
                            stmts,
                            term: FlatTerm::Jump {
                                target: else_target,
                            },
                            only_computes: true,
                            is_synthetic_edge_block: true,
                        });
                        else_target = new_id;
                    }
                }
                blocks[block_idx].term = FlatTerm::Branch {
                    cond,
                    origin,
                    then_target,
                    else_target,
                };
            }
            FlatTerm::Switch {
                selector,
                origin,
                mut cases,
                mut default,
                fallback_stmt,
            } => {
                let mut split_map: BTreeMap<BlockId, BlockId> = BTreeMap::new();
                let mut maybe_split = |target: BlockId| -> BlockId {
                    if let Some(&mapped) = split_map.get(&target) {
                        return mapped;
                    }
                    if let Some(copies) = by_edge.get(&(pred, target.0)) {
                        let stmts = serialize_parallel_copies(copies, tables, StmtOrigin::NONE);
                        let new_id = BlockId((original_len + synthetic_blocks.len()) as u32);
                        let key = alloc_synthetic_key(&mut used_keys, seed_addr, &mut next_ordinal);
                        synthetic_blocks.push(FlatBlock {
                            id: new_id,
                            target_key: key,
                            start_address: seed_addr,
                            stmts,
                            term: FlatTerm::Jump { target },
                            only_computes: true,
                            is_synthetic_edge_block: true,
                        });
                        split_map.insert(target, new_id);
                        new_id
                    } else {
                        target
                    }
                };
                for case in &mut cases {
                    case.target = maybe_split(case.target);
                }
                if let Some(def) = default {
                    default = Some(maybe_split(def));
                }
                blocks[block_idx].term = FlatTerm::Switch {
                    selector,
                    origin,
                    cases,
                    default,
                    fallback_stmt,
                };
            }
            FlatTerm::Return { .. } | FlatTerm::Leave { .. } | FlatTerm::Trap { .. } => {}
        }
    }
    blocks.extend(synthetic_blocks);
}
