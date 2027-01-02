//! Deterministic parallel-copy serialization and critical-edge splitting for `builder_v2`.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use fission_midend_core::ir::{
    BindingId, NirScalarSsa, NirType, SSA_ENTRY_PREDECESSOR, SsaValueId, StmtOrigin,
};
use fission_midend_prehir::{
    BlockId, FlatBlock, FlatTerm, PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp,
};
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

    // Identify pure empty return-Phi epilogue blocks so edges targeting them
    // can emit direct `Return(expr)` (enabling FCS Step 8 `can_leave` inlining)
    // before compaction removes any now-unreachable epilogue block.
    let mut return_epilogues: BTreeMap<u32, (String, BindingId, StmtOrigin)> = BTreeMap::new();
    for (block_idx, block) in blocks.iter().enumerate().skip(1) {
        let bid = BlockId(block_idx as u32);
        if landing_pads.contains(&bid) || !block.stmts.is_empty() {
            continue;
        }
        let FlatTerm::Return {
            value: Some(PreHirExpr::Var(ret_var)),
            origin,
        } = &block.term
        else {
            continue;
        };
        let Some(ret_bid) = tables
            .bindings
            .iter()
            .find(|b| b.name == *ret_var)
            .map(|b| b.id)
        else {
            continue;
        };
        let mut saw_incoming_copy = false;
        let mut only_ret_phi = true;
        for (&(_, succ), copies) in &by_edge {
            if succ != block_idx as u32 {
                continue;
            }
            saw_incoming_copy = true;
            if copies.len() != 1 || copies[0].0 != ret_bid {
                only_ret_phi = false;
                break;
            }
        }
        if saw_incoming_copy && only_ret_phi {
            return_epilogues.insert(block_idx as u32, (ret_var.clone(), ret_bid, *origin));
        }
    }
    let resolve_return_epilogue =
        |pred: u32, target: u32, tables: &V2Tables| -> Option<(PreHirExpr, StmtOrigin)> {
            let (ret_var, ret_bid, ret_origin) = return_epilogues.get(&target)?;
            match by_edge.get(&(pred, target)) {
                Some(copies) if copies.len() == 1 && copies[0].0 == *ret_bid => {
                    let src_name = tables.binding_name(copies[0].1).to_string();
                    Some((PreHirExpr::Var(src_name), *ret_origin))
                }
                None => Some((PreHirExpr::Var(ret_var.clone()), *ret_origin)),
                Some(_) => None,
            }
        };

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
                if let Some((val_expr, ret_origin)) =
                    resolve_return_epilogue(pred, target.0, tables)
                {
                    blocks[block_idx].term = FlatTerm::Return {
                        value: Some(val_expr),
                        origin: ret_origin,
                    };
                } else if let Some(copies) = by_edge.get(&(pred, target.0)) {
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
                    if let Some((val_expr, ret_origin)) =
                        resolve_return_epilogue(pred, then_target.0, tables)
                    {
                        let new_id = BlockId((original_len + synthetic_blocks.len()) as u32);
                        let key = alloc_synthetic_key(&mut used_keys, seed_addr, &mut next_ordinal);
                        synthetic_blocks.push(FlatBlock {
                            id: new_id,
                            target_key: key,
                            start_address: seed_addr,
                            stmts: Vec::new(),
                            term: FlatTerm::Return {
                                value: Some(val_expr),
                                origin: ret_origin,
                            },
                            only_computes: true,
                            is_synthetic_edge_block: true,
                        });
                        then_target = new_id;
                        else_target = new_id;
                    } else if let Some(copies) = by_edge.get(&(pred, then_target.0)) {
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
                    if let Some((val_expr, ret_origin)) =
                        resolve_return_epilogue(pred, then_target.0, tables)
                    {
                        let new_id = BlockId((original_len + synthetic_blocks.len()) as u32);
                        let key = alloc_synthetic_key(&mut used_keys, seed_addr, &mut next_ordinal);
                        synthetic_blocks.push(FlatBlock {
                            id: new_id,
                            target_key: key,
                            start_address: seed_addr,
                            stmts: Vec::new(),
                            term: FlatTerm::Return {
                                value: Some(val_expr),
                                origin: ret_origin,
                            },
                            only_computes: true,
                            is_synthetic_edge_block: true,
                        });
                        then_target = new_id;
                    } else if let Some(copies) = by_edge.get(&(pred, then_target.0)) {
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
                    if let Some((val_expr, ret_origin)) =
                        resolve_return_epilogue(pred, else_target.0, tables)
                    {
                        let new_id = BlockId((original_len + synthetic_blocks.len()) as u32);
                        let key = alloc_synthetic_key(&mut used_keys, seed_addr, &mut next_ordinal);
                        synthetic_blocks.push(FlatBlock {
                            id: new_id,
                            target_key: key,
                            start_address: seed_addr,
                            stmts: Vec::new(),
                            term: FlatTerm::Return {
                                value: Some(val_expr),
                                origin: ret_origin,
                            },
                            only_computes: true,
                            is_synthetic_edge_block: true,
                        });
                        else_target = new_id;
                    } else if let Some(copies) = by_edge.get(&(pred, else_target.0)) {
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
                    if let Some((val_expr, ret_origin)) =
                        resolve_return_epilogue(pred, target.0, tables)
                    {
                        let new_id = BlockId((original_len + synthetic_blocks.len()) as u32);
                        let key = alloc_synthetic_key(&mut used_keys, seed_addr, &mut next_ordinal);
                        synthetic_blocks.push(FlatBlock {
                            id: new_id,
                            target_key: key,
                            start_address: seed_addr,
                            stmts: Vec::new(),
                            term: FlatTerm::Return {
                                value: Some(val_expr),
                                origin: ret_origin,
                            },
                            only_computes: true,
                            is_synthetic_edge_block: true,
                        });
                        split_map.insert(target, new_id);
                        new_id
                    } else if let Some(copies) = by_edge.get(&(pred, target.0)) {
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
    compact_reachable_blocks(blocks, landing_pads);
}

pub(super) fn compact_reachable_blocks(
    blocks: &mut Vec<FlatBlock>,
    landing_pads: &mut Vec<BlockId>,
) {
    let n = blocks.len();
    if n == 0 {
        return;
    }
    let mut reachable = vec![false; n];
    let mut queue = VecDeque::new();
    reachable[0] = true;
    queue.push_back(0usize);
    for &pad in landing_pads.iter() {
        let idx = pad.index();
        if idx < n && !reachable[idx] {
            reachable[idx] = true;
            queue.push_back(idx);
        }
    }
    while let Some(idx) = queue.pop_front() {
        let mut push = |target: BlockId| {
            let t = target.index();
            if t < n && !reachable[t] {
                reachable[t] = true;
                queue.push_back(t);
            }
        };
        match &blocks[idx].term {
            FlatTerm::Jump { target } => push(*target),
            FlatTerm::Branch {
                then_target,
                else_target,
                ..
            } => {
                push(*then_target);
                push(*else_target);
            }
            FlatTerm::Switch { cases, default, .. } => {
                for case in cases {
                    push(case.target);
                }
                if let Some(def) = default {
                    push(*def);
                }
            }
            FlatTerm::Return { .. } | FlatTerm::Leave { .. } | FlatTerm::Trap { .. } => {}
        }
    }
    if reachable.iter().all(|&r| r) {
        return;
    }
    let mut remap = vec![None; n];
    let mut next_id = 0u32;
    for (idx, &is_reach) in reachable.iter().enumerate() {
        if is_reach {
            remap[idx] = Some(BlockId(next_id));
            next_id += 1;
        }
    }
    let old_blocks = std::mem::take(blocks);
    for (idx, mut block) in old_blocks.into_iter().enumerate() {
        let Some(new_id) = remap[idx] else {
            continue;
        };
        block.id = new_id;
        match &mut block.term {
            FlatTerm::Jump { target } => {
                if let Some(mapped) = remap.get(target.index()).copied().flatten() {
                    *target = mapped;
                }
            }
            FlatTerm::Branch {
                then_target,
                else_target,
                ..
            } => {
                if let Some(mapped) = remap.get(then_target.index()).copied().flatten() {
                    *then_target = mapped;
                }
                if let Some(mapped) = remap.get(else_target.index()).copied().flatten() {
                    *else_target = mapped;
                }
            }
            FlatTerm::Switch { cases, default, .. } => {
                for case in cases {
                    if let Some(mapped) = remap.get(case.target.index()).copied().flatten() {
                        case.target = mapped;
                    }
                }
                if let Some(def) = default.as_mut()
                    && let Some(mapped) = remap.get(def.index()).copied().flatten()
                {
                    *def = mapped;
                }
            }
            FlatTerm::Return { .. } | FlatTerm::Leave { .. } | FlatTerm::Trap { .. } => {}
        }
        blocks.push(block);
    }
    *landing_pads = landing_pads
        .iter()
        .filter_map(|pad| remap.get(pad.index()).copied().flatten())
        .collect();
}

fn collect_expr_vars(expr: &PreHirExpr, out: &mut BTreeSet<String>) {
    match expr {
        PreHirExpr::Var(name) | PreHirExpr::AddressOfLocal(name) => {
            out.insert(name.clone());
        }
        PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(..) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => collect_expr_vars(expr, out),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            collect_expr_vars(lhs, out);
            collect_expr_vars(rhs, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_expr_vars(cond, out);
            collect_expr_vars(then_expr, out);
            collect_expr_vars(else_expr, out);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_expr_vars(arg, out);
            }
        }
    }
}

fn collect_stmt_vars(stmt: &PreHirStmt, include_lhs_var: bool, out: &mut BTreeSet<String>) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            match lhs {
                PreHirLValue::Var(name) => {
                    if include_lhs_var {
                        out.insert(name.clone());
                    }
                }
                PreHirLValue::Deref { ptr, .. } => collect_expr_vars(ptr, out),
                PreHirLValue::Index { base, index, .. } => {
                    collect_expr_vars(base, out);
                    collect_expr_vars(index, out);
                }
                PreHirLValue::FieldAccess { base, .. } => collect_expr_vars(base, out),
            }
            collect_expr_vars(rhs, out);
        }
        PreHirStmt::Expr(expr, _) => collect_expr_vars(expr, out),
        PreHirStmt::VaStart { va_list, .. } => collect_expr_vars(va_list, out),
        PreHirStmt::Return(expr, _) => {
            if let Some(expr) = expr {
                collect_expr_vars(expr, out);
            }
        }
        PreHirStmt::Block(body) => {
            for s in body.iter() {
                collect_stmt_vars(s, include_lhs_var, out);
            }
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            collect_expr_vars(cond, out);
            for s in then_body.iter().chain(else_body.iter()) {
                collect_stmt_vars(s, include_lhs_var, out);
            }
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            collect_expr_vars(expr, out);
            for case in cases {
                for s in case.body.iter() {
                    collect_stmt_vars(s, include_lhs_var, out);
                }
            }
            for s in default.iter() {
                collect_stmt_vars(s, include_lhs_var, out);
            }
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            collect_expr_vars(cond, out);
            for s in body.iter() {
                collect_stmt_vars(s, include_lhs_var, out);
            }
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                collect_stmt_vars(init, include_lhs_var, out);
            }
            if let Some(cond) = cond {
                collect_expr_vars(cond, out);
            }
            if let Some(update) = update {
                collect_stmt_vars(update, include_lhs_var, out);
            }
            for s in body.iter() {
                collect_stmt_vars(s, include_lhs_var, out);
            }
        }
        PreHirStmt::Label(_) | PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue => {}
    }
}

fn collect_term_vars(term: &FlatTerm, include_lhs_var: bool, out: &mut BTreeSet<String>) {
    match term {
        FlatTerm::Jump { .. } => {}
        FlatTerm::Branch { cond, .. } => collect_expr_vars(cond, out),
        FlatTerm::Switch {
            selector,
            fallback_stmt,
            ..
        } => {
            collect_expr_vars(selector, out);
            if let Some(stmt) = fallback_stmt {
                collect_stmt_vars(stmt, include_lhs_var, out);
            }
        }
        FlatTerm::Return { value, .. } => {
            if let Some(expr) = value {
                collect_expr_vars(expr, out);
            }
        }
        FlatTerm::Leave { stmt } => collect_stmt_vars(stmt, include_lhs_var, out),
        FlatTerm::Trap { stmt } => {
            if let Some(stmt) = stmt {
                collect_stmt_vars(stmt, include_lhs_var, out);
            }
        }
    }
}

/// Drop dead assignments to pure sub-piece extracts (`tables.pure_piece_extract_vars`)
/// once all whole-value shortcuts and edge copies have been placed, then compact
/// `tables.bindings` and remap `BindingId`s densely.
pub(super) fn prune_unused_piece_extracts(tables: &mut V2Tables, blocks: &mut [FlatBlock]) {
    if tables.pure_piece_extract_vars.is_empty() {
        return;
    }
    let mut read_vars = BTreeSet::new();
    for block in blocks.iter() {
        for stmt in &block.stmts {
            collect_stmt_vars(stmt, false, &mut read_vars);
        }
        collect_term_vars(&block.term, false, &mut read_vars);
    }
    for block in blocks.iter_mut() {
        block.stmts.retain(|stmt| {
            !matches!(
                stmt,
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    ..
                } if tables.pure_piece_extract_vars.contains(name) && !read_vars.contains(name)
            )
        });
    }

    let mut referenced = BTreeSet::new();
    for block in blocks.iter() {
        for stmt in &block.stmts {
            collect_stmt_vars(stmt, true, &mut referenced);
        }
        collect_term_vars(&block.term, true, &mut referenced);
    }
    let param_set: BTreeSet<BindingId> = tables.param_ids.iter().copied().collect();
    let old_bindings = std::mem::take(&mut tables.bindings);
    let mut old_to_new: BTreeMap<BindingId, BindingId> = BTreeMap::new();
    for mut binding in old_bindings {
        let keep = param_set.contains(&binding.id)
            || !tables.pure_piece_extract_vars.contains(&binding.name)
            || referenced.contains(&binding.name);
        if !keep {
            continue;
        }
        let old_id = binding.id;
        let new_id = BindingId(tables.bindings.len() as u32);
        binding.id = new_id;
        old_to_new.insert(old_id, new_id);
        tables.bindings.push(binding);
    }
    tables.param_ids = tables
        .param_ids
        .iter()
        .filter_map(|old| old_to_new.get(old).copied())
        .collect();
}

fn expr_is_pure_atom(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Var(_) | PreHirExpr::Const(..) | PreHirExpr::AddressOfGlobal(_) => true,
        PreHirExpr::AddressOfLocal(_) => true,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. } => expr_is_pure_atom(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => expr_is_pure_atom(lhs) && expr_is_pure_atom(rhs),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_is_pure_atom(cond) && expr_is_pure_atom(then_expr) && expr_is_pure_atom(else_expr)
        }
        PreHirExpr::Load { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::FieldAccess { .. }
        | PreHirExpr::AggregateCopy { .. }
        | PreHirExpr::Call { .. } => false,
    }
}

fn canonical_bool_atom(expr: &PreHirExpr) -> Option<(&PreHirExpr, bool)> {
    let mut cur = expr;
    let mut negated = false;
    loop {
        match cur {
            PreHirExpr::Cast {
                ty: NirType::Bool,
                expr: inner,
            } => cur = inner.as_ref(),
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: inner,
                ..
            } => {
                negated = !negated;
                cur = inner.as_ref();
            }
            _ => break,
        }
    }
    expr_is_pure_atom(cur).then_some((cur, negated))
}

fn stmt_may_clobber_or_have_effect(stmt: &PreHirStmt, watched: &BTreeSet<String>) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            if !expr_is_pure_atom(rhs) {
                return true;
            }
            match lhs {
                PreHirLValue::Var(name) => watched.contains(name),
                PreHirLValue::Deref { .. }
                | PreHirLValue::Index { .. }
                | PreHirLValue::FieldAccess { .. } => true,
            }
        }
        _ => true,
    }
}

fn compute_block_preds(blocks: &[FlatBlock]) -> Vec<Vec<usize>> {
    let n = blocks.len();
    let mut preds = vec![Vec::new(); n];
    for (src, block) in blocks.iter().enumerate() {
        let mut push = |target: BlockId| {
            let t = target.index();
            if t < n {
                preds[t].push(src);
            }
        };
        match &block.term {
            FlatTerm::Jump { target } => push(*target),
            FlatTerm::Branch {
                then_target,
                else_target,
                ..
            } => {
                push(*then_target);
                if else_target != then_target {
                    push(*else_target);
                }
            }
            FlatTerm::Switch { cases, default, .. } => {
                for case in cases {
                    push(case.target);
                }
                if let Some(d) = default {
                    push(*d);
                }
            }
            FlatTerm::Return { .. } | FlatTerm::Leave { .. } | FlatTerm::Trap { .. } => {}
        }
    }
    for p in &mut preds {
        p.sort_unstable();
        p.dedup();
    }
    preds
}

fn collect_edge_facts(
    blocks: &[FlatBlock],
    preds: &[Vec<usize>],
    src: usize,
    seed_fact: Option<(PreHirExpr, bool)>,
) -> Vec<(PreHirExpr, bool)> {
    let mut facts = Vec::new();
    let mut watched = BTreeSet::new();
    if let Some((atom, val)) = seed_fact {
        collect_expr_vars(&atom, &mut watched);
        facts.push((atom, val));
    }
    let mut cur = src;
    for _ in 0..4 {
        let Some(block) = blocks.get(cur) else {
            break;
        };
        if block
            .stmts
            .iter()
            .any(|s| stmt_may_clobber_or_have_effect(s, &watched))
        {
            break;
        }
        if preds[cur].len() != 1 {
            break;
        }
        let pred = preds[cur][0];
        if pred == cur {
            break;
        }
        match &blocks[pred].term {
            FlatTerm::Branch {
                cond,
                then_target,
                else_target,
                origin: _,
            } if then_target != else_target => {
                if let Some((atom, neg)) = canonical_bool_atom(cond) {
                    let implied = if then_target.index() == cur {
                        Some(!neg)
                    } else if else_target.index() == cur {
                        Some(neg)
                    } else {
                        None
                    };
                    if let Some(val) = implied {
                        let atom_owned = atom.clone();
                        let mut atom_vars = BTreeSet::new();
                        collect_expr_vars(&atom_owned, &mut atom_vars);
                        let clobbered = blocks[cur]
                            .stmts
                            .iter()
                            .any(|s| stmt_may_clobber_or_have_effect(s, &atom_vars));
                        if !clobbered {
                            watched.extend(atom_vars);
                            facts.push((atom_owned, val));
                        }
                    }
                }
                cur = pred;
            }
            FlatTerm::Jump { target } if target.index() == cur => {
                cur = pred;
            }
            _ => break,
        }
    }
    facts
}

fn block_reaches(blocks: &[FlatBlock], start: usize, goal: usize) -> bool {
    let mut visited = BTreeSet::new();
    let mut stack = vec![start];
    while let Some(cur) = stack.pop() {
        if cur == goal {
            return true;
        }
        if cur >= blocks.len() || !visited.insert(cur) {
            continue;
        }
        match &blocks[cur].term {
            FlatTerm::Jump { target } => stack.push(target.index()),
            FlatTerm::Branch {
                then_target,
                else_target,
                ..
            } => {
                stack.push(then_target.index());
                stack.push(else_target.index());
            }
            FlatTerm::Switch { cases, default, .. } => {
                for case in cases {
                    stack.push(case.target.index());
                }
                if let Some(d) = default {
                    stack.push(d.index());
                }
            }
            FlatTerm::Return { .. } | FlatTerm::Leave { .. } | FlatTerm::Trap { .. } => {}
        }
    }
    false
}

fn threaded_target_for_edge(
    blocks: &[FlatBlock],
    pad_set: &BTreeSet<usize>,
    target: BlockId,
    facts: &[(PreHirExpr, bool)],
) -> Option<BlockId> {
    let t = target.index();
    if t >= blocks.len() || pad_set.contains(&t) || !blocks[t].stmts.is_empty() {
        return None;
    }
    let FlatTerm::Branch {
        cond,
        then_target,
        else_target,
        origin: _,
    } = &blocks[t].term
    else {
        return None;
    };
    let (j_atom, j_neg) = canonical_bool_atom(cond)?;
    let &(_, known_val) = facts.iter().find(|(atom, _)| atom == j_atom)?;
    let eff = if j_neg { !known_val } else { known_val };
    let next = if eff { *then_target } else { *else_target };
    // Never thread past a loop header: bypassing a cycle node splits a
    // reducible loop into an irreducible multi-entry cycle.
    if next == target || block_reaches(blocks, next.index(), t) {
        return None;
    }
    Some(next)
}

/// Thread jumps and branch arms through empty branch-only join blocks whose
/// condition is already implied along dominating pure edges, and merge trivial
/// single-predecessor `Jump` chains so subsequent folding cleans up dead copies.
pub(super) fn thread_redundant_branch_jumps(
    blocks: &mut [FlatBlock],
    landing_pads: &[BlockId],
) -> bool {
    let pad_set: BTreeSet<usize> = landing_pads.iter().map(|p| p.index()).collect();
    let mut any_changed = false;
    for _ in 0..8 {
        let preds = compute_block_preds(blocks);
        let mut updates: Vec<(usize, u8, BlockId)> = Vec::new();
        for src in 0..blocks.len() {
            match blocks[src].term.clone() {
                FlatTerm::Jump { target } => {
                    let facts = collect_edge_facts(blocks, &preds, src, None);
                    if let Some(next) = threaded_target_for_edge(blocks, &pad_set, target, &facts) {
                        updates.push((src, 0, next));
                    }
                }
                FlatTerm::Branch {
                    cond,
                    then_target,
                    else_target,
                    origin: _,
                } => {
                    let seed_then = canonical_bool_atom(&cond).map(|(a, n)| (a.clone(), !n));
                    let seed_else = canonical_bool_atom(&cond).map(|(a, n)| (a.clone(), n));
                    let then_facts = collect_edge_facts(blocks, &preds, src, seed_then);
                    if let Some(next) =
                        threaded_target_for_edge(blocks, &pad_set, then_target, &then_facts)
                    {
                        updates.push((src, 1, next));
                    }
                    let else_facts = collect_edge_facts(blocks, &preds, src, seed_else);
                    if let Some(next) =
                        threaded_target_for_edge(blocks, &pad_set, else_target, &else_facts)
                    {
                        updates.push((src, 2, next));
                    }
                }
                _ => {}
            }
        }
        if updates.is_empty() {
            break;
        }
        any_changed = true;
        for (src, kind, next) in updates {
            match &mut blocks[src].term {
                FlatTerm::Jump { target } if kind == 0 => *target = next,
                FlatTerm::Branch { then_target, .. } if kind == 1 => *then_target = next,
                FlatTerm::Branch { else_target, .. } if kind == 2 => *else_target = next,
                _ => {}
            }
        }
    }

    // Merge trivial single-predecessor `Jump` chains (`src -> dst`).
    loop {
        let preds = compute_block_preds(blocks);
        let mut merged_one = false;
        for src in 0..blocks.len() {
            let FlatTerm::Jump { target } = blocks[src].term else {
                continue;
            };
            let dst = target.index();
            if dst == src
                || dst == 0
                || dst >= blocks.len()
                || pad_set.contains(&dst)
                || preds[dst].len() != 1
                || preds[dst][0] != src
            {
                continue;
            }
            let dst_stmts = std::mem::take(&mut blocks[dst].stmts);
            let dst_term = blocks[dst].term.clone();
            let dst_only_computes = blocks[dst].only_computes;
            blocks[src].stmts.extend(dst_stmts);
            blocks[src].term = dst_term;
            blocks[src].only_computes &= dst_only_computes;
            blocks[dst].term = FlatTerm::Trap { stmt: None };
            any_changed = true;
            merged_one = true;
            break;
        }
        if !merged_one {
            break;
        }
    }

    any_changed
}
