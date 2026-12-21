use super::expr_ops::{const_to_bits, dag_child_at, full_bits_mask, prefix_bits_mask};
use super::{AigLit, AigManager, LoweredDagEntry, PartialLoweredEntry};
use crate::ast::SymExpr;
use crate::validate::{sort_bit_width, DagNodeId, DagOp};
use std::collections::HashMap;

impl AigManager {
    fn demand_node_width(&self, id: DagNodeId) -> usize {
        sort_bit_width(&self.expr_dag.node(id).sort) as usize
    }

    fn demand_add(
        &self,
        child: DagNodeId,
        mask: u64,
        masks: &mut HashMap<DagNodeId, u64>,
        work: &mut Vec<DagNodeId>,
    ) {
        let width = self.demand_node_width(child);
        let clipped = mask & full_bits_mask(width);
        if clipped == 0 {
            return;
        }
        let slot = masks.entry(child).or_insert(0);
        let before = *slot;
        *slot |= clipped;
        if *slot != before {
            work.push(child);
        }
    }

    fn constant_shift_amount_for(&self, amount_node: DagNodeId) -> Option<u64> {
        let DagOp::Const { val, size } = self.expr_dag.node(amount_node).op else {
            return None;
        };
        Some(if size >= 64 {
            val
        } else {
            val & ((1u64 << size) - 1)
        })
    }

    fn demand_bits(&self, id: DagNodeId) -> Vec<Option<AigLit>> {
        let width = self.demand_node_width(id);
        if let Some(full) = self.dag_lowered.get(&id) {
            let mut out: Vec<Option<AigLit>> = full.bits.iter().copied().map(Some).collect();
            out.resize(width, None);
            return out;
        }
        if let Some(partial) = self.dag_partial.get(&id) {
            let mut out = partial.bits.clone();
            out.resize(width, None);
            return out;
        }
        vec![None; width]
    }

    fn apply_adaptive_known_bits_partial(&mut self, id: DagNodeId, bits: &mut [Option<AigLit>]) {
        if !self.adaptive_lowering_enabled || !self.expr_dag.node(id).is_pure_bv {
            return;
        }
        let Some(known) = self.expr_dag.known_bits(id) else {
            return;
        };
        if known.width() as usize != bits.len() {
            return;
        }
        let mut changed = 0u64;
        for (index, slot) in bits.iter_mut().enumerate() {
            let Some(current) = *slot else {
                continue;
            };
            if let Some(fixed) = Self::adaptive_known_bit(&known, index) {
                if current != fixed {
                    *slot = Some(fixed);
                    changed += 1;
                }
            }
        }
        if changed > 0 {
            self.stats.known_bit_substitutions += changed;
            self.stats.adaptive_lowering_hits += 1;
        }
    }

    /// Read a materialized demand bit. A missing bit is an internal invariant
    /// violation: record an unsupported note so the answer becomes Unknown
    /// instead of silently treating the bit as FALSE in release builds.
    pub(super) fn demanded_bit(&mut self, bits: &[Option<AigLit>], index: usize) -> AigLit {
        if index >= bits.len() {
            AigLit::FALSE
        } else {
            match bits[index] {
                Some(lit) => lit,
                None => {
                    self.note_unsupported(format!(
                        "partial lowering read an unmaterialized bit at index {index}"
                    ));
                    AigLit::FALSE
                }
            }
        }
    }

    fn finish_demand_node(
        &mut self,
        id: DagNodeId,
        mask: u64,
        select_exprs: &HashMap<DagNodeId, Vec<&SymExpr>>,
    ) -> Vec<Option<AigLit>> {
        let op = self.expr_dag.node(id).op.clone();
        let width = self.demand_node_width(id);
        let full = full_bits_mask(width);
        let mask = mask & full;
        let known = if self.adaptive_lowering_enabled && self.expr_dag.node(id).is_pure_bv {
            let w = sort_bit_width(&self.expr_dag.node(id).sort);
            self.expr_dag
                .known_bits(id)
                .filter(|known| known.width() == w)
        } else {
            None
        };
        let is_const_shift = match &op {
            DagOp::Shl(a, b) | DagOp::Lshr(a, b) | DagOp::Ashr(a, b) => {
                let _ = a;
                self.constant_shift_amount_for(*b).is_some()
            }
            _ => false,
        };
        let use_full_finish =
            mask == full && !matches!(op, DagOp::Extract { .. }) && !is_const_shift;
        if use_full_finish {
            let bits = self.finish_dag_node(id, select_exprs);
            return bits.into_iter().map(Some).collect();
        }
        let mut out = vec![None; width];
        match op {
            DagOp::And(a, b) | DagOp::Or(a, b) | DagOp::Xor(a, b) => {
                let a_bits = self.demand_bits(a);
                let b_bits = self.demand_bits(b);
                let is_and = matches!(op, DagOp::And(..));
                let is_or = matches!(op, DagOp::Or(..));
                let mut remaining = mask;
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    let x = self.demanded_bit(&a_bits, index);
                    let y = self.demanded_bit(&b_bits, index);
                    let value = if is_and {
                        self.add_and(x, y)
                    } else if is_or {
                        self.add_or(x, y)
                    } else {
                        self.add_xor(x, y)
                    };
                    out[index] = Some(value);
                }
            }
            DagOp::Extract { expr, lsb, size } => {
                let inner = self.demand_bits(expr);
                let mut remaining = mask & full_bits_mask(size as usize);
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    let source = lsb as usize + index;
                    out[index] = Some(self.demanded_bit(&inner, source));
                }
            }
            DagOp::Concat(a, b) => {
                let a_bits = self.demand_bits(a);
                let b_bits = self.demand_bits(b);
                let low_width = b_bits.len();
                let mut remaining = mask;
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    let value = if index < low_width {
                        self.demanded_bit(&b_bits, index)
                    } else {
                        self.demanded_bit(&a_bits, index - low_width)
                    };
                    out[index] = Some(value);
                }
            }
            DagOp::Ite { cond, t, f } => {
                let cond_bits = self.demand_bits(cond);
                let t_bits = self.demand_bits(t);
                let f_bits = self.demand_bits(f);
                let c = self.demanded_bit(&cond_bits, 0);
                let mut remaining = mask;
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    let t_bit = self.demanded_bit(&t_bits, index);
                    let f_bit = self.demanded_bit(&f_bits, index);
                    out[index] = Some(self.add_ite(c, t_bit, f_bit));
                }
            }
            DagOp::Add(a, b) => {
                let a_bits = self.demand_bits(a);
                let b_bits = self.demand_bits(b);
                let span = 64 - mask.leading_zeros() as usize;
                let a_span: Vec<AigLit> =
                    (0..span).map(|i| self.demanded_bit(&a_bits, i)).collect();
                let b_span: Vec<AigLit> =
                    (0..span).map(|i| self.demanded_bit(&b_bits, i)).collect();
                let (sum, _) = self.add_ripple_carry_adder_adaptive_masked(
                    &a_span,
                    &b_span,
                    AigLit::FALSE,
                    span,
                    known.as_ref(),
                    mask,
                );
                let mut remaining = mask;
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    out[index] = Some(sum[index]);
                }
            }
            DagOp::Sub(a, b) => {
                let a_bits = self.demand_bits(a);
                let b_bits = self.demand_bits(b);
                let span = 64 - mask.leading_zeros() as usize;
                let a_span: Vec<AigLit> =
                    (0..span).map(|i| self.demanded_bit(&a_bits, i)).collect();
                let b_inv: Vec<AigLit> = (0..span)
                    .map(|i| self.demanded_bit(&b_bits, i).not())
                    .collect();
                let (difference, _) = self.add_ripple_carry_adder_adaptive_masked(
                    &a_span,
                    &b_inv,
                    AigLit::TRUE,
                    span,
                    known.as_ref(),
                    mask,
                );
                let mut remaining = mask;
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    out[index] = Some(difference[index]);
                }
            }
            DagOp::Mul(a, b) => {
                let a_bits = self.demand_bits(a);
                let b_bits = self.demand_bits(b);
                let span = 64 - mask.leading_zeros() as usize;
                let a_span: Vec<AigLit> =
                    (0..span).map(|i| self.demanded_bit(&a_bits, i)).collect();
                let b_span: Vec<AigLit> =
                    (0..span).map(|i| self.demanded_bit(&b_bits, i)).collect();
                let product = self.mul_adaptive(&a_span, &b_span);
                let mut remaining = mask;
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    out[index] = Some(product[index]);
                }
            }
            DagOp::Shl(a, b) | DagOp::Lshr(a, b) | DagOp::Ashr(a, b) => {
                let amount = self.constant_shift_amount_for(b);
                let Some(amount) = amount else {
                    let bits = self.finish_dag_node(id, select_exprs);
                    return bits.into_iter().map(Some).collect();
                };
                let source = self.demand_bits(a);
                let source_width = self.demand_node_width(a);
                let mut remaining = mask;
                while remaining != 0 {
                    let index = remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    let lit = if amount >= source_width as u64 {
                        match op {
                            DagOp::Ashr(..) => self.demanded_bit(&source, source_width - 1),
                            _ => AigLit::FALSE,
                        }
                    } else {
                        let shift = amount as usize;
                        match op {
                            DagOp::Shl(..) => {
                                if index >= shift {
                                    self.demanded_bit(&source, index - shift)
                                } else {
                                    AigLit::FALSE
                                }
                            }
                            DagOp::Lshr(..) => {
                                let from = index.checked_add(shift).unwrap_or(usize::MAX);
                                if from < source_width {
                                    self.demanded_bit(&source, from)
                                } else {
                                    AigLit::FALSE
                                }
                            }
                            _ => {
                                let from = index.checked_add(shift).unwrap_or(usize::MAX);
                                if from < source_width {
                                    self.demanded_bit(&source, from)
                                } else {
                                    self.demanded_bit(&source, source_width - 1)
                                }
                            }
                        }
                    };
                    out[index] = Some(lit);
                }
            }
            _ => {
                let bits = self.finish_dag_node(id, select_exprs);
                return bits.into_iter().map(Some).collect();
            }
        }
        out
    }

    pub(super) fn lower_dag_demand_iterative<'a>(
        &mut self,
        root_id: DagNodeId,
        select_exprs: &HashMap<DagNodeId, Vec<&'a SymExpr>>,
    ) -> Option<Vec<AigLit>> {
        let root_width = self.demand_node_width(root_id);
        let mut masks: HashMap<DagNodeId, u64> = HashMap::new();
        masks.insert(root_id, full_bits_mask(root_width));
        let mut work = vec![root_id];
        let max_steps = self.budget.max_unique_nodes.saturating_mul(8).max(4096);
        let mut steps = 0usize;
        while let Some(id) = work.pop() {
            self.charge_walk_step(&mut steps, max_steps);
            if self.call_budget_exceeded.is_some() {
                return Some(vec![AigLit::FALSE; root_width]);
            }
            let mask = masks.get(&id).copied().unwrap_or(0);
            if mask == 0 || self.dag_lowered.contains_key(&id) {
                continue;
            }
            let op = self.expr_dag.node(id).op.clone();
            let width = self.demand_node_width(id);
            let mask = mask & full_bits_mask(width);
            match op {
                DagOp::Const { .. } | DagOp::Var { .. } => {}
                DagOp::And(a, b) | DagOp::Or(a, b) | DagOp::Xor(a, b) => {
                    self.demand_add(a, mask, &mut masks, &mut work);
                    self.demand_add(b, mask, &mut masks, &mut work);
                }
                DagOp::Add(a, b) | DagOp::Sub(a, b) | DagOp::Mul(a, b) => {
                    let prefix = prefix_bits_mask(mask);
                    self.demand_add(a, prefix, &mut masks, &mut work);
                    self.demand_add(b, prefix, &mut masks, &mut work);
                }
                DagOp::Udiv(a, b)
                | DagOp::Urem(a, b)
                | DagOp::Sdiv(a, b)
                | DagOp::Srem(a, b)
                | DagOp::Smod(a, b) => {
                    if mask != 0 {
                        self.demand_add(a, u64::MAX, &mut masks, &mut work);
                        self.demand_add(b, u64::MAX, &mut masks, &mut work);
                    }
                }
                DagOp::Eq(a, b)
                | DagOp::Neq(a, b)
                | DagOp::Ult(a, b)
                | DagOp::Ule(a, b)
                | DagOp::Slt(a, b)
                | DagOp::Sle(a, b)
                | DagOp::Sgt(a, b) => {
                    if mask & 1 != 0 {
                        self.demand_add(a, u64::MAX, &mut masks, &mut work);
                        self.demand_add(b, u64::MAX, &mut masks, &mut work);
                    }
                }
                DagOp::Extract { expr, lsb, size } => {
                    let mut child_mask = 0u64;
                    let mut remaining = mask & full_bits_mask(size as usize);
                    while remaining != 0 {
                        let index = remaining.trailing_zeros() as usize;
                        remaining &= remaining - 1;
                        if let Some(position) = (lsb as usize).checked_add(index) {
                            if position < 64 {
                                child_mask |= 1u64 << position;
                            }
                        }
                    }
                    self.demand_add(expr, child_mask, &mut masks, &mut work);
                }
                DagOp::Concat(a, b) => {
                    let low_width = self.demand_node_width(b);
                    let low_mask = full_bits_mask(low_width);
                    self.demand_add(b, mask & low_mask, &mut masks, &mut work);
                    self.demand_add(a, mask >> low_width.min(63), &mut masks, &mut work);
                }
                DagOp::Ite { cond, t, f } => {
                    if mask != 0 {
                        self.demand_add(cond, 1, &mut masks, &mut work);
                        self.demand_add(t, mask, &mut masks, &mut work);
                        self.demand_add(f, mask, &mut masks, &mut work);
                    }
                }
                DagOp::Shl(a, b) | DagOp::Lshr(a, b) | DagOp::Ashr(a, b) => {
                    if mask == 0 {
                        continue;
                    }
                    if let Some(amount) = self.constant_shift_amount_for(b) {
                        let source_width = self.demand_node_width(a);
                        let mut source_mask = 0u64;
                        if amount >= source_width as u64 {
                            if matches!(op, DagOp::Ashr(..)) && source_width > 0 {
                                source_mask |= 1u64 << (source_width - 1);
                            }
                        } else {
                            let shift = amount as usize;
                            let mut remaining = mask;
                            while remaining != 0 {
                                let index = remaining.trailing_zeros() as usize;
                                remaining &= remaining - 1;
                                if index >= source_width {
                                    continue;
                                }
                                let source = match op {
                                    DagOp::Shl(..) => index.checked_sub(shift),
                                    DagOp::Lshr(..) => index
                                        .checked_add(shift)
                                        .filter(|&source| source < source_width),
                                    _ => Some(
                                        index
                                            .checked_add(shift)
                                            .filter(|&source| source < source_width)
                                            .unwrap_or(source_width - 1),
                                    ),
                                };
                                if let Some(source) = source.filter(|&source| source < source_width)
                                {
                                    source_mask |= 1u64 << source;
                                }
                            }
                        }
                        self.demand_add(a, source_mask, &mut masks, &mut work);
                    } else {
                        self.demand_add(a, u64::MAX, &mut masks, &mut work);
                        self.demand_add(b, u64::MAX, &mut masks, &mut work);
                    }
                }
                _ => {
                    for child_index in 0..4u8 {
                        if let Some(child) = dag_child_at(&op, child_index) {
                            self.demand_add(child, u64::MAX, &mut masks, &mut work);
                        }
                    }
                }
            }
        }

        let mut has_partial = false;
        for (&id, &mask) in &masks {
            let node = self.expr_dag.node(id);
            if !node.is_pure_bv {
                return None;
            }
            let width = self.demand_node_width(id);
            let full = full_bits_mask(width);
            if (mask & full) != full
                && !matches!(node.op, DagOp::Const { .. } | DagOp::Var { .. })
                && !self.dag_lowered.contains_key(&id)
            {
                has_partial = true;
                break;
            }
        }
        if !has_partial {
            return None;
        }

        let mut ordered: Vec<DagNodeId> = masks.keys().copied().collect();
        ordered.sort_unstable_by_key(|id| id.0);
        for id in ordered {
            if self.call_budget_exceeded.is_some() {
                return Some(vec![AigLit::FALSE; root_width]);
            }
            let width = self.demand_node_width(id);
            let requested = masks.get(&id).copied().unwrap_or(0) & full_bits_mask(width);
            if let Some(entry) = self.dag_lowered.get(&id).cloned() {
                for msg in entry.unsupported {
                    self.note_unsupported(msg);
                }
                self.stats.lowered_cache_hits += 1;
                continue;
            }
            let existing = self.dag_partial.get(&id).cloned();
            if let Some(old) = &existing {
                let mut available = 0u64;
                for (index, bit) in old.bits.iter().enumerate().take(64) {
                    if bit.is_some() {
                        available |= 1u64 << index;
                    }
                }
                if requested & !available == 0 {
                    for msg in &old.unsupported {
                        self.note_unsupported(msg.clone());
                    }
                    self.stats.lowered_cache_hits += 1;
                    continue;
                }
            }
            let prior_unsupported = self.note_log.len();
            let op = self.expr_dag.node(id).op.clone();
            let mut bits_options = match op {
                DagOp::Const { val, size } => {
                    const_to_bits(val, size).into_iter().map(Some).collect()
                }
                DagOp::Var {
                    id: var_id, sort, ..
                } => {
                    let bits = self.lower_var_node(var_id, &sort);
                    bits.into_iter().map(Some).collect()
                }
                _ => self.finish_demand_node(id, requested, select_exprs),
            };
            if self.call_budget_exceeded.is_some() {
                continue;
            }
            self.apply_adaptive_known_bits_partial(id, &mut bits_options);
            let mut merged = vec![None; width];
            if let Some(old) = existing {
                let copy_len = width.min(old.bits.len());
                merged[..copy_len].copy_from_slice(&old.bits[..copy_len]);
            }
            for index in 0..width.min(bits_options.len()) {
                if let Some(lit) = bits_options[index] {
                    merged[index] = Some(lit);
                }
            }
            let mut unsupported: Vec<String> = self
                .dag_partial
                .get(&id)
                .map(|entry| entry.unsupported.clone())
                .unwrap_or_default();
            for note in &self.note_log[prior_unsupported.min(self.note_log.len())..] {
                if !unsupported.contains(note) {
                    unsupported.push(note.clone());
                }
            }
            let mut remaining_mask = requested;
            debug_assert!({
                let mut complete = true;
                while remaining_mask != 0 {
                    let index = remaining_mask.trailing_zeros() as usize;
                    remaining_mask &= remaining_mask - 1;
                    if merged.get(index).and_then(|bit| *bit).is_none() {
                        complete = false;
                        break;
                    }
                }
                complete
            });
            if merged.iter().all(Option::is_some) {
                let bits: Vec<AigLit> = merged.into_iter().map(Option::unwrap).collect();
                self.dag_partial.remove(&id);
                self.dag_lowered
                    .insert(id, LoweredDagEntry { bits, unsupported });
            } else {
                let omitted = merged.iter().filter(|bit| bit.is_none()).count() as u64;
                self.stats.partial_lowerings += 1;
                self.stats.omitted_output_bits += omitted;
                self.stats.adaptive_lowering_hits += 1;
                self.dag_partial.insert(
                    id,
                    PartialLoweredEntry {
                        bits: merged,
                        unsupported,
                    },
                );
            }
        }
        self.dag_lowered
            .get(&root_id)
            .map(|entry| entry.bits.clone())
    }
}
