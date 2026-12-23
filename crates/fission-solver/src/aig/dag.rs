use super::expr_ops::{
    build_sym_from_dag, dag_bin_op, dag_child_at, sym_child_at, sym_expr_bv_width,
};
use super::{AigLit, AigManager, LoweredDagEntry, LoweringBudgetKind};
use crate::ast::{bitvector_mask, Sort, SymExpr};
use crate::validate::{sort_bit_width, DagNodeId, DagOp};
use std::collections::HashMap;
use std::time::Instant;

impl AigManager {
    /// Lower a `SymExpr` into a vector of `AigLit`s (one per bit, LSB first)
    /// using iterative DAG interning, memoized width/sort inference, explicit
    /// resource budgets, and optional width-preserving modular affine
    /// normalization.
    pub fn lower_expr(&mut self, expr: &SymExpr) -> Vec<AigLit> {
        let started = Instant::now();
        self.call_budget_exceeded = None;
        // Budgets bound this call, not the manager's lifetime: a solver that
        // lowers thousands of independent expressions must not spend them down.
        self.dag_base = self.expr_dag.len();
        self.aig_base = self.nodes.len();
        self.note_log.clear();

        let mut select_exprs: HashMap<DagNodeId, Vec<&SymExpr>> = HashMap::new();
        let root_id = match self.intern_expr_iterative(expr, &mut select_exprs) {
            Ok(id) => id,
            Err(kind) => {
                self.record_budget_exceeded(kind);
                self.stats.lowering_time_ns = self
                    .stats
                    .lowering_time_ns
                    .saturating_add(started.elapsed().as_nanos() as u64);
                let safe_width = match expr {
                    SymExpr::Const { size, .. } => (*size).clamp(1, 64) as usize,
                    SymExpr::Var { sort, .. } => sort_bit_width(sort).clamp(1, 64) as usize,
                    _ => 1,
                };
                return vec![AigLit::FALSE; safe_width];
            }
        };

        let result = self.lower_dag_iterative(root_id, &select_exprs);
        self.stats.lowering_time_ns = self
            .stats
            .lowering_time_ns
            .saturating_add(started.elapsed().as_nanos() as u64);
        result
    }

    /// Intern a top-level expression into this manager's persistent canonical
    /// DAG without allocating AIG bits. Used by the public word simplifier.
    pub(crate) fn intern_simplified_root(
        &mut self,
        expr: &SymExpr,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        self.call_budget_exceeded = None;
        self.dag_base = self.expr_dag.len();
        self.aig_base = self.nodes.len();
        self.note_log.clear();
        let mut select_exprs: HashMap<DagNodeId, Vec<&SymExpr>> = HashMap::new();
        self.intern_expr_iterative(expr, &mut select_exprs)
    }

    /// Rebuild an expression tree from the canonical DAG, iteratively so a
    /// deep chain stays within a small stack. The occurrence count is bounded
    /// by the manager's visit budget; `None` leaves the caller to keep its
    /// original tree.
    pub(crate) fn materialize_dag_root(&self, root: DagNodeId) -> Option<SymExpr> {
        struct MatFrame {
            op: DagOp,
            next_child: u8,
            children: [Option<Box<SymExpr>>; 4],
        }

        let mut visits = 1usize;
        if visits > self.budget.max_expr_visits {
            return None;
        }
        let mut stack = vec![MatFrame {
            op: self.expr_dag.node(root).op.clone(),
            next_child: 0,
            children: [None, None, None, None],
        }];

        loop {
            let child = {
                let frame = stack.last()?;
                dag_child_at(&frame.op, frame.next_child)
            };
            if let Some(child) = child {
                stack.last_mut()?.next_child += 1;
                visits += 1;
                if visits > self.budget.max_expr_visits {
                    return None;
                }
                stack.push(MatFrame {
                    op: self.expr_dag.node(child).op.clone(),
                    next_child: 0,
                    children: [None, None, None, None],
                });
                continue;
            }
            let done = stack.pop()?;
            let expr = build_sym_from_dag(done.op, done.children)?;
            if let Some(parent) = stack.last_mut() {
                let slot = usize::from(parent.next_child.checked_sub(1)?);
                parent.children[slot] = Some(Box::new(expr));
            } else {
                return Some(expr);
            }
        }
    }

    fn compute_known_bits(&self, op: &DagOp) -> Option<crate::known_bits::KnownBits> {
        if self.expr_dag.known_bits_enabled() {
            crate::known_bits::analyze_op(&self.expr_dag, op)
        } else {
            None
        }
    }

    fn compute_range(
        &self,
        op: &DagOp,
        known: Option<&crate::known_bits::KnownBits>,
    ) -> Option<crate::range::RangeValue> {
        if self.expr_dag.range_enabled() {
            crate::range::analyze_op(&self.expr_dag, op, known)
        } else {
            None
        }
    }

    /// Insert a canonical (already simplified) node without re-running rules.
    fn push_new_canonical_node(
        &mut self,
        op: DagOp,
        sort: Sort,
        is_pure_bv: bool,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        let known = self.compute_known_bits(&op);
        let range = self.compute_range(&op, known.as_ref());
        let (known, range) = crate::range::refine_pair(known, range);
        self.push_new_canonical_node_with_analysis(op, sort, is_pure_bv, known, range)
    }

    fn push_new_canonical_node_with_analysis(
        &mut self,
        op: DagOp,
        sort: Sort,
        is_pure_bv: bool,
        known: Option<crate::known_bits::KnownBits>,
        range: Option<crate::range::RangeValue>,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        debug_assert!(
            !is_pure_bv || matches!(sort, Sort::BitVector(w) if (1..=64).contains(&w)),
            "a pure DAG node is a 1-to-64-bit bitvector: {op:?} {sort:?}"
        );
        if self.expr_dag.len().saturating_sub(self.dag_base) >= self.budget.max_unique_nodes {
            return Err(LoweringBudgetKind::UniqueNodes {
                limit: self.budget.max_unique_nodes,
            });
        }
        // An id past `u32` would alias the last node's: refuse, do not wrap.
        let id = self
            .expr_dag
            .insert_with_analysis(op, sort, is_pure_bv, known, range)
            .ok_or(LoweringBudgetKind::UniqueNodes {
                limit: u32::MAX as usize,
            })?;
        self.stats.unique_subexpressions += 1;
        self.stats.width_inference_visits += 1;
        Ok(id)
    }

    /// Apply the local rewrites while interning `op`. A rewritten raw op is
    /// recorded as an alias to its canonical result, so a repeated lowering of
    /// the same tree shape does not run the rule again.
    fn push_simplified_dag_node(
        &mut self,
        op: DagOp,
        sort: Sort,
        is_pure_bv: bool,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        match self.expr_dag.lookup_with_alias(&op) {
            Some((id, is_alias)) => {
                self.stats.dag_cache_hits += 1;
                if is_alias {
                    self.stats.rewrite_cache_hits += 1;
                }
                return Ok(id);
            }
            None => {}
        }
        if let Some(rewrite) = crate::simplify::rewrite_dag_op_existing(&self.expr_dag, &op) {
            self.stats.word_rewrite_hits += 1;
            let id = self.apply_dag_rewrite(rewrite)?;
            self.expr_dag.alias(op, id);
            return Ok(id);
        }
        let known = self.compute_known_bits(&op);
        if let Some(rewrite) =
            crate::simplify::rewrite_with_known_bits(&self.expr_dag, &op, known.as_ref())
        {
            self.stats.word_rewrite_hits += 1;
            let id = self.apply_dag_rewrite(rewrite)?;
            self.expr_dag.alias(op, id);
            return Ok(id);
        }
        let range = self.compute_range(&op, known.as_ref());
        if let Some(rewrite) =
            crate::simplify::rewrite_with_ranges(&self.expr_dag, &op, range.as_ref())
        {
            self.stats.range_rewrite_hits += 1;
            let id = self.apply_dag_rewrite(rewrite)?;
            self.expr_dag.alias(op, id);
            return Ok(id);
        }
        let (known, range) = crate::range::refine_pair(known, range);
        self.push_new_canonical_node_with_analysis(op, sort, is_pure_bv, known, range)
    }

    /// Intern a canonical rewrite result. Recipe outputs are normal forms, but
    /// they may already be present as a canonical key or raw alias.
    fn intern_rewrite_result(
        &mut self,
        op: DagOp,
        sort: Sort,
        is_pure_bv: bool,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        if let Some(id) = self.expr_dag.lookup(&op) {
            return Ok(id);
        }
        self.push_new_canonical_node(op, sort, is_pure_bv)
    }

    fn push_interned_dag_node(
        &mut self,
        op: DagOp,
        sort: Sort,
        is_pure_bv: bool,
        simplify: bool,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        if simplify {
            self.push_simplified_dag_node(op, sort, is_pure_bv)
        } else {
            if let Some(id) = self.expr_dag.lookup(&op) {
                self.stats.dag_cache_hits += 1;
                return Ok(id);
            }
            self.push_new_canonical_node(op, sort, is_pure_bv)
        }
    }

    fn apply_dag_rewrite(
        &mut self,
        rewrite: crate::simplify::Rewrite,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        use crate::simplify::{BinaryConstOp, Rewrite};
        match rewrite {
            Rewrite::Existing(id) => Ok(id),
            Rewrite::Const { val, size } => {
                let val = val & bitvector_mask(size);
                let pure = (1..=64).contains(&size);
                self.intern_rewrite_result(DagOp::Const { val, size }, Sort::BitVector(size), pure)
            }
            Rewrite::BinaryConst {
                op,
                var,
                value,
                width,
            } => {
                let value = value & bitvector_mask(width);
                let const_id = self.intern_rewrite_result(
                    DagOp::Const {
                        val: value,
                        size: width,
                    },
                    Sort::BitVector(width),
                    true,
                )?;
                let op = match op {
                    BinaryConstOp::Add => DagOp::Add(var, const_id),
                    BinaryConstOp::Sub => DagOp::Sub(var, const_id),
                    BinaryConstOp::Xor => DagOp::Xor(var, const_id),
                };
                self.intern_rewrite_result(op, Sort::BitVector(width), true)
            }
            Rewrite::Extract { expr, lsb, size } => self.intern_rewrite_result(
                DagOp::Extract { expr, lsb, size },
                Sort::BitVector(size),
                true,
            ),
        }
    }

    fn intern_expr_iterative<'a>(
        &mut self,
        root: &'a SymExpr,
        select_exprs: &mut HashMap<DagNodeId, Vec<&'a SymExpr>>,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        self.intern_expr_iterative_mode(root, select_exprs, true)
    }

    pub(super) fn intern_expr_iterative_mode<'a>(
        &mut self,
        root: &'a SymExpr,
        select_exprs: &mut HashMap<DagNodeId, Vec<&'a SymExpr>>,
        simplify: bool,
    ) -> Result<DagNodeId, LoweringBudgetKind> {
        struct Frame<'a> {
            expr: &'a SymExpr,
            depth: usize,
            next_child: u8,
            children: [Option<DagNodeId>; 4],
            /// For a constant-condition `Ite`: selected branch slot (1 = t,
            /// 2 = f), or 4 while replaying both branches after a non-BV
            /// live branch declined selection.
            ite_selected: Option<u8>,
            /// Completed live branch used as the node result, skipping the
            /// dead branch entirely.
            ite_result: Option<DagNodeId>,
        }

        let mut visits = 0usize;
        // No per-call cache keyed by address: every `SymExpr` child is its
        // own `Box`, so one traversal never meets the same address twice.
        // Equal subterms are shared by the canonical DAG's interning instead.
        let mut local_var_sorts: HashMap<u32, Sort> = HashMap::new();
        let mut stack = vec![Frame {
            expr: root,
            depth: 0,
            next_child: 0,
            children: [None, None, None, None],
            ite_selected: None,
            ite_result: None,
        }];

        while let Some(frame) = stack.last_mut() {
            let cur = frame.expr;
            let depth = frame.depth;

            if frame.next_child == 0 {
                if depth > self.budget.max_depth {
                    return Err(LoweringBudgetKind::Depth {
                        limit: self.budget.max_depth,
                    });
                }
                visits += 1;
                self.stats.tree_occurrences += 1;
                if visits > self.budget.max_expr_visits {
                    return Err(LoweringBudgetKind::ExprVisits {
                        limit: self.budget.max_expr_visits,
                    });
                }

                match cur {
                    SymExpr::Const { val, size } => {
                        let pure = (1..=64).contains(size);
                        let id = self.push_interned_dag_node(
                            DagOp::Const {
                                val: *val,
                                size: *size,
                            },
                            Sort::BitVector(*size),
                            pure,
                            simplify,
                        )?;
                        stack.pop();
                        if let Some(parent) = stack.last_mut() {
                            let slot = (parent.next_child - 1) as usize;
                            parent.children[slot] = Some(id);
                        } else {
                            return Ok(id);
                        }
                        continue;
                    }
                    SymExpr::Var {
                        id: var_id,
                        name,
                        sort,
                    } => {
                        let conflicts_global = self
                            .var_sorts
                            .get(var_id)
                            .is_some_and(|existing| existing != sort);
                        let conflicts_local = local_var_sorts
                            .get(var_id)
                            .is_some_and(|existing| existing != sort);
                        if !conflicts_local {
                            local_var_sorts
                                .entry(*var_id)
                                .or_insert_with(|| sort.clone());
                        }
                        let pure = !conflicts_global
                            && !conflicts_local
                            && matches!(sort, Sort::BitVector(bits) if (1..=64).contains(bits));
                        let node_id = self.push_interned_dag_node(
                            DagOp::Var {
                                id: *var_id,
                                name: name.clone(),
                                sort: sort.clone(),
                            },
                            sort.clone(),
                            pure,
                            simplify,
                        )?;
                        stack.pop();
                        if let Some(parent) = stack.last_mut() {
                            let slot = (parent.next_child - 1) as usize;
                            parent.children[slot] = Some(node_id);
                        } else {
                            return Ok(node_id);
                        }
                        continue;
                    }
                    _ => {}
                }
            }

            // A constant-condition `Ite` selects one branch. Wait for the
            // live branch node, then skip the dead branch before interning it
            // only when the bounded width check proves the selected branch
            // preserves the original Ite result width. If the live branch is
            // not a pure 1..=64-bit BV, is narrower than the dead branch, or
            // the dead branch's width is unknown, replay both branches so the
            // original Ite lowers with the correct zero-extension.
            if simplify && matches!(cur, SymExpr::Ite { .. }) {
                let live_bv_width = |id: DagNodeId| {
                    let node = self.expr_dag.node(id);
                    if !node.is_pure_bv {
                        return None;
                    }
                    match node.sort {
                        Sort::BitVector(width) if (1..=64).contains(&width) => Some(width),
                        _ => None,
                    }
                };
                let branch_fits_ite_width = |live: DagNodeId, dead: &SymExpr| {
                    let Some(live_width) = live_bv_width(live) else {
                        return false;
                    };
                    sym_expr_bv_width(dead).is_some_and(|dead_width| dead_width <= live_width)
                };
                match frame.ite_selected {
                    Some(1) if frame.next_child == 2 => {
                        if let Some(live) = frame.children[1] {
                            let dead = match cur {
                                SymExpr::Ite { f, .. } => f.as_ref(),
                                _ => unreachable!("Ite frame has Ite expr"),
                            };
                            if branch_fits_ite_width(live, dead) {
                                frame.ite_selected = None;
                                frame.ite_result = Some(live);
                                frame.next_child = u8::MAX;
                            } else {
                                frame.ite_selected = None;
                            }
                        }
                    }
                    Some(2) if frame.next_child == 3 => {
                        if let Some(live) = frame.children[2] {
                            let dead = match cur {
                                SymExpr::Ite { t, .. } => t.as_ref(),
                                _ => unreachable!("Ite frame has Ite expr"),
                            };
                            if branch_fits_ite_width(live, dead) {
                                frame.ite_selected = None;
                                frame.ite_result = Some(live);
                                frame.next_child = u8::MAX;
                            } else {
                                // f is already in children[2]; traverse t now
                                // and then complete the original Ite.
                                frame.ite_selected = Some(4);
                                frame.next_child = 1;
                            }
                        }
                    }
                    Some(4) if frame.children[1].is_some() && frame.children[2].is_some() => {
                        frame.ite_selected = None;
                        frame.next_child = u8::MAX;
                    }
                    None if frame.next_child == 1 => {
                        if let Some(cond_id) = frame.children[0] {
                            if let DagOp::Const { val, size: 1 } = self.expr_dag.node(cond_id).op {
                                let selected = if val & 1 == 1 { 1 } else { 2 };
                                frame.ite_selected = Some(selected);
                                if selected == 2 {
                                    frame.next_child = 2;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }

            let next_child_expr = sym_child_at(cur, frame.next_child);

            if let Some(child_expr) = next_child_expr {
                frame.next_child += 1;
                stack.push(Frame {
                    expr: child_expr,
                    depth: depth + 1,
                    next_child: 0,
                    children: [None, None, None, None],
                    ite_selected: None,
                    ite_result: None,
                });
                continue;
            }

            let done = stack.pop().expect("active frame");
            let node_id = if let Some(live) = done.ite_result {
                self.stats.ite_branch_elisions += 1;
                live
            } else {
                let c0 = done.children[0];
                let c1 = done.children[1];
                let c2 = done.children[2];
                let c3 = done.children[3];
                let (op, sort, pure) = self.build_dag_node_fields(done.expr, c0, c1, c2, c3);
                self.push_interned_dag_node(op, sort, pure, simplify)?
            };
            if matches!(done.expr, SymExpr::ArraySelect { .. }) {
                select_exprs.entry(node_id).or_default().push(done.expr);
            }
            if let Some(parent) = stack.last_mut() {
                let slot = (parent.next_child - 1) as usize;
                parent.children[slot] = Some(node_id);
            } else {
                return Ok(node_id);
            }
        }

        unreachable!("intern loop returns on root completion")
    }

    pub(super) fn build_dag_node_fields(
        &self,
        expr: &SymExpr,
        c0: Option<DagNodeId>,
        c1: Option<DagNodeId>,
        c2: Option<DagNodeId>,
        c3: Option<DagNodeId>,
    ) -> (DagOp, Sort, bool) {
        // A pure node is a 1-to-64-bit bitvector built only from pure nodes
        // (`push_new_canonical_node` asserts the sort half), so "both operands pure"
        // already says both are well-sorted scalars: only the conditions
        // purity of the operands cannot imply are checked here.
        let req0 = || c0.expect("operand 0 interned before parent");
        let req1 = || c1.expect("operand 1 interned before parent");
        let req2 = || c2.expect("operand 2 interned before parent");
        match expr {
            SymExpr::Add(..)
            | SymExpr::Sub(..)
            | SymExpr::Mul(..)
            | SymExpr::Udiv(..)
            | SymExpr::Urem(..)
            | SymExpr::And(..)
            | SymExpr::Or(..)
            | SymExpr::Xor(..) => {
                let (a, b) = (req0(), req1());
                let na = &self.expr_dag.node(a);
                let nb = &self.expr_dag.node(b);
                let w = sort_bit_width(&na.sort).max(sort_bit_width(&nb.sort));
                let pure = na.is_pure_bv && nb.is_pure_bv;
                (dag_bin_op(expr, a, b), Sort::BitVector(w), pure)
            }
            SymExpr::Sdiv(..)
            | SymExpr::Srem(..)
            | SymExpr::Smod(..)
            | SymExpr::Shl(..)
            | SymExpr::Lshr(..)
            | SymExpr::Ashr(..) => {
                let (a, b) = (req0(), req1());
                let na = &self.expr_dag.node(a);
                let nb = &self.expr_dag.node(b);
                let pure = na.is_pure_bv && nb.is_pure_bv && na.sort == nb.sort;
                (dag_bin_op(expr, a, b), na.sort.clone(), pure)
            }
            SymExpr::Eq(..) | SymExpr::Neq(..) | SymExpr::Ult(..) | SymExpr::Ule(..) => {
                let (a, b) = (req0(), req1());
                let na = &self.expr_dag.node(a);
                let nb = &self.expr_dag.node(b);
                let pure = na.is_pure_bv && nb.is_pure_bv;
                (dag_bin_op(expr, a, b), Sort::BitVector(1), pure)
            }
            SymExpr::Slt(..) | SymExpr::Sle(..) | SymExpr::Sgt(..) => {
                let (a, b) = (req0(), req1());
                let na = &self.expr_dag.node(a);
                let nb = &self.expr_dag.node(b);
                let pure = na.is_pure_bv && nb.is_pure_bv && na.sort == nb.sort;
                (dag_bin_op(expr, a, b), Sort::BitVector(1), pure)
            }
            SymExpr::FAdd(..) | SymExpr::FSub(..) | SymExpr::FMul(..) | SymExpr::FDiv(..) => {
                let (a, b) = (req0(), req1());
                let na = &self.expr_dag.node(a);
                let sort = match &na.sort {
                    Sort::Float(w) | Sort::BitVector(w) => Sort::Float(*w),
                    Sort::Array { .. } => Sort::Float(0),
                };
                (dag_bin_op(expr, a, b), sort, false)
            }
            SymExpr::FEq(..) | SymExpr::FNeq(..) | SymExpr::FLt(..) | SymExpr::FLe(..) => {
                let (a, b) = (req0(), req1());
                (dag_bin_op(expr, a, b), Sort::BitVector(1), false)
            }
            SymExpr::FNeg(..) | SymExpr::FAbs(..) | SymExpr::FSqrt(..) => {
                let a = req0();
                let na = &self.expr_dag.node(a);
                let sort = match &na.sort {
                    Sort::Float(w) | Sort::BitVector(w) => Sort::Float(*w),
                    Sort::Array { .. } => Sort::Float(0),
                };
                let op = match expr {
                    SymExpr::FNeg(..) => DagOp::FNeg(a),
                    SymExpr::FAbs(..) => DagOp::FAbs(a),
                    _ => DagOp::FSqrt(a),
                };
                (op, sort, false)
            }
            SymExpr::FpEval { op, flags, .. } => {
                let (mode, a, b, c) = (req0(), req1(), c2, c3);
                let sort = if *flags {
                    Sort::BitVector(5)
                } else {
                    op.result_sort(&self.expr_dag.node(a).sort)
                };
                (
                    DagOp::FpEval {
                        op: *op,
                        mode,
                        a,
                        b,
                        c,
                        flags: *flags,
                    },
                    sort,
                    false,
                )
            }
            SymExpr::FpBitcast { to_float, .. } => {
                let a = req0();
                let w = sort_bit_width(&self.expr_dag.node(a).sort);
                (
                    DagOp::FpBitcast(a, *to_float),
                    if *to_float {
                        Sort::Float(w)
                    } else {
                        Sort::BitVector(w)
                    },
                    false,
                )
            }
            SymExpr::FConvert { conversion, .. } => {
                let a = req0();
                (
                    DagOp::FConvert(a, *conversion),
                    conversion.result_sort(),
                    false,
                )
            }
            SymExpr::FIsNan(..) => {
                let a = req0();
                (DagOp::FIsNan(a), Sort::BitVector(1), false)
            }
            SymExpr::Ite { .. } => {
                let (cond, t, f) = (req0(), req1(), req2());
                let nc = &self.expr_dag.node(cond);
                let nt = &self.expr_dag.node(t);
                let nf = &self.expr_dag.node(f);
                // Lowering reads only a scalar's width, so a float branch
                // next to a bit pattern needs no float label here.
                let sort = if nt.sort == nf.sort {
                    nt.sort.clone()
                } else {
                    Sort::BitVector(sort_bit_width(&nt.sort).max(sort_bit_width(&nf.sort)))
                };
                let pure = nc.is_pure_bv
                    && nt.is_pure_bv
                    && nf.is_pure_bv
                    && nc.sort == Sort::BitVector(1);
                (DagOp::Ite { cond, t, f }, sort, pure)
            }
            SymExpr::Extract { lsb, size, .. } => {
                let a = req0();
                let na = &self.expr_dag.node(a);
                let pure = na.is_pure_bv
                    && (1..=64).contains(size)
                    && lsb
                        .checked_add(*size)
                        .is_some_and(|end| end <= sort_bit_width(&na.sort));
                (
                    DagOp::Extract {
                        expr: a,
                        lsb: *lsb,
                        size: *size,
                    },
                    Sort::BitVector(*size),
                    pure,
                )
            }
            SymExpr::Concat(..) => {
                let (a, b) = (req0(), req1());
                let na = &self.expr_dag.node(a);
                let nb = &self.expr_dag.node(b);
                let sum = sort_bit_width(&na.sort).saturating_add(sort_bit_width(&nb.sort));
                let pure = na.is_pure_bv && nb.is_pure_bv && (1..=64).contains(&sum);
                (DagOp::Concat(a, b), Sort::BitVector(sum), pure)
            }
            SymExpr::ArraySelect { .. } => {
                let (array, index) = (req0(), req1());
                let na = &self.expr_dag.node(array);
                let sort = match &na.sort {
                    Sort::Array { range, .. } => range.as_ref().clone(),
                    _ => Sort::BitVector(0),
                };
                (DagOp::ArraySelect { array, index }, sort, false)
            }
            SymExpr::ArrayStore { .. } => {
                let (array, index, value) = (req0(), req1(), req2());
                let na = &self.expr_dag.node(array);
                (
                    DagOp::ArrayStore {
                        array,
                        index,
                        value,
                    },
                    na.sort.clone(),
                    false,
                )
            }
            SymExpr::Const { .. } | SymExpr::Var { .. } => {
                unreachable!("leaves handled directly during interning")
            }
        }
    }

    pub(super) fn record_dag_entry(
        &mut self,
        id: DagNodeId,
        bits: Vec<AigLit>,
        prior_unsupported: usize,
    ) {
        if self.call_budget_exceeded.is_none() {
            // Cut from the undeduplicated log: every note raised while this
            // node lowered, including ones the global list already held.
            let mut unsupported: Vec<String> = Vec::new();
            for note in &self.note_log[prior_unsupported.min(self.note_log.len())..] {
                if !unsupported.contains(note) {
                    unsupported.push(note.clone());
                }
            }
            self.dag_partial.remove(&id);
            self.dag_lowered
                .insert(id, LoweredDagEntry { bits, unsupported });
        }
    }
}
