use super::expr_ops::{sym_child_at, sym_expr_bv_width};
use super::{AigLit, AigManager, AigNode};
use crate::ast::{bitvector_mask, Sort, SymExpr};
use crate::expr_dag::ExprDag;
use crate::validate::{DagNodeId, DagOp};
use std::collections::HashMap;

impl AigManager {
    /// Read-only structural evaluation of AIG literals under a SAT model.
    ///
    /// Leaves (`AigNode::Var`) take their assigned value from the CNF/SAT
    /// mapping; AND gates, including gates materialized after the SAT call,
    /// are evaluated from their children instead of requiring a CNF mapping
    /// of their own. Returns `(values, exact)` where `exact` is false when a
    /// leaf variable has no SAT assignment and was default-completed as zero.
    pub(crate) fn evaluate_literals_in_model(
        &self,
        cnf: &crate::cnf::CnfBuilder,
        sat: &crate::sat::SatSolver,
        literals: &[AigLit],
    ) -> (Vec<bool>, bool) {
        let mut memo: HashMap<u32, (bool, bool)> = HashMap::new();
        let mut values = Vec::with_capacity(literals.len());
        let mut all_exact = true;
        for &literal in literals {
            if literal.index() == 0 {
                values.push(literal.is_inverted());
                continue;
            }
            self.evaluate_node_memo(literal.index(), cnf, sat, &mut memo);
            let (raw, exact) = memo
                .get(&literal.index())
                .copied()
                .unwrap_or((false, false));
            values.push(raw != literal.is_inverted());
            all_exact &= exact;
        }
        (values, all_exact)
    }

    fn evaluate_node_memo(
        &self,
        root_index: u32,
        cnf: &crate::cnf::CnfBuilder,
        sat: &crate::sat::SatSolver,
        memo: &mut HashMap<u32, (bool, bool)>,
    ) {
        if root_index == 0 || memo.contains_key(&root_index) {
            return;
        }
        let mut stack = vec![root_index];
        while let Some(&current) = stack.last() {
            if current == 0 || memo.contains_key(&current) {
                stack.pop();
                continue;
            }
            let Some(node) = self.nodes.get(current.saturating_sub(1) as usize) else {
                memo.insert(current, (false, false));
                stack.pop();
                continue;
            };
            match *node {
                AigNode::Var(_) => {
                    let cnf_var = cnf.get_cnf_var_for_aig(current);
                    let value = if cnf_var == 0 {
                        (false, false)
                    } else {
                        match sat.get_var_value(cnf_var) {
                            crate::sat::LBool::True => (true, true),
                            crate::sat::LBool::False => (false, true),
                            crate::sat::LBool::Undef => (false, false),
                        }
                    };
                    memo.insert(current, value);
                    stack.pop();
                }
                AigNode::And(a, b) => {
                    let ready = |literal: AigLit, memo: &HashMap<u32, (bool, bool)>| {
                        literal.index() == 0 || memo.contains_key(&literal.index())
                    };
                    if !ready(a, memo) {
                        stack.push(a.index());
                        continue;
                    }
                    if !ready(b, memo) {
                        stack.push(b.index());
                        continue;
                    }
                    let eval = |literal: AigLit, memo: &HashMap<u32, (bool, bool)>| {
                        if literal.index() == 0 {
                            (literal.is_inverted(), true)
                        } else {
                            let (raw, exact) = memo
                                .get(&literal.index())
                                .copied()
                                .unwrap_or((false, false));
                            (raw != literal.is_inverted(), exact)
                        }
                    };
                    let (a_value, a_exact) = eval(a, memo);
                    let (b_value, b_exact) = eval(b, memo);
                    memo.insert(current, (a_value && b_value, a_exact && b_exact));
                    stack.pop();
                }
            }
        }
    }

    pub fn get_array_select_bits(&self, expr: &SymExpr) -> Option<&Vec<AigLit>> {
        if !matches!(expr, SymExpr::ArraySelect { .. }) {
            return None;
        }
        let id = self.canonical_dag_id(expr)?;
        self.array_select_map.get(&id)
    }

    /// Resolve a raw `SymExpr` to its canonical DAG node without mutating the
    /// DAG. Lookup mirrors interning's rewrite and constant-Ite selection
    /// semantics: a cache miss re-applies the same rules to find the existing
    /// canonical result, so alias eviction/bounds never change model lookup
    /// completeness and an elided Ite dead branch is never traversed.
    fn canonical_dag_id(&self, root: &SymExpr) -> Option<DagNodeId> {
        fn existing_rewrite(dag: &ExprDag, rewrite: crate::simplify::Rewrite) -> Option<DagNodeId> {
            use crate::simplify::{BinaryConstOp, Rewrite};
            match rewrite {
                Rewrite::Existing(id) => Some(id),
                Rewrite::Const { val, size } => dag.lookup(&DagOp::Const {
                    val: val & bitvector_mask(size),
                    size,
                }),
                Rewrite::BinaryConst {
                    op,
                    var,
                    value,
                    width,
                } => {
                    let const_id = dag.lookup(&DagOp::Const {
                        val: value & bitvector_mask(width),
                        size: width,
                    })?;
                    let op = match op {
                        BinaryConstOp::Add => DagOp::Add(var, const_id),
                        BinaryConstOp::Sub => DagOp::Sub(var, const_id),
                        BinaryConstOp::Xor => DagOp::Xor(var, const_id),
                    };
                    dag.lookup(&op)
                }
                Rewrite::Extract { expr, lsb, size } => {
                    dag.lookup(&DagOp::Extract { expr, lsb, size })
                }
            }
        }

        struct Frame<'a> {
            expr: &'a SymExpr,
            next_child: u8,
            children: [Option<DagNodeId>; 4],
            ite_selected: Option<u8>,
            ite_result: Option<DagNodeId>,
        }

        let lookup_or_rewrite = |op: &DagOp| -> Option<DagNodeId> {
            if let Some((id, _)) = self.expr_dag.lookup_with_alias(op) {
                return Some(id);
            }
            let rewrite = crate::simplify::rewrite_dag_op(&self.expr_dag, op)?;
            existing_rewrite(&self.expr_dag, rewrite)
        };

        let mut stack = vec![Frame {
            expr: root,
            next_child: 0,
            children: [None, None, None, None],
            ite_selected: None,
            ite_result: None,
        }];
        loop {
            let frame = stack.last_mut()?;
            let cur = frame.expr;
            if frame.next_child == 0 {
                let leaf = match cur {
                    SymExpr::Const { val, size } => Some(DagOp::Const {
                        val: *val,
                        size: *size,
                    }),
                    SymExpr::Var { id, name, sort } => Some(DagOp::Var {
                        id: *id,
                        name: name.clone(),
                        sort: sort.clone(),
                    }),
                    _ => None,
                };
                if let Some(op) = leaf {
                    let id = self.expr_dag.lookup(&op)?;
                    stack.pop();
                    if let Some(parent) = stack.last_mut() {
                        let slot = usize::from(parent.next_child.checked_sub(1)?);
                        parent.children[slot] = Some(id);
                    } else {
                        return Some(id);
                    }
                    continue;
                }
            }

            // Mirror intern_expr_iterative_mode's constant-Ite branch
            // selection so lookup never walks an elided dead branch.
            if matches!(cur, SymExpr::Ite { .. }) {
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

            if let Some(child) = sym_child_at(cur, frame.next_child) {
                frame.next_child += 1;
                stack.push(Frame {
                    expr: child,
                    next_child: 0,
                    children: [None, None, None, None],
                    ite_selected: None,
                    ite_result: None,
                });
                continue;
            }
            let done = stack.pop()?;
            let id = if let Some(live) = done.ite_result {
                live
            } else {
                let (op, _, _) = self.build_dag_node_fields(
                    done.expr,
                    done.children[0],
                    done.children[1],
                    done.children[2],
                    done.children[3],
                );
                lookup_or_rewrite(&op)?
            };
            if let Some(parent) = stack.last_mut() {
                let slot = usize::from(parent.next_child.checked_sub(1)?);
                parent.children[slot] = Some(id);
            } else {
                return Some(id);
            }
        }
    }
}
