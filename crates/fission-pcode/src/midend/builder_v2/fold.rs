//! Linear-time same-block effect-barrier single-use temporary folding for `builder_v2`.
//!
//! Collapses single-definition, single-use pure (and barrier-safe memory-read)
//! temporaries directly into their unique same-block consumer, preserving exact
//! narrow-type casts and blocking folds across free-variable mutations, memory
//! barriers, calls, float/int boundaries, and short-circuit/select arms.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use fission_midend_core::ir::{BindingId, MlilPreviewOptions, NirBindingOrigin, NirType};
use fission_midend_prehir::{
    FlatBlock, FlatStorage, FlatTerm, PreHirBinaryOp, PreHirExpr, PreHirLValue, PreHirStmt,
    PreHirUnaryOp,
};

use super::storage::V2Tables;

const MAX_FOLDED_EXPR_NODES: usize = 48;

fn expr_node_count(expr: &PreHirExpr) -> usize {
    match expr {
        PreHirExpr::Var(_)
        | PreHirExpr::Const(..)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_) => 1,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => 1 + expr_node_count(expr),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => 1 + expr_node_count(lhs) + expr_node_count(rhs),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => 1 + expr_node_count(cond) + expr_node_count(then_expr) + expr_node_count(else_expr),
        PreHirExpr::Call { args, .. } => 1 + args.iter().map(expr_node_count).sum::<usize>(),
    }
}

fn expr_has_call(expr: &PreHirExpr, options: &MlilPreviewOptions) -> bool {
    match expr {
        PreHirExpr::Call { target, args, .. } => {
            !super::semantics::is_pure_call_target(target, Some(options))
                || args.iter().any(|arg| expr_has_call(arg, options))
        }
        PreHirExpr::Var(_)
        | PreHirExpr::Const(..)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_) => false,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => expr_has_call(expr, options),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => expr_has_call(lhs, options) || expr_has_call(rhs, options),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_has_call(cond, options)
                || expr_has_call(then_expr, options)
                || expr_has_call(else_expr, options)
        }
    }
}

fn lvalue_has_call(lhs: &PreHirLValue, options: &MlilPreviewOptions) -> bool {
    match lhs {
        PreHirLValue::Var(_) => false,
        PreHirLValue::Deref { ptr, .. } => expr_has_call(ptr, options),
        PreHirLValue::Index { base, index, .. } => {
            expr_has_call(base, options) || expr_has_call(index, options)
        }
        PreHirLValue::FieldAccess { base, .. } => expr_has_call(base, options),
    }
}

fn stmt_has_call(stmt: &PreHirStmt, options: &MlilPreviewOptions) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            lvalue_has_call(lhs, options) || expr_has_call(rhs, options)
        }
        PreHirStmt::Expr(e, _) => expr_has_call(e, options),
        PreHirStmt::VaStart { va_list, .. } => expr_has_call(va_list, options),
        PreHirStmt::Return(e, _) => e.as_ref().is_some_and(|e| expr_has_call(e, options)),
        PreHirStmt::Block(body) => body.iter().any(|s| stmt_has_call(s, options)),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_has_call(cond, options)
                || then_body.iter().any(|s| stmt_has_call(s, options))
                || else_body.iter().any(|s| stmt_has_call(s, options))
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            expr_has_call(expr, options)
                || cases
                    .iter()
                    .any(|c| c.body.iter().any(|s| stmt_has_call(s, options)))
                || default.iter().any(|s| stmt_has_call(s, options))
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            expr_has_call(cond, options) || body.iter().any(|s| stmt_has_call(s, options))
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref().is_some_and(|s| stmt_has_call(s, options))
                || cond.as_ref().is_some_and(|e| expr_has_call(e, options))
                || update.as_deref().is_some_and(|s| stmt_has_call(s, options))
                || body.iter().any(|s| stmt_has_call(s, options))
        }
        PreHirStmt::Label(_) | PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue => {
            false
        }
    }
}

fn term_has_call(term: &FlatTerm, options: &MlilPreviewOptions) -> bool {
    match term {
        FlatTerm::Jump { .. } => false,
        FlatTerm::Branch { cond, .. } => expr_has_call(cond, options),
        FlatTerm::Switch {
            selector,
            fallback_stmt,
            ..
        } => {
            expr_has_call(selector, options)
                || fallback_stmt
                    .as_ref()
                    .is_some_and(|s| stmt_has_call(s, options))
        }
        FlatTerm::Return { value, .. } => value.as_ref().is_some_and(|e| expr_has_call(e, options)),
        FlatTerm::Leave { stmt } => stmt_has_call(stmt, options),
        FlatTerm::Trap { stmt } => stmt.as_ref().is_some_and(|s| stmt_has_call(s, options)),
    }
}

fn expr_reads_memory(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Load { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::FieldAccess { .. }
        | PreHirExpr::AggregateCopy { .. } => true,
        PreHirExpr::Var(_)
        | PreHirExpr::Const(..)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_) => false,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. } => expr_reads_memory(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => expr_reads_memory(lhs) || expr_reads_memory(rhs),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_reads_memory(cond) || expr_reads_memory(then_expr) || expr_reads_memory(else_expr)
        }
        PreHirExpr::Call { args, .. } => args.iter().any(expr_reads_memory),
    }
}

fn expr_has_div_or_mod(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Div | PreHirBinaryOp::Mod,
            ..
        } => true,
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => expr_has_div_or_mod(lhs) || expr_has_div_or_mod(rhs),
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => expr_has_div_or_mod(expr),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_has_div_or_mod(cond)
                || expr_has_div_or_mod(then_expr)
                || expr_has_div_or_mod(else_expr)
        }
        PreHirExpr::Call { args, .. } => args.iter().any(expr_has_div_or_mod),
        PreHirExpr::Var(_)
        | PreHirExpr::Const(..)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_) => false,
    }
}

fn expr_mentions_var(expr: &PreHirExpr, target: &str) -> bool {
    match expr {
        PreHirExpr::Var(name) | PreHirExpr::AddressOfLocal(name) => name == target,
        PreHirExpr::Const(..) | PreHirExpr::AddressOfGlobal(_) => false,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => expr_mentions_var(expr, target),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => expr_mentions_var(lhs, target) || expr_mentions_var(rhs, target),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_mentions_var(cond, target)
                || expr_mentions_var(then_expr, target)
                || expr_mentions_var(else_expr, target)
        }
        PreHirExpr::Call { args, .. } => args.iter().any(|arg| expr_mentions_var(arg, target)),
    }
}

fn collect_expr_deps(expr: &PreHirExpr, out: &mut Vec<String>) {
    match expr {
        PreHirExpr::Var(name) | PreHirExpr::AddressOfLocal(name) => out.push(name.clone()),
        PreHirExpr::Const(..) | PreHirExpr::AddressOfGlobal(_) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => collect_expr_deps(expr, out),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            collect_expr_deps(lhs, out);
            collect_expr_deps(rhs, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_expr_deps(cond, out);
            collect_expr_deps(then_expr, out);
            collect_expr_deps(else_expr, out);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_expr_deps(arg, out);
            }
        }
    }
}

fn stmt_has_memory_or_call_effect(
    stmt: &PreHirStmt,
    exposed_or_stack: &HashSet<String>,
    options: &MlilPreviewOptions,
) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            !matches!(lhs, PreHirLValue::Var(name) if !exposed_or_stack.contains(name))
                || lvalue_has_call(lhs, options)
                || expr_has_call(rhs, options)
        }
        PreHirStmt::Expr(e, _) => expr_has_call(e, options),
        PreHirStmt::VaStart { .. } => true,
        PreHirStmt::Return(e, _) => e.as_ref().is_some_and(|e| expr_has_call(e, options)),
        PreHirStmt::Block(body) => body
            .iter()
            .any(|s| stmt_has_memory_or_call_effect(s, exposed_or_stack, options)),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_has_call(cond, options)
                || then_body
                    .iter()
                    .chain(else_body.iter())
                    .any(|s| stmt_has_memory_or_call_effect(s, exposed_or_stack, options))
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            expr_has_call(expr, options)
                || cases
                    .iter()
                    .flat_map(|c| c.body.iter())
                    .chain(default.iter())
                    .any(|s| stmt_has_memory_or_call_effect(s, exposed_or_stack, options))
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            expr_has_call(cond, options)
                || body
                    .iter()
                    .any(|s| stmt_has_memory_or_call_effect(s, exposed_or_stack, options))
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref()
                .is_some_and(|s| stmt_has_memory_or_call_effect(s, exposed_or_stack, options))
                || cond.as_ref().is_some_and(|e| expr_has_call(e, options))
                || update
                    .as_deref()
                    .is_some_and(|s| stmt_has_memory_or_call_effect(s, exposed_or_stack, options))
                || body
                    .iter()
                    .any(|s| stmt_has_memory_or_call_effect(s, exposed_or_stack, options))
        }
        PreHirStmt::Label(_) | PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue => {
            false
        }
    }
}

fn infer_expr_type(expr: &PreHirExpr, binding_types: &HashMap<String, NirType>) -> Option<NirType> {
    match expr {
        PreHirExpr::Var(name) => binding_types.get(name).cloned(),
        PreHirExpr::Const(_, ty)
        | PreHirExpr::Cast { ty, .. }
        | PreHirExpr::Unary { ty, .. }
        | PreHirExpr::Binary { ty, .. }
        | PreHirExpr::Select { ty, .. }
        | PreHirExpr::Call { ty, .. }
        | PreHirExpr::Load { ty, .. }
        | PreHirExpr::FieldAccess { ty, .. } => Some(ty.clone()),
        PreHirExpr::Index { elem_ty, .. } => Some(elem_ty.clone()),
        PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::PtrOffset { .. }
        | PreHirExpr::AggregateCopy { .. } => None,
    }
}

struct GlobalCounts {
    def_count: HashMap<String, usize>,
    def_block: HashMap<String, usize>,
    use_count: HashMap<String, usize>,
    use_loc: HashMap<String, (usize, Option<usize>)>,
    all_uses: HashMap<String, Vec<(usize, Option<usize>)>>,
    addressed: HashSet<String>,
}

impl GlobalCounts {
    fn new() -> Self {
        Self {
            def_count: HashMap::new(),
            def_block: HashMap::new(),
            use_count: HashMap::new(),
            use_loc: HashMap::new(),
            all_uses: HashMap::new(),
            addressed: HashSet::new(),
        }
    }

    fn record_def(&mut self, name: &str, block_idx: usize) {
        *self.def_count.entry(name.to_string()).or_insert(0) += 1;
        self.def_block.entry(name.to_string()).or_insert(block_idx);
    }

    fn record_use(&mut self, name: &str, block_idx: usize, stmt_idx: Option<usize>) {
        let entry = self.use_count.entry(name.to_string()).or_insert(0);
        *entry += 1;
        if *entry == 1 {
            self.use_loc.insert(name.to_string(), (block_idx, stmt_idx));
        }
        if *entry <= 3 {
            self.all_uses
                .entry(name.to_string())
                .or_default()
                .push((block_idx, stmt_idx));
        }
    }

    fn visit_expr(&mut self, expr: &PreHirExpr, block_idx: usize, stmt_idx: Option<usize>) {
        match expr {
            PreHirExpr::Var(name) => self.record_use(name, block_idx, stmt_idx),
            PreHirExpr::AddressOfLocal(name) => {
                self.addressed.insert(name.clone());
            }
            PreHirExpr::Const(..) | PreHirExpr::AddressOfGlobal(_) => {}
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. } => {
                self.visit_expr(expr, block_idx, stmt_idx)
            }
            PreHirExpr::Binary { lhs, rhs, .. }
            | PreHirExpr::Index {
                base: lhs,
                index: rhs,
                ..
            } => {
                self.visit_expr(lhs, block_idx, stmt_idx);
                self.visit_expr(rhs, block_idx, stmt_idx);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                self.visit_expr(cond, block_idx, stmt_idx);
                self.visit_expr(then_expr, block_idx, stmt_idx);
                self.visit_expr(else_expr, block_idx, stmt_idx);
            }
            PreHirExpr::Call { args, .. } => {
                for arg in args {
                    self.visit_expr(arg, block_idx, stmt_idx);
                }
            }
        }
    }

    fn visit_stmt(&mut self, stmt: &PreHirStmt, block_idx: usize, stmt_idx: Option<usize>) {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                match lhs {
                    PreHirLValue::Var(name) => self.record_def(name, block_idx),
                    PreHirLValue::Deref { ptr, .. } => self.visit_expr(ptr, block_idx, stmt_idx),
                    PreHirLValue::Index { base, index, .. } => {
                        self.visit_expr(base, block_idx, stmt_idx);
                        self.visit_expr(index, block_idx, stmt_idx);
                    }
                    PreHirLValue::FieldAccess { base, .. } => {
                        self.visit_expr(base, block_idx, stmt_idx)
                    }
                }
                self.visit_expr(rhs, block_idx, stmt_idx);
            }
            PreHirStmt::Expr(expr, _) => self.visit_expr(expr, block_idx, stmt_idx),
            PreHirStmt::VaStart { va_list, .. } => self.visit_expr(va_list, block_idx, stmt_idx),
            PreHirStmt::Return(expr, _) => {
                if let Some(expr) = expr {
                    self.visit_expr(expr, block_idx, stmt_idx);
                }
            }
            PreHirStmt::Block(body) => {
                for s in body.iter() {
                    self.visit_stmt(s, block_idx, stmt_idx);
                }
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.visit_expr(cond, block_idx, stmt_idx);
                for s in then_body.iter().chain(else_body.iter()) {
                    self.visit_stmt(s, block_idx, stmt_idx);
                }
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                self.visit_expr(expr, block_idx, stmt_idx);
                for s in cases
                    .iter()
                    .flat_map(|c| c.body.iter())
                    .chain(default.iter())
                {
                    self.visit_stmt(s, block_idx, stmt_idx);
                }
            }
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
                self.visit_expr(cond, block_idx, stmt_idx);
                for s in body.iter() {
                    self.visit_stmt(s, block_idx, stmt_idx);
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
                    self.visit_stmt(init, block_idx, stmt_idx);
                }
                if let Some(cond) = cond {
                    self.visit_expr(cond, block_idx, stmt_idx);
                }
                if let Some(update) = update {
                    self.visit_stmt(update, block_idx, stmt_idx);
                }
                for s in body.iter() {
                    self.visit_stmt(s, block_idx, stmt_idx);
                }
            }
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }

    fn visit_term(&mut self, term: &FlatTerm, block_idx: usize) {
        match term {
            FlatTerm::Jump { .. } => {}
            FlatTerm::Branch { cond, .. } => self.visit_expr(cond, block_idx, None),
            FlatTerm::Switch {
                selector,
                fallback_stmt,
                ..
            } => {
                self.visit_expr(selector, block_idx, None);
                if let Some(stmt) = fallback_stmt {
                    self.visit_stmt(stmt, block_idx, None);
                }
            }
            FlatTerm::Return { value, .. } => {
                if let Some(expr) = value {
                    self.visit_expr(expr, block_idx, None);
                }
            }
            FlatTerm::Leave { stmt } => self.visit_stmt(stmt, block_idx, None),
            FlatTerm::Trap { stmt } => {
                if let Some(stmt) = stmt {
                    self.visit_stmt(stmt, block_idx, None);
                }
            }
        }
    }
}

fn can_substitute_in_expr(
    expr: &PreHirExpr,
    target: &str,
    may_trap: bool,
    in_conditional: bool,
) -> bool {
    match expr {
        PreHirExpr::Var(name) if name == target => !(may_trap && in_conditional),
        PreHirExpr::Var(_)
        | PreHirExpr::Const(..)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_) => true,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => {
            can_substitute_in_expr(expr, target, may_trap, in_conditional)
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd | PreHirBinaryOp::LogicalOr,
            lhs,
            rhs,
            ..
        } => {
            can_substitute_in_expr(lhs, target, may_trap, in_conditional)
                && can_substitute_in_expr(rhs, target, may_trap, true)
        }
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            can_substitute_in_expr(lhs, target, may_trap, in_conditional)
                && can_substitute_in_expr(rhs, target, may_trap, in_conditional)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            can_substitute_in_expr(cond, target, may_trap, in_conditional)
                && can_substitute_in_expr(then_expr, target, may_trap, true)
                && can_substitute_in_expr(else_expr, target, may_trap, true)
        }
        PreHirExpr::Call { args, .. } => args
            .iter()
            .all(|arg| can_substitute_in_expr(arg, target, may_trap, in_conditional)),
    }
}

fn can_substitute_in_stmt(
    stmt: &PreHirStmt,
    target: &str,
    may_trap: bool,
    in_conditional: bool,
) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            let lhs_ok = match lhs {
                PreHirLValue::Var(_) => true,
                PreHirLValue::Deref { ptr, .. } => {
                    can_substitute_in_expr(ptr, target, may_trap, in_conditional)
                }
                PreHirLValue::Index { base, index, .. } => {
                    can_substitute_in_expr(base, target, may_trap, in_conditional)
                        && can_substitute_in_expr(index, target, may_trap, in_conditional)
                }
                PreHirLValue::FieldAccess { base, .. } => {
                    can_substitute_in_expr(base, target, may_trap, in_conditional)
                }
            };
            lhs_ok && can_substitute_in_expr(rhs, target, may_trap, in_conditional)
        }
        PreHirStmt::Expr(expr, _) => can_substitute_in_expr(expr, target, may_trap, in_conditional),
        PreHirStmt::VaStart { va_list, .. } => {
            can_substitute_in_expr(va_list, target, may_trap, in_conditional)
        }
        PreHirStmt::Return(expr, _) => expr
            .as_ref()
            .is_none_or(|e| can_substitute_in_expr(e, target, may_trap, in_conditional)),
        PreHirStmt::Block(body) => body
            .iter()
            .all(|s| can_substitute_in_stmt(s, target, may_trap, in_conditional)),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            can_substitute_in_expr(cond, target, may_trap, in_conditional)
                && then_body
                    .iter()
                    .chain(else_body.iter())
                    .all(|s| can_substitute_in_stmt(s, target, may_trap, true))
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            can_substitute_in_expr(expr, target, may_trap, in_conditional)
                && cases
                    .iter()
                    .flat_map(|c| c.body.iter())
                    .chain(default.iter())
                    .all(|s| can_substitute_in_stmt(s, target, may_trap, true))
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            can_substitute_in_expr(cond, target, may_trap, true)
                && body
                    .iter()
                    .all(|s| can_substitute_in_stmt(s, target, may_trap, true))
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref()
                .is_none_or(|s| can_substitute_in_stmt(s, target, may_trap, in_conditional))
                && cond
                    .as_ref()
                    .is_none_or(|e| can_substitute_in_expr(e, target, may_trap, true))
                && update
                    .as_deref()
                    .is_none_or(|s| can_substitute_in_stmt(s, target, may_trap, true))
                && body
                    .iter()
                    .all(|s| can_substitute_in_stmt(s, target, may_trap, true))
        }
        PreHirStmt::Label(_) | PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue => {
            true
        }
    }
}

fn can_substitute_in_term(term: &FlatTerm, target: &str, may_trap: bool) -> bool {
    match term {
        FlatTerm::Jump { .. } => true,
        FlatTerm::Branch { cond, .. } => can_substitute_in_expr(cond, target, may_trap, false),
        FlatTerm::Switch {
            selector,
            fallback_stmt,
            ..
        } => {
            can_substitute_in_expr(selector, target, may_trap, false)
                && fallback_stmt
                    .as_ref()
                    .is_none_or(|s| can_substitute_in_stmt(s, target, may_trap, true))
        }
        FlatTerm::Return { value, .. } => value
            .as_ref()
            .is_none_or(|e| can_substitute_in_expr(e, target, may_trap, false)),
        FlatTerm::Leave { stmt } => can_substitute_in_stmt(stmt, target, may_trap, false),
        FlatTerm::Trap { stmt } => stmt
            .as_ref()
            .is_none_or(|s| can_substitute_in_stmt(s, target, may_trap, false)),
    }
}

fn replace_in_expr(
    expr: &mut PreHirExpr,
    target: &str,
    replacement: &mut Option<PreHirExpr>,
) -> usize {
    if replacement.is_none() {
        return 0;
    }
    match expr {
        PreHirExpr::Var(name) if name == target => {
            if let Some(val) = replacement.take() {
                *expr = val;
                1
            } else {
                0
            }
        }
        PreHirExpr::Var(_)
        | PreHirExpr::Const(..)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_) => 0,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => replace_in_expr(expr, target, replacement),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            let mut count = replace_in_expr(lhs, target, replacement);
            count += replace_in_expr(rhs, target, replacement);
            count
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            let mut count = replace_in_expr(cond, target, replacement);
            count += replace_in_expr(then_expr, target, replacement);
            count += replace_in_expr(else_expr, target, replacement);
            count
        }
        PreHirExpr::Call { args, .. } => {
            let mut count = 0;
            for arg in args {
                count += replace_in_expr(arg, target, replacement);
            }
            count
        }
    }
}

fn replace_in_stmt(
    stmt: &mut PreHirStmt,
    target: &str,
    replacement: &mut Option<PreHirExpr>,
) -> usize {
    if replacement.is_none() {
        return 0;
    }
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            let mut count = match lhs {
                PreHirLValue::Var(_) => 0,
                PreHirLValue::Deref { ptr, .. } => replace_in_expr(ptr, target, replacement),
                PreHirLValue::Index { base, index, .. } => {
                    replace_in_expr(base, target, replacement)
                        + replace_in_expr(index, target, replacement)
                }
                PreHirLValue::FieldAccess { base, .. } => {
                    replace_in_expr(base, target, replacement)
                }
            };
            count += replace_in_expr(rhs, target, replacement);
            count
        }
        PreHirStmt::Expr(expr, _) => replace_in_expr(expr, target, replacement),
        PreHirStmt::VaStart { va_list, .. } => replace_in_expr(va_list, target, replacement),
        PreHirStmt::Return(expr, _) => expr
            .as_mut()
            .map_or(0, |e| replace_in_expr(e, target, replacement)),
        PreHirStmt::Block(body) => std::rc::Rc::make_mut(body)
            .iter_mut()
            .map(|s| replace_in_stmt(s, target, replacement))
            .sum(),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            let mut count = replace_in_expr(cond, target, replacement);
            if replacement.is_some() {
                for s in std::rc::Rc::make_mut(then_body).iter_mut() {
                    count += replace_in_stmt(s, target, replacement);
                    if replacement.is_none() {
                        break;
                    }
                }
            }
            if replacement.is_some() {
                for s in std::rc::Rc::make_mut(else_body).iter_mut() {
                    count += replace_in_stmt(s, target, replacement);
                    if replacement.is_none() {
                        break;
                    }
                }
            }
            count
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            let mut count = replace_in_expr(expr, target, replacement);
            if replacement.is_some() {
                for c in cases.iter_mut() {
                    for s in std::rc::Rc::make_mut(&mut c.body).iter_mut() {
                        count += replace_in_stmt(s, target, replacement);
                        if replacement.is_none() {
                            break;
                        }
                    }
                    if replacement.is_none() {
                        break;
                    }
                }
            }
            if replacement.is_some() {
                for s in std::rc::Rc::make_mut(default).iter_mut() {
                    count += replace_in_stmt(s, target, replacement);
                    if replacement.is_none() {
                        break;
                    }
                }
            }
            count
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            let mut count = replace_in_expr(cond, target, replacement);
            if replacement.is_some() {
                for s in std::rc::Rc::make_mut(body).iter_mut() {
                    count += replace_in_stmt(s, target, replacement);
                    if replacement.is_none() {
                        break;
                    }
                }
            }
            count
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            let mut count = init
                .as_deref_mut()
                .map_or(0, |s| replace_in_stmt(s, target, replacement));
            count += cond
                .as_mut()
                .map_or(0, |e| replace_in_expr(e, target, replacement));
            count += update
                .as_deref_mut()
                .map_or(0, |s| replace_in_stmt(s, target, replacement));
            if replacement.is_some() {
                for s in std::rc::Rc::make_mut(body).iter_mut() {
                    count += replace_in_stmt(s, target, replacement);
                    if replacement.is_none() {
                        break;
                    }
                }
            }
            count
        }
        PreHirStmt::Label(_) | PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue => 0,
    }
}

fn replace_in_term(
    term: &mut FlatTerm,
    target: &str,
    replacement: &mut Option<PreHirExpr>,
) -> usize {
    match term {
        FlatTerm::Jump { .. } => 0,
        FlatTerm::Branch { cond, .. } => replace_in_expr(cond, target, replacement),
        FlatTerm::Switch {
            selector,
            fallback_stmt,
            ..
        } => {
            replace_in_expr(selector, target, replacement)
                + fallback_stmt
                    .as_mut()
                    .map_or(0, |s| replace_in_stmt(s, target, replacement))
        }
        FlatTerm::Return { value, .. } => value
            .as_mut()
            .map_or(0, |e| replace_in_expr(e, target, replacement)),
        FlatTerm::Leave { stmt } => replace_in_stmt(stmt, target, replacement),
        FlatTerm::Trap { stmt } => stmt
            .as_mut()
            .map_or(0, |s| replace_in_stmt(s, target, replacement)),
    }
}

fn collect_referenced_vars_expr(expr: &PreHirExpr, out: &mut BTreeSet<String>) {
    match expr {
        PreHirExpr::Var(name) | PreHirExpr::AddressOfLocal(name) => {
            out.insert(name.clone());
        }
        PreHirExpr::Const(..) | PreHirExpr::AddressOfGlobal(_) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => collect_referenced_vars_expr(expr, out),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            collect_referenced_vars_expr(lhs, out);
            collect_referenced_vars_expr(rhs, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_referenced_vars_expr(cond, out);
            collect_referenced_vars_expr(then_expr, out);
            collect_referenced_vars_expr(else_expr, out);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_referenced_vars_expr(arg, out);
            }
        }
    }
}

fn collect_referenced_vars_stmt(stmt: &PreHirStmt, out: &mut BTreeSet<String>) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            match lhs {
                PreHirLValue::Var(name) => {
                    out.insert(name.clone());
                }
                PreHirLValue::Deref { ptr, .. } => collect_referenced_vars_expr(ptr, out),
                PreHirLValue::Index { base, index, .. } => {
                    collect_referenced_vars_expr(base, out);
                    collect_referenced_vars_expr(index, out);
                }
                PreHirLValue::FieldAccess { base, .. } => collect_referenced_vars_expr(base, out),
            }
            collect_referenced_vars_expr(rhs, out);
        }
        PreHirStmt::Expr(expr, _) => collect_referenced_vars_expr(expr, out),
        PreHirStmt::VaStart { va_list, .. } => collect_referenced_vars_expr(va_list, out),
        PreHirStmt::Return(expr, _) => {
            if let Some(expr) = expr {
                collect_referenced_vars_expr(expr, out);
            }
        }
        PreHirStmt::Block(body) => {
            for s in body.iter() {
                collect_referenced_vars_stmt(s, out);
            }
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            collect_referenced_vars_expr(cond, out);
            for s in then_body.iter().chain(else_body.iter()) {
                collect_referenced_vars_stmt(s, out);
            }
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            collect_referenced_vars_expr(expr, out);
            for s in cases
                .iter()
                .flat_map(|c| c.body.iter())
                .chain(default.iter())
            {
                collect_referenced_vars_stmt(s, out);
            }
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            collect_referenced_vars_expr(cond, out);
            for s in body.iter() {
                collect_referenced_vars_stmt(s, out);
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
                collect_referenced_vars_stmt(init, out);
            }
            if let Some(cond) = cond {
                collect_referenced_vars_expr(cond, out);
            }
            if let Some(update) = update {
                collect_referenced_vars_stmt(update, out);
            }
            for s in body.iter() {
                collect_referenced_vars_stmt(s, out);
            }
        }
        PreHirStmt::Label(_) | PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue => {}
    }
}

fn collect_referenced_vars_term(term: &FlatTerm, out: &mut BTreeSet<String>) {
    match term {
        FlatTerm::Jump { .. } => {}
        FlatTerm::Branch { cond, .. } => collect_referenced_vars_expr(cond, out),
        FlatTerm::Switch {
            selector,
            fallback_stmt,
            ..
        } => {
            collect_referenced_vars_expr(selector, out);
            if let Some(stmt) = fallback_stmt {
                collect_referenced_vars_stmt(stmt, out);
            }
        }
        FlatTerm::Return { value, .. } => {
            if let Some(expr) = value {
                collect_referenced_vars_expr(expr, out);
            }
        }
        FlatTerm::Leave { stmt } => collect_referenced_vars_stmt(stmt, out),
        FlatTerm::Trap { stmt } => {
            if let Some(stmt) = stmt {
                collect_referenced_vars_stmt(stmt, out);
            }
        }
    }
}

fn block_successors(term: &FlatTerm, block_count: usize) -> Vec<usize> {
    let mut succs = Vec::new();
    match term {
        FlatTerm::Jump { target } => {
            if (target.0 as usize) < block_count {
                succs.push(target.0 as usize);
            }
        }
        FlatTerm::Branch {
            then_target,
            else_target,
            ..
        } => {
            if (then_target.0 as usize) < block_count {
                succs.push(then_target.0 as usize);
            }
            if (else_target.0 as usize) < block_count && else_target != then_target {
                succs.push(else_target.0 as usize);
            }
        }
        FlatTerm::Switch { cases, default, .. } => {
            for case in cases {
                let t = case.target.0 as usize;
                if t < block_count && !succs.contains(&t) {
                    succs.push(t);
                }
            }
            if let Some(d) = default {
                let t = d.0 as usize;
                if t < block_count && !succs.contains(&t) {
                    succs.push(t);
                }
            }
        }
        FlatTerm::Return { .. } | FlatTerm::Leave { .. } | FlatTerm::Trap { .. } => {}
    }
    succs
}

fn compute_dominators(blocks: &[FlatBlock]) -> (Vec<Vec<usize>>, Vec<BTreeSet<usize>>) {
    let n = blocks.len();
    let mut succs = vec![Vec::new(); n];
    let mut preds = vec![Vec::new(); n];
    for (i, block) in blocks.iter().enumerate() {
        succs[i] = block_successors(&block.term, n);
        for &s in &succs[i] {
            preds[s].push(i);
        }
    }
    let all: BTreeSet<usize> = (0..n).collect();
    let mut dom = vec![all; n];
    if n > 0 {
        dom[0] = BTreeSet::from([0]);
    }
    let mut changed = true;
    while changed {
        changed = false;
        for b in 1..n {
            if preds[b].is_empty() {
                continue;
            }
            let mut next = dom[preds[b][0]].clone();
            for &p in &preds[b][1..] {
                next.retain(|node| dom[p].contains(node));
            }
            next.insert(b);
            if next != dom[b] {
                dom[b] = next;
                changed = true;
            }
        }
    }
    (succs, dom)
}

fn can_reach_without_target(
    succs: &[Vec<usize>],
    start: usize,
    stop: usize,
    target_def: usize,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut stack = vec![start];
    while let Some(cur) = stack.pop() {
        if cur == stop || !visited.insert(cur) {
            continue;
        }
        if cur == target_def {
            return true;
        }
        for &s in &succs[cur] {
            if s != stop {
                stack.push(s);
            }
        }
    }
    false
}

fn is_zero_const_expr(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Const(0, _) => true,
        PreHirExpr::Cast {
            ty: NirType::Bool | NirType::Int { .. },
            expr: inner,
        } => is_zero_const_expr(inner),
        _ => false,
    }
}

fn is_var_or_flag_cast(expr: &PreHirExpr, target: &str) -> bool {
    match expr {
        PreHirExpr::Var(name) => name == target,
        PreHirExpr::Cast {
            ty: NirType::Bool | NirType::Int { .. },
            expr: inner,
        } => is_var_or_flag_cast(inner, target),
        _ => false,
    }
}

fn expr_uses_only_zero_or_sign_compare(
    expr: &PreHirExpr,
    target: &str,
    in_truth_context: bool,
) -> bool {
    match expr {
        PreHirExpr::Var(name) => name != target || in_truth_context,
        PreHirExpr::Const(..) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) => {
            true
        }
        PreHirExpr::Cast {
            ty: NirType::Bool | NirType::Int { .. },
            expr: inner,
        } => {
            if in_truth_context && is_var_or_flag_cast(inner, target) {
                true
            } else {
                expr_uses_only_zero_or_sign_compare(inner, target, false)
            }
        }
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. } => {
            expr_uses_only_zero_or_sign_compare(inner, target, false)
        }
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: inner,
            ..
        } => {
            if is_var_or_flag_cast(inner, target) {
                true
            } else {
                expr_uses_only_zero_or_sign_compare(inner, target, true)
            }
        }
        PreHirExpr::Unary { expr: inner, .. } => {
            expr_uses_only_zero_or_sign_compare(inner, target, false)
        }
        PreHirExpr::Binary {
            op:
                PreHirBinaryOp::Eq
                | PreHirBinaryOp::Ne
                | PreHirBinaryOp::SLt
                | PreHirBinaryOp::SLe
                | PreHirBinaryOp::SGt
                | PreHirBinaryOp::SGe,
            lhs,
            rhs,
            ..
        } => {
            let lhs_ok = (is_zero_const_expr(rhs) && is_var_or_flag_cast(lhs, target))
                || expr_uses_only_zero_or_sign_compare(lhs, target, false);
            let rhs_ok = (is_zero_const_expr(lhs) && is_var_or_flag_cast(rhs, target))
                || expr_uses_only_zero_or_sign_compare(rhs, target, false);
            lhs_ok && rhs_ok
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd | PreHirBinaryOp::LogicalOr,
            lhs,
            rhs,
            ..
        } => {
            expr_uses_only_zero_or_sign_compare(lhs, target, true)
                && expr_uses_only_zero_or_sign_compare(rhs, target, true)
        }
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            expr_uses_only_zero_or_sign_compare(lhs, target, false)
                && expr_uses_only_zero_or_sign_compare(rhs, target, false)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_uses_only_zero_or_sign_compare(cond, target, true)
                && expr_uses_only_zero_or_sign_compare(then_expr, target, false)
                && expr_uses_only_zero_or_sign_compare(else_expr, target, false)
        }
        PreHirExpr::Call { args, .. } => args
            .iter()
            .all(|arg| expr_uses_only_zero_or_sign_compare(arg, target, false)),
    }
}

fn stmt_uses_only_zero_or_sign_compare(stmt: &PreHirStmt, target: &str) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            let lhs_ok = match lhs {
                PreHirLValue::Var(_) => true,
                PreHirLValue::Deref { ptr, .. } | PreHirLValue::FieldAccess { base: ptr, .. } => {
                    expr_uses_only_zero_or_sign_compare(ptr, target, false)
                }
                PreHirLValue::Index { base, index, .. } => {
                    expr_uses_only_zero_or_sign_compare(base, target, false)
                        && expr_uses_only_zero_or_sign_compare(index, target, false)
                }
            };
            lhs_ok && expr_uses_only_zero_or_sign_compare(rhs, target, false)
        }
        PreHirStmt::Expr(expr, _) => expr_uses_only_zero_or_sign_compare(expr, target, false),
        PreHirStmt::VaStart { va_list, .. } => {
            expr_uses_only_zero_or_sign_compare(va_list, target, false)
        }
        PreHirStmt::Return(expr, _) => expr
            .as_ref()
            .is_none_or(|e| expr_uses_only_zero_or_sign_compare(e, target, false)),
        _ => false,
    }
}

fn term_uses_only_zero_or_sign_compare(term: &FlatTerm, target: &str) -> bool {
    match term {
        FlatTerm::Branch { cond, .. } => expr_uses_only_zero_or_sign_compare(cond, target, true),
        FlatTerm::Return { value, .. } => value
            .as_ref()
            .is_none_or(|e| expr_uses_only_zero_or_sign_compare(e, target, false)),
        _ => false,
    }
}

/// Fold single-definition, single-use temporaries within each basic block across
/// effect-free spans (plus pure single-use cross-block `Bool` temps and cheap
/// 2-use same-block `Sub` temps feeding only zero/sign comparisons), preserving
/// narrow-width casts and blocking unsafe folds, then prune dead temporary
/// bindings and compact `BindingId`s densely.
pub(super) fn fold_single_use_temps(
    tables: &mut V2Tables,
    blocks: &mut [FlatBlock],
    options: &MlilPreviewOptions,
) {
    let (succs, dom) = compute_dominators(blocks);
    let mut counts = GlobalCounts::new();
    for (block_idx, block) in blocks.iter().enumerate() {
        for (stmt_idx, stmt) in block.stmts.iter().enumerate() {
            counts.visit_stmt(stmt, block_idx, Some(stmt_idx));
        }
        counts.visit_term(&block.term, block_idx);
    }

    let param_set: BTreeSet<BindingId> = tables.param_ids.iter().copied().collect();
    let mut eligible_temps = HashSet::new();
    let mut exposed_or_stack = HashSet::new();
    let mut binding_types = HashMap::new();
    for binding in &tables.bindings {
        binding_types.insert(binding.name.clone(), binding.ty.clone());
        let is_stack = matches!(
            tables
                .storages
                .get(binding.storage.0 as usize)
                .map(|s| &s.storage),
            Some(FlatStorage::Stack { .. })
        );
        let is_addressed = counts.addressed.contains(&binding.name);
        if is_stack || is_addressed {
            exposed_or_stack.insert(binding.name.clone());
        } else if !param_set.contains(&binding.id) && binding.origin == Some(NirBindingOrigin::Temp)
        {
            eligible_temps.insert(binding.name.clone());
        }
    }

    let mut deps = Vec::new();

    for (block_idx, block) in blocks.iter_mut().enumerate() {
        let stmt_len = block.stmts.len();
        if stmt_len == 0 {
            continue;
        }
        let mut mem_barrier_prefix = Vec::with_capacity(stmt_len + 1);
        mem_barrier_prefix.push(0usize);
        let mut var_write_positions: HashMap<String, Vec<usize>> = HashMap::new();
        for (stmt_idx, stmt) in block.stmts.iter().enumerate() {
            let eff = usize::from(stmt_has_memory_or_call_effect(
                stmt,
                &exposed_or_stack,
                options,
            ));
            mem_barrier_prefix.push(mem_barrier_prefix[stmt_idx] + eff);
            if let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } = stmt
            {
                var_write_positions
                    .entry(name.clone())
                    .or_default()
                    .push(stmt_idx);
            }
        }

        let mut tombstone = vec![false; stmt_len];
        for i in 0..stmt_len {
            let (name, rhs) = match &block.stmts[i] {
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    rhs,
                    ..
                } if eligible_temps.contains(name) && counts.def_count.get(name) == Some(&1) => {
                    (name.clone(), rhs)
                }
                _ => continue,
            };

            let uses = counts.use_count.get(&name).copied().unwrap_or(0);
            if uses == 0 {
                if !expr_has_call(rhs, options)
                    && !expr_reads_memory(rhs)
                    && !expr_has_div_or_mod(rhs)
                {
                    tombstone[i] = true;
                }
                continue;
            }
            if uses == 2 {
                if matches!(
                    rhs,
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Sub,
                        ..
                    }
                ) && !expr_has_call(rhs, options)
                    && !expr_reads_memory(rhs)
                    && !expr_has_div_or_mod(rhs)
                    && !expr_mentions_var(rhs, &name)
                    && expr_node_count(rhs) <= 5
                    && let Some(use_locs) = counts.all_uses.get(&name)
                    && use_locs.len() == 2
                    && use_locs
                        .iter()
                        .all(|&(ub, us)| ub == block_idx && us.unwrap_or(stmt_len) > i)
                {
                    let mut unique_targets: Vec<Option<usize>> = Vec::new();
                    for &(_, us) in use_locs {
                        if !unique_targets.contains(&us) {
                            unique_targets.push(us);
                        }
                    }
                    let max_target_idx = unique_targets
                        .iter()
                        .map(|t| t.unwrap_or(stmt_len))
                        .max()
                        .unwrap_or(i);
                    deps.clear();
                    collect_expr_deps(rhs, &mut deps);
                    let dep_clobbered = deps.iter().any(|dep| {
                        var_write_positions.get(dep).is_some_and(|positions| {
                            let lo = positions.partition_point(|&p| p <= i);
                            let hi = positions.partition_point(|&p| p < max_target_idx);
                            lo < hi
                        })
                    });
                    let binding_ty = binding_types.get(&name);
                    let rhs_ty = infer_expr_type(rhs, &binding_types);
                    let float_ok = matches!(binding_ty, Some(NirType::Float { .. }))
                        == matches!(rhs_ty, Some(NirType::Float { .. }));
                    let sites_ok = !dep_clobbered
                        && float_ok
                        && unique_targets.iter().all(|&target_stmt| match target_stmt {
                            Some(j) => {
                                stmt_uses_only_zero_or_sign_compare(&block.stmts[j], &name)
                                    && can_substitute_in_stmt(&block.stmts[j], &name, false, false)
                            }
                            None => {
                                term_uses_only_zero_or_sign_compare(&block.term, &name)
                                    && can_substitute_in_term(&block.term, &name, false)
                            }
                        });
                    if sites_ok {
                        let replacement = if let Some(bty) = binding_ty
                            && !matches!(bty, NirType::Unknown)
                            && rhs_ty.as_ref() != Some(bty)
                        {
                            PreHirExpr::Cast {
                                ty: bty.clone(),
                                expr: Box::new(rhs.clone()),
                            }
                        } else {
                            rhs.clone()
                        };
                        let mut total_replaced = 0usize;
                        for &target_stmt in &unique_targets {
                            loop {
                                let mut slot = Some(replacement.clone());
                                let r = match target_stmt {
                                    Some(j) => {
                                        replace_in_stmt(&mut block.stmts[j], &name, &mut slot)
                                    }
                                    None => replace_in_term(&mut block.term, &name, &mut slot),
                                };
                                if r == 0 {
                                    break;
                                }
                                total_replaced += r;
                            }
                        }
                        if total_replaced == 2 {
                            tombstone[i] = true;
                        }
                    }
                }
                continue;
            }
            if uses != 1 {
                continue;
            }

            let Some(&(use_block, target_stmt)) = counts.use_loc.get(&name) else {
                continue;
            };
            if use_block != block_idx {
                continue;
            }
            let target_idx = target_stmt.unwrap_or(stmt_len);
            if target_idx <= i {
                continue;
            }
            if expr_has_call(rhs, options)
                || expr_mentions_var(rhs, &name)
                || expr_node_count(rhs) > MAX_FOLDED_EXPR_NODES
            {
                continue;
            }

            // Never cross an Int <-> Float boundary (C casts convert numerically,
            // not bitwise), and preserve narrow target widths when rhs differs.
            let binding_ty = binding_types.get(&name);
            let rhs_ty = infer_expr_type(rhs, &binding_types);
            if matches!(binding_ty, Some(NirType::Float { .. }))
                != matches!(rhs_ty, Some(NirType::Float { .. }))
            {
                continue;
            }
            let replacement = if let Some(bty) = binding_ty
                && !matches!(bty, NirType::Unknown)
                && !matches!(
                    rhs,
                    PreHirExpr::AddressOfLocal(_) | PreHirExpr::AddressOfGlobal(_)
                )
                && rhs_ty.as_ref() != Some(bty)
            {
                PreHirExpr::Cast {
                    ty: bty.clone(),
                    expr: Box::new(rhs.clone()),
                }
            } else {
                rhs.clone()
            };

            deps.clear();
            collect_expr_deps(rhs, &mut deps);
            let dep_clobbered = deps.iter().any(|dep| {
                var_write_positions.get(dep).is_some_and(|positions| {
                    let lo = positions.partition_point(|&p| p <= i);
                    let hi = positions.partition_point(|&p| p < target_idx);
                    lo < hi
                }) || (exposed_or_stack.contains(dep)
                    && mem_barrier_prefix[target_idx] != mem_barrier_prefix[i + 1])
            });
            if dep_clobbered {
                continue;
            }

            let reads_mem = expr_reads_memory(rhs);
            let may_trap = reads_mem || expr_has_div_or_mod(rhs);
            if may_trap && mem_barrier_prefix[target_idx] != mem_barrier_prefix[i + 1] {
                continue;
            }

            let can_sub = match target_stmt {
                Some(j) => {
                    !(may_trap && stmt_has_call(&block.stmts[j], options))
                        && can_substitute_in_stmt(&block.stmts[j], &name, may_trap, false)
                }
                None => {
                    !(may_trap && term_has_call(&block.term, options))
                        && can_substitute_in_term(&block.term, &name, may_trap)
                }
            };
            if !can_sub {
                continue;
            }

            let mut slot = Some(replacement);
            let replaced = match target_stmt {
                Some(j) => replace_in_stmt(&mut block.stmts[j], &name, &mut slot),
                None => replace_in_term(&mut block.term, &name, &mut slot),
            };
            debug_assert_eq!(replaced, 1);
            if replaced == 1 {
                tombstone[i] = true;
            }
        }

        if tombstone.iter().any(|&drop| drop) {
            let mut idx = 0usize;
            block.stmts.retain(|_| {
                let keep = !tombstone[idx];
                idx += 1;
                keep
            });
        }
    }

    // Second pass with fresh statement indices: fold pure single-use cross-block
    // `Bool` temps when their defining block dominates the use block and none of
    // their dependencies can be overwritten on any intervening path.
    let mut cb_counts = GlobalCounts::new();
    for (block_idx, block) in blocks.iter().enumerate() {
        for (stmt_idx, stmt) in block.stmts.iter().enumerate() {
            cb_counts.visit_stmt(stmt, block_idx, Some(stmt_idx));
        }
        cb_counts.visit_term(&block.term, block_idx);
    }
    let mut cross_block_pending: Vec<(usize, String, usize, Option<usize>, PreHirExpr)> =
        Vec::new();
    for (block_idx, block) in blocks.iter().enumerate() {
        let mut local_writes: HashMap<String, Vec<usize>> = HashMap::new();
        for (stmt_idx, stmt) in block.stmts.iter().enumerate() {
            if let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } = stmt
            {
                local_writes.entry(name.clone()).or_default().push(stmt_idx);
            }
        }
        for (i, stmt) in block.stmts.iter().enumerate() {
            let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } = stmt
            else {
                continue;
            };
            if !eligible_temps.contains(name)
                || cb_counts.def_count.get(name) != Some(&1)
                || cb_counts.use_count.get(name) != Some(&1)
                || binding_types.get(name) != Some(&NirType::Bool)
            {
                continue;
            }
            let Some(&(use_block, target_stmt)) = cb_counts.use_loc.get(name) else {
                continue;
            };
            if use_block == block_idx
                || expr_has_call(rhs, options)
                || expr_reads_memory(rhs)
                || expr_has_div_or_mod(rhs)
                || expr_mentions_var(rhs, name)
                || expr_node_count(rhs) > 8
                || !dom.get(use_block).is_some_and(|d| d.contains(&block_idx))
            {
                continue;
            }
            deps.clear();
            collect_expr_deps(rhs, &mut deps);
            let dep_safe = deps.iter().all(|dep| {
                let dcount = cb_counts.def_count.get(dep).copied().unwrap_or(0);
                if exposed_or_stack.contains(dep) || dcount > 1 {
                    return false;
                }
                let local_clobbered = local_writes
                    .get(dep)
                    .is_some_and(|pos| pos.partition_point(|&p| p <= i) < pos.len());
                if local_clobbered {
                    return false;
                }
                if dcount == 1
                    && let Some(&dep_b) = cb_counts.def_block.get(dep)
                    && succs[block_idx]
                        .iter()
                        .any(|&s| can_reach_without_target(&succs, s, use_block, dep_b))
                {
                    return false;
                }
                true
            });
            if !dep_safe {
                continue;
            }
            let rhs_ty = infer_expr_type(rhs, &binding_types);
            let replacement = if rhs_ty.as_ref() != Some(&NirType::Bool) {
                PreHirExpr::Cast {
                    ty: NirType::Bool,
                    expr: Box::new(rhs.clone()),
                }
            } else {
                rhs.clone()
            };
            cross_block_pending.push((
                block_idx,
                name.clone(),
                use_block,
                target_stmt,
                replacement,
            ));
        }
    }
    let pending_names: HashSet<String> = cross_block_pending
        .iter()
        .map(|(_, name, ..)| name.clone())
        .collect();
    let mut cross_block_drop_names: HashMap<usize, HashSet<String>> = HashMap::new();
    for (def_block, name, use_block, target_stmt, replacement) in cross_block_pending {
        if let Some(j) = target_stmt
            && matches!(
                &blocks[use_block].stmts[j],
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(lhs_name),
                    ..
                } if pending_names.contains(lhs_name)
            )
        {
            continue;
        }
        let can_sub = match target_stmt {
            Some(j) => can_substitute_in_stmt(&blocks[use_block].stmts[j], &name, false, false),
            None => can_substitute_in_term(&blocks[use_block].term, &name, false),
        };
        if !can_sub {
            continue;
        }
        let mut slot = Some(replacement);
        let replaced = match target_stmt {
            Some(j) => replace_in_stmt(&mut blocks[use_block].stmts[j], &name, &mut slot),
            None => replace_in_term(&mut blocks[use_block].term, &name, &mut slot),
        };
        if replaced == 1 {
            cross_block_drop_names
                .entry(def_block)
                .or_default()
                .insert(name);
        }
    }
    for (def_block, drop_names) in cross_block_drop_names {
        blocks[def_block].stmts.retain(|stmt| {
            !matches!(
                stmt,
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    ..
                } if drop_names.contains(name)
            )
        });
    }

    let mut referenced = BTreeSet::new();
    for block in blocks.iter() {
        for stmt in &block.stmts {
            collect_referenced_vars_stmt(stmt, &mut referenced);
        }
        collect_referenced_vars_term(&block.term, &mut referenced);
    }
    let old_bindings = std::mem::take(&mut tables.bindings);
    let mut old_to_new: BTreeMap<BindingId, BindingId> = BTreeMap::new();
    for mut binding in old_bindings {
        let is_stack = matches!(
            tables
                .storages
                .get(binding.storage.0 as usize)
                .map(|s| &s.storage),
            Some(FlatStorage::Stack { .. })
        );
        let keep = param_set.contains(&binding.id)
            || is_stack
            || binding.origin != Some(NirBindingOrigin::Temp)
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
