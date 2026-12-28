use super::super::condexe;
use super::super::utils::{
    collect_defined_labels, count_var_uses_in_stmt, expr_contains_var, expr_has_side_effects,
    expr_mentions_var, is_low_cost_flag_intrinsic, stmt_mentions_var,
};
use super::binding_liveness::stmt_defines_var;
use super::binding_recovery::collect_all_body_names_expr;
use crate::prelude::*;
use crate::{HashMap, HashSet};

pub(super) fn count_uses_until_redef(stmts: &[PreHirStmt], def_idx: usize, name: &str) -> usize {
    let mut total = 0usize;
    for stmt in stmts.iter().skip(def_idx + 1) {
        if stmt_redefines_temp(stmt, name) {
            break;
        }
        total = total.saturating_add(count_var_uses_in_stmt(stmt, name));
    }
    total
}

/// The statements of one list, by the names they mention: every variable an
/// expression of the statement reads or takes the address of, and the
/// variable a top-level assignment writes.
///
/// [`count_uses_until_redef`] walks every statement after a definition, and
/// the inliner asks it once for each pure copy its budget can still admit: a
/// list of `n` statements holding `m` such copies costs `n * m` statement
/// walks. A statement that does not mention the name neither ends that walk
/// nor adds to its count, so [`Self::count_uses_until_redef`] visits the
/// listed statements only and returns the same number.
///
/// A name's list may hold a statement that no longer mentions it (a
/// substitution removed the last mention); recounting that statement gives
/// zero. It never lacks a statement that does: [`Self::note_stmt`] is called
/// for a statement once it has been rewritten.
pub(super) struct MentionIndex {
    by_name: HashMap<String, Vec<usize>>,
}

impl MentionIndex {
    /// A list this short is walked directly; the index would cost more than
    /// the walks it saves. Both ways give the same count.
    pub(super) const MIN_STMTS: usize = 32;

    pub(super) fn build(stmts: &[PreHirStmt]) -> Self {
        let mut index = Self {
            by_name: HashMap::default(),
        };
        for (idx, stmt) in stmts.iter().enumerate() {
            index.note_stmt(idx, stmt);
        }
        index
    }

    /// Lists `stmt`, the statement at `idx`, under every name it mentions.
    pub(super) fn note_stmt(&mut self, idx: usize, stmt: &PreHirStmt) {
        if let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            ..
        } = stmt
        {
            self.note(idx, name);
        }
        for_each_var_use_in_stmt(stmt, &mut |name| self.note(idx, name));
    }

    fn note(&mut self, idx: usize, name: &str) {
        let list = match self.by_name.get_mut(name) {
            Some(list) => list,
            None => self.by_name.entry(name.to_string()).or_default(),
        };
        match list.last() {
            Some(&last) if last == idx => {}
            Some(&last) if last > idx => {
                if let Err(at) = list.binary_search(&idx) {
                    list.insert(at, idx);
                }
            }
            _ => list.push(idx),
        }
    }

    /// [`count_uses_until_redef`] of the list this index describes.
    pub(super) fn count_uses_until_redef(
        &self,
        stmts: &[PreHirStmt],
        def_idx: usize,
        name: &str,
    ) -> usize {
        let Some(list) = self.by_name.get(name) else {
            return 0;
        };
        let mut total = 0usize;
        for &idx in &list[list.partition_point(|&idx| idx <= def_idx)..] {
            let stmt = &stmts[idx];
            if stmt_redefines_temp(stmt, name) {
                break;
            }
            total = total.saturating_add(count_var_uses_in_stmt(stmt, name));
        }
        total
    }
}

/// Calls `f` with the name of every variable use `count_var_uses_in_stmt`
/// counts in `stmt`, once per use.
fn for_each_var_use_in_stmt(stmt: &PreHirStmt, f: &mut impl FnMut(&str)) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            match lhs {
                PreHirLValue::Var(_) => {}
                PreHirLValue::Deref { ptr, .. } => for_each_var_use_in_expr(ptr, f),
                PreHirLValue::Index { base, index, .. } => {
                    for_each_var_use_in_expr(base, f);
                    for_each_var_use_in_expr(index, f);
                }
                PreHirLValue::FieldAccess { base, .. } => for_each_var_use_in_expr(base, f),
            }
            for_each_var_use_in_expr(rhs, f);
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            for_each_var_use_in_expr(expr, f);
        }
        PreHirStmt::VaStart { va_list, .. } => for_each_var_use_in_expr(va_list, f),
        PreHirStmt::Block(body) => {
            for stmt in body.iter() {
                for_each_var_use_in_stmt(stmt, f);
            }
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            for_each_var_use_in_expr(expr, f);
            for stmt in cases.iter().flat_map(|case| case.body.iter()) {
                for_each_var_use_in_stmt(stmt, f);
            }
            for stmt in default.iter() {
                for_each_var_use_in_stmt(stmt, f);
            }
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            for_each_var_use_in_expr(cond, f);
            for stmt in then_body.iter().chain(else_body.iter()) {
                for_each_var_use_in_stmt(stmt, f);
            }
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            for_each_var_use_in_expr(cond, f);
            for stmt in body.iter() {
                for_each_var_use_in_stmt(stmt, f);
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
                for_each_var_use_in_stmt(init, f);
            }
            if let Some(cond) = cond {
                for_each_var_use_in_expr(cond, f);
            }
            if let Some(update) = update {
                for_each_var_use_in_stmt(update, f);
            }
            for stmt in body.iter() {
                for_each_var_use_in_stmt(stmt, f);
            }
        }
        PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Return(None, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

fn for_each_var_use_in_expr(expr: &PreHirExpr, f: &mut impl FnMut(&str)) {
    match expr {
        PreHirExpr::Var(var)
        | PreHirExpr::AddressOfGlobal(var)
        | PreHirExpr::AddressOfLocal(var) => f(var),
        PreHirExpr::Const(_, _) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => for_each_var_use_in_expr(expr, f),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            for_each_var_use_in_expr(lhs, f);
            for_each_var_use_in_expr(rhs, f);
        }
        PreHirExpr::Index { base, index, .. } => {
            for_each_var_use_in_expr(base, f);
            for_each_var_use_in_expr(index, f);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                for_each_var_use_in_expr(arg, f);
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            for_each_var_use_in_expr(cond, f);
            for_each_var_use_in_expr(then_expr, f);
            for_each_var_use_in_expr(else_expr, f);
        }
    }
}

pub(super) fn expr_is_pure_copy_rhs(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Var(_) | PreHirExpr::Const(_, _) => true,
        PreHirExpr::Cast { expr, .. } => {
            matches!(expr.as_ref(), PreHirExpr::Var(_) | PreHirExpr::Const(_, _))
        }
        _ => false,
    }
}

pub(super) fn find_inline_forward_target(
    stmts: &[PreHirStmt],
    def_idx: usize,
    name: &str,
    stable_materialization: bool,
) -> Option<usize> {
    let mut scan_idx = def_idx + 1;
    while scan_idx < stmts.len() {
        let stmt = &stmts[scan_idx];
        if stmt_redefines_temp(stmt, name) {
            return None;
        }
        let has_uses = stmt_mentions_var(stmt, name);
        // A target that assigns `name` somewhere inside it -- in an arm, or in
        // a loop it holds -- has uses after that assignment (later in the arm,
        // or on the next trip round the loop) that read the new value, and
        // substitution rewrites every read in the target.
        if has_uses && super::binding_liveness::stmt_defines_var(stmt, name) {
            return None;
        }
        if has_uses && stmt_allows_inline_target(stmt) {
            if if_arm_use_sees_changed_inputs(stmt, name, &stmts[def_idx]) {
                return None;
            }
            return Some(scan_idx);
        }
        if !has_uses {
            if stmt_redefines_expr_dependency(stmt, &stmts[def_idx])
                || global_write_changes_load(stmt, &stmts[def_idx])
            {
                return None;
            }
            if stmt_blocks_linear_inline_scan(stmt) {
                return None;
            }
            if stable_materialization && stmt_blocks_stable_inline_scan(stmt) {
                return None;
            }
            scan_idx += 1;
            continue;
        }
        if !stmt_allows_forward_scan(stmt) {
            return None;
        }
        return None;
    }
    None
}

/// Whether `stmt` assigns a global and the definition reads memory that
/// store may change.
fn global_write_changes_load(stmt: &PreHirStmt, defining_stmt: &PreHirStmt) -> bool {
    let (
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            ..
        },
        PreHirStmt::Assign { rhs, .. },
    ) = (stmt, defining_stmt)
    else {
        return false;
    };
    crate::pipeline::is_file_scope_storage(name)
        && condexe::expr_reads_memory(rhs)
        && crate::pipeline::global_write_may_change(name, rhs)
}

/// Whether a use of `name` inside an arm of the `if` `stmt` runs after its
/// definition's inputs may have changed.
///
/// The scan that reaches the `if` checks only the statements between the
/// definition and the `if`. A use in the condition is evaluated next, but a
/// use in an arm runs after whatever precedes it there: `t = rax; if (rax) {
/// rax = 0; f(t); }` passes the old `rax`, and substituting `rax` passes 0.
pub(super) fn if_arm_use_sees_changed_inputs(
    stmt: &PreHirStmt,
    name: &str,
    defining_stmt: &PreHirStmt,
) -> bool {
    let PreHirStmt::If {
        cond,
        then_body,
        else_body,
        ..
    } = stmt
    else {
        return false;
    };
    let PreHirStmt::Assign { rhs, .. } = defining_stmt else {
        return false;
    };
    let mut inputs = HashSet::default();
    collect_all_body_names_expr(rhs, &mut inputs);
    let check = InputWriteOrder {
        name,
        inputs,
        value: rhs,
        reads_memory: condexe::expr_reads_memory(rhs) || expr_has_side_effects(rhs),
    };
    // A label in an arm can be a loop's head: a `goto` back to it runs the
    // use again after the writes that follow it.
    if [then_body, else_body].into_iter().any(|arm| {
        arm.iter().any(|arm_stmt| stmt_mentions_var(arm_stmt, name))
            && !collect_defined_labels(arm).is_empty()
    }) {
        return true;
    }
    let written = check.expr_writes(cond);
    check.stmts(then_body, written).is_none() || check.stmts(else_body, written).is_none()
}

/// Walks statements in execution order, asking whether a use of `name` runs
/// after a write to one of the inputs of its definition -- a variable it
/// reads, or memory when it reads memory (file-scope storage included).
struct InputWriteOrder<'a> {
    name: &'a str,
    inputs: HashSet<String>,
    value: &'a PreHirExpr,
    reads_memory: bool,
}

impl InputWriteOrder<'_> {
    fn writes(&self, stmt: &PreHirStmt) -> bool {
        self.inputs.iter().any(|input| {
            stmt_defines_var(stmt, input)
                // A global is read as `Var(g)` but stored to as `*(&g)`, and
                // a call handed `&g` may store to it as well.
                || (stmt_may_write_memory(stmt) && stmt_takes_address_of(stmt, input))
        }) || (self.reads_memory && self.changes_what_is_read(stmt))
    }

    fn changes_what_is_read(&self, stmt: &PreHirStmt) -> bool {
        if let PreHirStmt::Assign { lhs, rhs, .. } = stmt
            && let Some(written) = crate::pipeline::global_stored_by(lhs)
            && !expr_has_side_effects(rhs)
            && !expr_has_side_effects(self.value)
        {
            return crate::pipeline::global_write_may_change(written, self.value);
        }
        stmt_may_write_memory(stmt)
    }

    fn expr_writes(&self, expr: &PreHirExpr) -> bool {
        self.reads_memory && expr_has_side_effects(expr)
    }

    /// `None` when a use sees a write; otherwise whether an input has been
    /// written by the end of `stmts`, given `written` on entry.
    fn stmts(&self, stmts: &[PreHirStmt], mut written: bool) -> Option<bool> {
        for stmt in stmts {
            written = self.stmt(stmt, written)?;
        }
        Some(written)
    }

    fn stmt(&self, stmt: &PreHirStmt, written: bool) -> Option<bool> {
        if !stmt_mentions_var(stmt, self.name) {
            return Some(written || self.writes(stmt));
        }
        if written {
            return None;
        }
        match stmt {
            // A statement reads its operands before its own write lands.
            PreHirStmt::Assign { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::VaStart { .. } => Some(self.writes(stmt)),
            PreHirStmt::Block(body) => self.stmts(body, false),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let written = self.expr_writes(cond);
                let then_written = self.stmts(then_body, written)?;
                let else_written = self.stmts(else_body, written)?;
                Some(then_written || else_written)
            }
            // A later iteration runs the use after this one's writes, and a
            // case can fall through into the next.
            PreHirStmt::While { .. }
            | PreHirStmt::DoWhile { .. }
            | PreHirStmt::For { .. }
            | PreHirStmt::Switch { .. } => (!self.writes(stmt)).then_some(false),
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => Some(false),
        }
    }
}

/// Whether `stmt`, or anything nested in it, takes the address of `name`.
fn stmt_takes_address_of(stmt: &PreHirStmt, name: &str) -> bool {
    let expr = |expr: &PreHirExpr| expr_takes_address_of(expr, name);
    let stmts = |body: &[PreHirStmt]| body.iter().any(|stmt| stmt_takes_address_of(stmt, name));
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            expr(rhs)
                || match lhs {
                    PreHirLValue::Var(_) => false,
                    PreHirLValue::Deref { ptr, .. } => expr(ptr),
                    PreHirLValue::Index { base, index, .. } => expr(base) || expr(index),
                    PreHirLValue::FieldAccess { base, .. } => expr(base),
                }
        }
        PreHirStmt::Expr(e, _) | PreHirStmt::Return(Some(e), _) => expr(e),
        PreHirStmt::VaStart { va_list, .. } => expr(va_list),
        PreHirStmt::Block(body) => stmts(body),
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            expr(cond) || stmts(body)
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref()
                .is_some_and(|s| stmt_takes_address_of(s, name))
                || cond.as_ref().is_some_and(expr)
                || update
                    .as_deref()
                    .is_some_and(|s| stmt_takes_address_of(s, name))
                || stmts(body)
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => expr(cond) || stmts(then_body) || stmts(else_body),
        PreHirStmt::Switch {
            expr: scrutinee,
            cases,
            default,
            ..
        } => expr(scrutinee) || cases.iter().any(|case| stmts(&case.body)) || stmts(default),
        PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Return(None, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => false,
    }
}

fn expr_takes_address_of(expr: &PreHirExpr, name: &str) -> bool {
    let sub = |expr: &PreHirExpr| expr_takes_address_of(expr, name);
    match expr {
        PreHirExpr::AddressOfGlobal(var) | PreHirExpr::AddressOfLocal(var) => var == name,
        PreHirExpr::Var(_) | PreHirExpr::Const(_, _) => false,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => sub(expr),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => sub(lhs) || sub(rhs),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => sub(cond) || sub(then_expr) || sub(else_expr),
        PreHirExpr::Call { args, .. } => args.iter().any(sub),
    }
}

/// Whether `stmt`, or anything nested in it, stores to memory or makes a call.
fn stmt_may_write_memory(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            !matches!(lhs, PreHirLValue::Var(name) if !crate::pipeline::is_file_scope_storage(name))
                || expr_has_side_effects(rhs)
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            expr_has_side_effects(expr)
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => body.iter().any(stmt_may_write_memory),
        PreHirStmt::For {
            init, update, body, ..
        } => {
            init.as_deref().is_some_and(stmt_may_write_memory)
                || update.as_deref().is_some_and(stmt_may_write_memory)
                || body.iter().any(stmt_may_write_memory)
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_has_side_effects(cond)
                || then_body.iter().any(stmt_may_write_memory)
                || else_body.iter().any(stmt_may_write_memory)
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            expr_has_side_effects(expr)
                || cases
                    .iter()
                    .any(|case| case.body.iter().any(stmt_may_write_memory))
                || default.iter().any(stmt_may_write_memory)
        }
        PreHirStmt::VaStart { .. } => true,
        PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Return(None, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => false,
    }
}

fn stmt_redefines_expr_dependency(stmt: &PreHirStmt, defining_stmt: &PreHirStmt) -> bool {
    let PreHirStmt::Assign {
        lhs: PreHirLValue::Var(defined_name),
        ..
    } = stmt
    else {
        return false;
    };
    let PreHirStmt::Assign { rhs, .. } = defining_stmt else {
        return false;
    };
    expr_mentions_var(rhs, defined_name)
}

fn stmt_blocks_linear_inline_scan(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            !matches!(lhs, PreHirLValue::Var(_)) || expr_has_side_effects(rhs)
        }
        PreHirStmt::Expr(expr, _) => expr_has_side_effects(expr),
        PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Return(_, _)
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Block(_)
        | PreHirStmt::Switch { .. }
        | PreHirStmt::If { .. }
        | PreHirStmt::While { .. }
        | PreHirStmt::DoWhile { .. }
        | PreHirStmt::For { .. }
        | PreHirStmt::Break
        | PreHirStmt::Continue => true,
    }
}

fn stmt_blocks_stable_inline_scan(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            !matches!(lhs, PreHirLValue::Var(_)) || expr_has_side_effects(rhs)
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            expr_has_side_effects(expr)
        }
        PreHirStmt::Label(_) => false,
        PreHirStmt::Return(None, _)
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Block(_)
        | PreHirStmt::Switch { .. }
        | PreHirStmt::If { .. }
        | PreHirStmt::While { .. }
        | PreHirStmt::DoWhile { .. }
        | PreHirStmt::For { .. }
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => true,
    }
}

fn stmt_allows_forward_scan(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(_),
            rhs,
            ..
        } => !expr_has_side_effects(rhs),
        PreHirStmt::Return(Some(expr), _) => !expr_has_side_effects(expr),
        PreHirStmt::If { cond, .. } => !expr_has_side_effects(cond),
        PreHirStmt::Expr(expr, _) => !expr_has_side_effects(expr),
        _ => false,
    }
}

fn stmt_allows_inline_target(stmt: &PreHirStmt) -> bool {
    matches!(
        stmt,
        PreHirStmt::Assign { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::If { .. }
    )
}

fn stmt_redefines_temp(stmt: &PreHirStmt, name: &str) -> bool {
    matches!(
        stmt,
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(lhs_name),
            ..
        } if lhs_name == name
    )
}

pub(super) fn stmt_uses_var_in_predicate_position(stmt: &PreHirStmt, name: &str) -> bool {
    match stmt {
        PreHirStmt::If { cond, .. } => expr_contains_var(cond, name),
        PreHirStmt::While { cond, .. } | PreHirStmt::DoWhile { cond, .. } => {
            expr_contains_var(cond, name)
        }
        PreHirStmt::For {
            init, cond, update, ..
        } => {
            init.as_deref()
                .is_some_and(|stmt| stmt_uses_var_in_predicate_position(stmt, name))
                || cond
                    .as_ref()
                    .is_some_and(|expr| expr_contains_var(expr, name))
                || update
                    .as_deref()
                    .is_some_and(|stmt| stmt_uses_var_in_predicate_position(stmt, name))
        }
        PreHirStmt::Switch { expr, .. } => expr_contains_var(expr, name),
        PreHirStmt::Block(stmts) => stmts
            .iter()
            .any(|inner| stmt_uses_var_in_predicate_position(inner, name)),
        _ => false,
    }
}

pub(super) fn expr_is_low_cost_inline_candidate(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => true,
        PreHirExpr::Call { target, args, .. } if is_low_cost_flag_intrinsic(target) => {
            args.iter().all(expr_is_low_cost_inline_candidate)
        }
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            expr_is_low_cost_inline_candidate(expr)
        }
        PreHirExpr::Binary { op, lhs, rhs, .. } => {
            matches!(
                op,
                PreHirBinaryOp::Eq
                    | PreHirBinaryOp::Ne
                    | PreHirBinaryOp::Lt
                    | PreHirBinaryOp::Le
                    | PreHirBinaryOp::SLt
                    | PreHirBinaryOp::SLe
                    | PreHirBinaryOp::And
                    | PreHirBinaryOp::Or
                    | PreHirBinaryOp::Xor
                    | PreHirBinaryOp::Add
                    | PreHirBinaryOp::Sub
                    | PreHirBinaryOp::Shl
                    | PreHirBinaryOp::Shr
                    | PreHirBinaryOp::Sar
                    | PreHirBinaryOp::Mod
            ) && expr_is_low_cost_inline_candidate(lhs)
                && expr_is_low_cost_inline_candidate(rhs)
        }
        _ => false,
    }
}

pub(super) fn expr_prefers_stable_materialization(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
        PreHirExpr::Cast { expr, .. } => expr_prefers_stable_materialization(expr),
        PreHirExpr::Call { target, args, .. } if is_low_cost_flag_intrinsic(target) => {
            args.iter().any(expr_prefers_stable_materialization)
        }
        PreHirExpr::Unary { .. }
        | PreHirExpr::Load { .. }
        | PreHirExpr::PtrOffset { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::Select { .. }
        | PreHirExpr::AggregateCopy { .. }
        | PreHirExpr::FieldAccess { .. }
        | PreHirExpr::Call { .. } => true,
        PreHirExpr::Binary { op, .. } => matches!(
            op,
            PreHirBinaryOp::Add
                | PreHirBinaryOp::Sub
                | PreHirBinaryOp::Mul
                | PreHirBinaryOp::Div
                | PreHirBinaryOp::Mod
                | PreHirBinaryOp::And
                | PreHirBinaryOp::Or
                | PreHirBinaryOp::Xor
                | PreHirBinaryOp::Shl
                | PreHirBinaryOp::Shr
                | PreHirBinaryOp::Sar
                | PreHirBinaryOp::Eq
                | PreHirBinaryOp::Ne
                | PreHirBinaryOp::Lt
                | PreHirBinaryOp::Le
                | PreHirBinaryOp::SLt
                | PreHirBinaryOp::SLe
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::utils::replace_var_in_stmt;
    use super::*;

    /// Names the generated statements read, write, take the address of, and
    /// also use where a name is not a variable use (call targets, fields,
    /// labels).
    const NAMES: [&str; 5] = ["xVar0", "xVar1", "xVar2", "p", "q"];

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, bound: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((self.0 >> 33) as usize) % bound
        }

        fn name(&mut self) -> String {
            NAMES[self.below(NAMES.len())].to_string()
        }
    }

    fn int() -> NirType {
        NirType::Int {
            bits: 32,
            signed: true,
        }
    }

    fn expr(rng: &mut Rng, depth: usize) -> PreHirExpr {
        let kinds = if depth == 0 { 4 } else { 14 };
        let sub = |rng: &mut Rng| Box::new(expr(rng, depth.saturating_sub(1)));
        match rng.below(kinds) {
            0 => PreHirExpr::Var(rng.name()),
            1 => PreHirExpr::AddressOfGlobal(rng.name()),
            2 => PreHirExpr::AddressOfLocal(rng.name()),
            3 => PreHirExpr::Const(rng.below(9) as i64, int()),
            4 => PreHirExpr::Cast {
                ty: int(),
                expr: sub(rng),
            },
            5 => PreHirExpr::Unary {
                op: PreHirUnaryOp::Neg,
                expr: sub(rng),
                ty: int(),
            },
            6 => PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: sub(rng),
                rhs: sub(rng),
                ty: int(),
            },
            7 => PreHirExpr::Select {
                cond: sub(rng),
                then_expr: sub(rng),
                else_expr: sub(rng),
                ty: int(),
            },
            8 => PreHirExpr::Call {
                origin: None,
                target: rng.name(),
                args: vec![*sub(rng), *sub(rng)],
                ty: int(),
            },
            9 => PreHirExpr::Load {
                ptr: sub(rng),
                ty: int(),
            },
            10 => PreHirExpr::PtrOffset {
                base: sub(rng),
                offset: 8,
            },
            11 => PreHirExpr::Index {
                base: sub(rng),
                index: sub(rng),
                elem_ty: int(),
            },
            12 => PreHirExpr::FieldAccess {
                base: sub(rng),
                field_name: rng.name(),
                offset: 4,
                ty: int(),
            },
            _ => PreHirExpr::AggregateCopy {
                src: sub(rng),
                size: 16,
            },
        }
    }

    fn body(rng: &mut Rng, depth: usize) -> Vec<PreHirStmt> {
        (0..rng.below(3)).map(|_| stmt(rng, depth)).collect()
    }

    fn stmt(rng: &mut Rng, depth: usize) -> PreHirStmt {
        let origin = Default::default();
        let kinds = if depth == 0 { 10 } else { 16 };
        let inner = depth.saturating_sub(1);
        match rng.below(kinds) {
            0 | 1 => PreHirStmt::Assign {
                lhs: PreHirLValue::Var(rng.name()),
                rhs: expr(rng, 2),
                origin,
            },
            2 => PreHirStmt::Assign {
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(expr(rng, 1)),
                    ty: int(),
                },
                rhs: expr(rng, 1),
                origin,
            },
            3 => PreHirStmt::Assign {
                lhs: PreHirLValue::Index {
                    base: Box::new(expr(rng, 1)),
                    index: Box::new(expr(rng, 1)),
                    elem_ty: int(),
                },
                rhs: expr(rng, 1),
                origin,
            },
            4 => PreHirStmt::Assign {
                lhs: PreHirLValue::FieldAccess {
                    base: Box::new(expr(rng, 1)),
                    field_name: rng.name(),
                    offset: 0,
                    ty: int(),
                },
                rhs: expr(rng, 1),
                origin,
            },
            5 => PreHirStmt::Expr(expr(rng, 2), origin),
            6 => PreHirStmt::Return(Some(expr(rng, 1)), origin),
            7 => PreHirStmt::VaStart {
                va_list: expr(rng, 1),
                last_named_param: rng.name(),
            },
            8 => PreHirStmt::Label(rng.name()),
            9 => match rng.below(4) {
                0 => PreHirStmt::Goto(rng.name()),
                1 => PreHirStmt::Return(None, origin),
                2 => PreHirStmt::Break,
                _ => PreHirStmt::Continue,
            },
            10 => PreHirStmt::Block(body(rng, inner).into()),
            11 => PreHirStmt::If {
                cond: expr(rng, 1),
                then_body: body(rng, inner).into(),
                else_body: body(rng, inner).into(),
                origin,
            },
            12 => PreHirStmt::While {
                cond: expr(rng, 1),
                body: body(rng, inner).into(),
                origin,
            },
            13 => PreHirStmt::DoWhile {
                body: body(rng, inner).into(),
                cond: expr(rng, 1),
                origin,
            },
            14 => PreHirStmt::For {
                init: Some(Box::new(stmt(rng, 0))),
                cond: Some(expr(rng, 1)),
                update: Some(Box::new(stmt(rng, 0))),
                body: body(rng, inner).into(),
                origin,
            },
            _ => PreHirStmt::Switch {
                expr: expr(rng, 1),
                cases: vec![PreHirSwitchCase {
                    values: vec![1],
                    body: body(rng, inner).into(),
                }],
                default: body(rng, inner).into(),
                origin,
            },
        }
    }

    /// Asks the index and the walk every question the list has. Returns how
    /// many counts were not zero and how many walks a redefinition ended.
    fn compare_index_with_walk(
        index: &MentionIndex,
        stmts: &[PreHirStmt],
        when: &str,
    ) -> (usize, usize) {
        let (mut counted, mut ended) = (0, 0);
        for def_idx in 0..stmts.len() {
            for name in NAMES.into_iter().chain(["never_mentioned"]) {
                let walked = count_uses_until_redef(stmts, def_idx, name);
                assert_eq!(
                    index.count_uses_until_redef(stmts, def_idx, name),
                    walked,
                    "{when}: uses of {name} after statement {def_idx} of\n{stmts:#?}"
                );
                counted += usize::from(walked > 0);
                ended += usize::from(
                    stmts[def_idx + 1..]
                        .iter()
                        .any(|stmt| stmt_redefines_temp(stmt, name)),
                );
            }
        }
        (counted, ended)
    }

    #[test]
    fn mention_index_counts_uses_until_a_redefinition_as_the_walk_does() {
        let (mut counted, mut ended) = (0, 0);
        for seed in 0..60 {
            let mut rng = Rng(seed);
            let len = 4 + rng.below(40);
            let mut stmts: Vec<PreHirStmt> = (0..len).map(|_| stmt(&mut rng, 2)).collect();
            let mut index = MentionIndex::build(&stmts);
            let (c, e) = compare_index_with_walk(&index, &stmts, "as built");
            counted += c;
            ended += e;
            // What the inliner does to a list: one variable's reads in one
            // statement become an expression over other names.
            for _ in 0..5 {
                let target = rng.below(stmts.len());
                let replaced = NAMES[rng.below(NAMES.len())];
                let replacement = expr(&mut rng, 1);
                replace_var_in_stmt(&mut stmts[target], replaced, &replacement);
                index.note_stmt(target, &stmts[target]);
                let (c, e) = compare_index_with_walk(&index, &stmts, "after a substitution");
                counted += c;
                ended += e;
            }
        }
        assert!(
            counted > 5_000 && ended > 5_000,
            "the generated lists must exercise both: {counted} counts, {ended} redefinitions"
        );
    }
}
