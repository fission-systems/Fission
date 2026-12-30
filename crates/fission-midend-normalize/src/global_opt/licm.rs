use crate::analysis::liveness::LivenessTransfer;
/// Loop Invariant Code Motion (LICM) for HIR.
///
/// Identifies assignments at the start of `DoWhile` loops whose
/// right-hand side is **loop-invariant**: all variable operands are defined
/// outside the loop body, and the expression has no observable side effects
/// (no `Load` or `Call`).  Such assignments are hoisted to just before the
/// loop, reducing redundant computation and improving structural similarity
/// with Ghidra output (which also performs LICM).
///
/// ## Algorithm
///
/// ```text
/// apply_licm_pass(func):
///   Traverse body recursively (innermost loops first via post-order).
///   For each DoWhile:
///     1. Collect loop_defs: how many times each Var is assigned in the body.
///     2. Scan the contiguous top-level prefix of the loop body:
///        For each Assign { lhs: Var(y), rhs: E }:
///          - If E contains no Load/Call (pure), AND
///          - all Var(v) in E satisfy v ∉ loop_defs, AND
///          - y is assigned exactly once in the loop
///          → mark as invariant.
///     3. Collect invariant statements into a "hoist" list; remove them from body.
///     4. Insert hoist list before the loop statement in the parent.
///   Return true if any hoisting occurred.
/// ```
///
/// ## Soundness
///
/// Only `Assign { lhs: Var(y), rhs: E }` in the contiguous prefix of a
/// `DoWhile` body are candidates.  Restricting the pass to `DoWhile` avoids
/// speculating an assignment when a `While`/`For` body executes zero times;
/// restricting it to the prefix avoids moving an assignment past a preceding
/// conditional or control-flow transfer.  Assignments inside nested
/// `if`/`while`/`for` are not hoisted.  Memory writes (`Deref`/`Index` lhs)
/// are never hoisted.
///
/// ## References
///
/// - LLVM `lib/Transforms/Scalar/LICM.cpp` (concept)
/// - Aho, Lam, Sethi, Ullman "Compilers" §9.5 (code motion)
use crate::prelude::*;
use crate::{HashMap, HashSet};

/// Apply LICM to all loops in `func`.  Returns `true` if any statement was
/// hoisted.
pub fn apply_licm_pass(func: &mut PreHirFunction) -> bool {
    // What a call or a store in a loop can change with no assignment to its
    // name: the exposed locals, and file-scope storage where calls change it.
    let changed_by_memory = crate::pipeline::names_memory_may_change(func);
    hoist_in_stmts(&mut func.body, &changed_by_memory)
}

/// Recursively process a statement list, applying LICM innermost-first.
///
/// Returns `true` if any hoisting occurred (so the caller can re-run cleanup).
fn hoist_in_stmts(stmts: &mut Vec<PreHirStmt>, address_taken: &HashSet<String>) -> bool {
    hoist_in_stmts_with_live_after(stmts, None, address_taken)
}

/// The names read after an enclosing statement before they are redefined,
/// worked out on first use.
///
/// Only a `DoWhile` reads this set (`extract_invariants_from_loop`), and most
/// statement lists hold none at any depth. Folding the suffix of every
/// statement that has a body, whether or not a loop below it would ever ask,
/// was most of this pass's time.
///
/// The suffix is borrowed, so it cannot change between the moment the
/// enclosing statement is entered and the moment a loop inside it asks.
struct LiveAfter<'a> {
    /// The statements that follow the enclosing statement in its own list.
    suffix: &'a [PreHirStmt],
    /// What is live after that list.
    enclosing: Option<&'a LiveAfter<'a>>,
    names: std::cell::OnceCell<HashSet<String>>,
}

impl<'a> LiveAfter<'a> {
    fn new(suffix: &'a [PreHirStmt], enclosing: Option<&'a LiveAfter<'a>>) -> Self {
        Self {
            suffix,
            enclosing,
            names: std::cell::OnceCell::new(),
        }
    }

    fn names(&self) -> &HashSet<String> {
        self.names
            .get_or_init(|| live_after_suffix(self.suffix, self.enclosing))
    }
}

/// Process a statement list with names used by the enclosing suffix.  A
/// definition that is observed after the loop is deliberately not moved out
/// of the loop: preserving that def-use boundary keeps loop-carried and
/// preheader temporaries available to later normalization passes.
fn hoist_in_stmts_with_live_after(
    stmts: &mut Vec<PreHirStmt>,
    inherited_live_after: Option<&LiveAfter<'_>>,
    address_taken: &HashSet<String>,
) -> bool {
    let mut changed = false;

    // First, recurse into nested bodies (innermost-first / post-order).
    // We do this before extracting loop-level info from *this* level.
    //
    // What is live after the statement is handed down unevaluated: a
    // statement list with no `DoWhile` in it never asks.
    for idx in 0..stmts.len() {
        if !has_nested_body(&stmts[idx]) {
            continue;
        }
        let (head, suffix) = stmts.split_at_mut(idx + 1);
        let live_after = LiveAfter::new(suffix, inherited_live_after);
        let live_after = Some(&live_after);
        match &mut head[idx] {
            PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                if hoist_in_stmts_with_live_after(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    live_after,
                    address_taken,
                ) {
                    changed = true;
                }
            }
            PreHirStmt::For {
                init, body, update, ..
            } => {
                if let Some(s) = init {
                    hoist_single(s);
                }
                if hoist_in_stmts_with_live_after(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    live_after,
                    address_taken,
                ) {
                    changed = true;
                }
                if let Some(s) = update {
                    hoist_single(s);
                }
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                if hoist_in_stmts_with_live_after(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    live_after,
                    address_taken,
                ) {
                    changed = true;
                }
                if hoist_in_stmts_with_live_after(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    live_after,
                    address_taken,
                ) {
                    changed = true;
                }
            }
            PreHirStmt::Block(body) => {
                if hoist_in_stmts_with_live_after(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    live_after,
                    address_taken,
                ) {
                    changed = true;
                }
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases.iter_mut() {
                    if hoist_in_stmts_with_live_after(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        live_after,
                        address_taken,
                    ) {
                        changed = true;
                    }
                }
                if hoist_in_stmts_with_live_after(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    live_after,
                    address_taken,
                ) {
                    changed = true;
                }
            }
            _ => {}
        }
    }

    // Now process *this* level: find loops and try to hoist.
    let mut i = 0;
    while i < stmts.len() {
        // Only a `DoWhile` can give up an invariant (see
        // `extract_invariants_from_loop`), so only it needs the suffix's
        // liveness.
        let hoisted = match &stmts[i] {
            PreHirStmt::DoWhile { .. } => {
                let live_after = live_after_suffix(&stmts[i + 1..], inherited_live_after);
                extract_invariants_from_loop(&mut stmts[i], &live_after, address_taken)
            }
            _ => vec![],
        };
        if !hoisted.is_empty() {
            // Insert hoisted statements before the loop.
            let insert_pos = i;
            for (offset, stmt) in hoisted.into_iter().enumerate() {
                stmts.insert(insert_pos + offset, stmt);
                i += 1;
            }
            changed = true;
        }
        i += 1;
    }

    changed
}

/// Whether `stmt` holds a statement list the first loop of
/// `hoist_in_stmts_with_live_after` recurses into.
fn has_nested_body(stmt: &PreHirStmt) -> bool {
    matches!(
        stmt,
        PreHirStmt::While { .. }
            | PreHirStmt::DoWhile { .. }
            | PreHirStmt::For { .. }
            | PreHirStmt::If { .. }
            | PreHirStmt::Block(_)
            | PreHirStmt::Switch { .. }
    )
}

#[cfg(test)]
thread_local! {
    /// How many suffixes `live_after_suffix` has folded on this thread.
    static SUFFIX_FOLDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The names live after the statement `suffix` follows: those live after its
/// whole list, and those `suffix` reads before defining.
fn live_after_suffix(suffix: &[PreHirStmt], enclosing: Option<&LiveAfter<'_>>) -> HashSet<String> {
    #[cfg(test)]
    SUFFIX_FOLDS.with(|folds| folds.set(folds.get() + 1));
    let mut live_after = enclosing
        .map(|enclosing| enclosing.names().clone())
        .unwrap_or_default();
    live_after.extend(
        LivenessTransfer::for_stmts(suffix)
            .uses_before_definition()
            .map(str::to_owned),
    );
    live_after
}

/// Dummy to satisfy compiler when visiting init/update of For in inner pass.
fn hoist_single(_stmt: &mut PreHirStmt) {}

#[derive(Default)]
struct LoopEffects {
    var_defs: HashMap<String, usize>,
    modified_vars: HashSet<String>,
    writes_memory: bool,
}

impl LoopEffects {
    fn is_var_modified(&self, name: &str, address_taken: &HashSet<String>) -> bool {
        self.modified_vars.contains(name) || (self.writes_memory && address_taken.contains(name))
    }
}

/// Extract loop-invariant assignments from the top-level body of `loop_stmt`.
///
/// Returns the list of hoisted assignments (removed from the loop body).
fn extract_invariants_from_loop(
    loop_stmt: &mut PreHirStmt,
    live_after: &HashSet<String>,
    address_taken: &HashSet<String>,
) -> Vec<PreHirStmt> {
    let (body, cond) = match loop_stmt {
        // A `While` or `For` may not execute its body.  Without a liveness
        // proof for the target, moving an assignment before either loop would
        // be an observable speculative write.  `DoWhile` is the one loop
        // shape whose body is guaranteed to run at least once.
        PreHirStmt::DoWhile { body, cond, .. } => (body, cond),
        _ => return vec![],
    };

    // 1. Collect variable definitions, aggregate/field mutations, and memory
    //    writes anywhere in the loop body or condition.
    let mut effects = LoopEffects::default();
    collect_loop_effects(body, cond, &mut effects);

    // 2. Identify a contiguous prefix of invariant assignments.  A later
    //    assignment may be semantically invariant too, but hoisting it would
    //    require reasoning about the control flow before it.
    let mut invariant_indices = vec![];
    for (idx, stmt) in body.iter().enumerate() {
        if is_invariant_stmt(stmt, &effects, live_after, address_taken) {
            invariant_indices.push(idx);
        } else {
            break;
        }
    }

    if invariant_indices.is_empty() {
        return vec![];
    }

    // 3. Remove them from the body (in reverse order to preserve indices).
    let mut hoisted = Vec::with_capacity(invariant_indices.len());
    for &idx in invariant_indices.iter().rev() {
        hoisted.push(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body).remove(idx));
    }
    hoisted.reverse(); // Restore original order.
    hoisted
}

fn collect_loop_effects(stmts: &[PreHirStmt], cond: &PreHirExpr, out: &mut LoopEffects) {
    collect_all_effects(stmts, out);
    collect_expr_effects(cond, out);
}

/// Whether running `stmts` may write memory: a call, or a store that is not an
/// assignment to a variable.
pub(super) fn stmts_write_memory(stmts: &[PreHirStmt]) -> bool {
    let mut effects = LoopEffects::default();
    collect_all_effects(stmts, &mut effects);
    effects.writes_memory
}

fn collect_all_effects(stmts: &[PreHirStmt], out: &mut LoopEffects) {
    for stmt in stmts {
        collect_stmt_effects(stmt, out);
    }
}

fn collect_lvalue_base_vars(expr: &PreHirExpr, out: &mut LoopEffects) {
    match expr {
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfLocal(name)
        | PreHirExpr::AddressOfGlobal(name) => {
            *out.var_defs.entry(name.clone()).or_default() += 1;
            out.modified_vars.insert(name.clone());
        }
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::Index { base: expr, .. } => collect_lvalue_base_vars(expr, out),
        _ => {}
    }
}

fn collect_expr_effects(expr: &PreHirExpr, out: &mut LoopEffects) {
    if crate::cleanup::expr_has_side_effects(expr) {
        out.writes_memory = true;
    }
}

fn collect_stmt_effects(stmt: &PreHirStmt, out: &mut LoopEffects) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            match lhs {
                PreHirLValue::Var(name) => {
                    *out.var_defs.entry(name.clone()).or_default() += 1;
                    out.modified_vars.insert(name.clone());
                }
                PreHirLValue::FieldAccess { base, .. } => {
                    collect_lvalue_base_vars(base, out);
                    out.writes_memory = true;
                    collect_expr_effects(base, out);
                }
                PreHirLValue::Index { base, index, .. } => {
                    collect_lvalue_base_vars(base, out);
                    out.writes_memory = true;
                    collect_expr_effects(base, out);
                    collect_expr_effects(index, out);
                }
                PreHirLValue::Deref { ptr, .. } => {
                    out.writes_memory = true;
                    collect_expr_effects(ptr, out);
                }
            }
            collect_expr_effects(rhs, out);
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            collect_expr_effects(expr, out);
        }
        PreHirStmt::VaStart { va_list, .. } => {
            out.writes_memory = true;
            collect_lvalue_base_vars(va_list, out);
            collect_expr_effects(va_list, out);
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            collect_expr_effects(cond, out);
            collect_all_effects(then_body, out);
            collect_all_effects(else_body, out);
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
            collect_expr_effects(cond, out);
            collect_all_effects(body, out);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(s) = init {
                collect_stmt_effects(s, out);
            }
            if let Some(c) = cond {
                collect_expr_effects(c, out);
            }
            collect_all_effects(body, out);
            if let Some(s) = update {
                collect_stmt_effects(s, out);
            }
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            collect_expr_effects(expr, out);
            for case in cases {
                collect_all_effects(&case.body, out);
            }
            collect_all_effects(default, out);
        }
        PreHirStmt::Block(body) => collect_all_effects(body, out),
        PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue
        | PreHirStmt::Return(None, _) => {}
    }
}

/// Return `true` if `stmt` is an assignment that is safe to hoist out of a
/// loop whose effects are described by `effects`.
fn is_invariant_stmt(
    stmt: &PreHirStmt,
    effects: &LoopEffects,
    live_after: &HashSet<String>,
    address_taken: &HashSet<String>,
) -> bool {
    let PreHirStmt::Assign {
        lhs: PreHirLValue::Var(target),
        rhs,
        ..
    } = stmt
    else {
        return false; // Only Var-lhs assigns are hoistable.
    };
    // The candidate itself accounts for one definition.  A second definition
    // means the target is not stable across iterations or paths.
    if effects.var_defs.get(target.as_str()).copied().unwrap_or(0) != 1 {
        return false;
    }
    // An address-taken target can be overwritten through a pointer/call later
    // in the loop, turning a repeated loop definition into a one-time init.
    if address_taken.contains(target.as_str()) {
        return false;
    }
    // A value observed after the loop is part of the loop's def-use contract.
    // Keep its definition in the body so later passes can still recognize
    // loop-carried/preheader relationships.
    if live_after.contains(target) {
        return false;
    }
    // The RHS must be pure (no Load, no Call) and loop-invariant.
    is_pure_and_invariant(rhs, effects, address_taken)
}

/// Return `true` if `expr` contains no `Load`/`Call`/`AggregateCopy` and no
/// operand/field/index read can change inside the loop.
fn is_pure_and_invariant(
    expr: &PreHirExpr,
    effects: &LoopEffects,
    address_taken: &HashSet<String>,
) -> bool {
    match expr {
        PreHirExpr::Const(_, _) => true,
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfGlobal(name)
        | PreHirExpr::AddressOfLocal(name) => !effects.is_var_modified(name, address_taken),
        PreHirExpr::Cast { expr: inner, .. } | PreHirExpr::Unary { expr: inner, .. } => {
            is_pure_and_invariant(inner, effects, address_taken)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            is_pure_and_invariant(lhs, effects, address_taken)
                && is_pure_and_invariant(rhs, effects, address_taken)
        }
        PreHirExpr::PtrOffset { base, .. } => is_pure_and_invariant(base, effects, address_taken),
        PreHirExpr::FieldAccess { base, .. } => {
            !effects.writes_memory && is_pure_and_invariant(base, effects, address_taken)
        }
        // Loads, calls, aggregate copies are never considered pure/invariant.
        PreHirExpr::Load { .. }
        | PreHirExpr::Call { .. }
        | PreHirExpr::AggregateCopy { .. }
        | PreHirExpr::Select { .. } => false,
        PreHirExpr::Index { base, index, .. } => {
            !effects.writes_memory
                && is_pure_and_invariant(base, effects, address_taken)
                && is_pure_and_invariant(index, effects, address_taken)
        }
    }
}

pub(crate) fn collect_address_taken_in_func(func: &PreHirFunction, out: &mut HashSet<String>) {
    for binding in func.params.iter().chain(func.locals.iter()) {
        if let Some(init) = &binding.initializer {
            collect_address_taken_in_expr(init, out);
        }
    }
    collect_address_taken_in_stmts(&func.body, out);
}

pub(crate) fn collect_address_taken_in_stmts(stmts: &[PreHirStmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        collect_address_taken_in_stmt(stmt, out);
    }
}

fn collect_address_taken_in_stmt(stmt: &PreHirStmt, out: &mut HashSet<String>) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            match lhs {
                PreHirLValue::Var(_) => {}
                PreHirLValue::Deref { ptr, .. } => collect_address_taken_in_expr(ptr, out),
                PreHirLValue::Index { base, index, .. } => {
                    collect_address_taken_in_expr(base, out);
                    collect_address_taken_in_expr(index, out);
                }
                PreHirLValue::FieldAccess { base, .. } => collect_address_taken_in_expr(base, out),
            }
            collect_address_taken_in_expr(rhs, out);
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            collect_address_taken_in_expr(expr, out);
        }
        PreHirStmt::VaStart { va_list, .. } => {
            collect_address_taken_in_expr(va_list, out);
        }
        PreHirStmt::Block(body) => collect_address_taken_in_stmts(body, out),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            collect_address_taken_in_expr(cond, out);
            collect_address_taken_in_stmts(then_body, out);
            collect_address_taken_in_stmts(else_body, out);
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
            collect_address_taken_in_expr(cond, out);
            collect_address_taken_in_stmts(body, out);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(s) = init {
                collect_address_taken_in_stmt(s, out);
            }
            if let Some(c) = cond {
                collect_address_taken_in_expr(c, out);
            }
            if let Some(s) = update {
                collect_address_taken_in_stmt(s, out);
            }
            collect_address_taken_in_stmts(body, out);
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            collect_address_taken_in_expr(expr, out);
            for case in cases {
                collect_address_taken_in_stmts(&case.body, out);
            }
            collect_address_taken_in_stmts(default, out);
        }
        PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Return(None, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

pub(crate) fn collect_address_taken_in_expr(expr: &PreHirExpr, out: &mut HashSet<String>) {
    match expr {
        PreHirExpr::AddressOfLocal(name) => {
            out.insert(name.clone());
        }
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. } => {
            collect_address_taken_in_expr(inner, out);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_address_taken_in_expr(lhs, out);
            collect_address_taken_in_expr(rhs, out);
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_address_taken_in_expr(base, out);
            collect_address_taken_in_expr(index, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_address_taken_in_expr(cond, out);
            collect_address_taken_in_expr(then_expr, out);
            collect_address_taken_in_expr(else_expr, out);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_address_taken_in_expr(arg, out);
            }
        }
        PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(_, _) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::rc::Rc;

    fn u32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }

    fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_owned()),
            rhs,
        }
    }

    fn do_while(body: Vec<PreHirStmt>) -> PreHirStmt {
        PreHirStmt::DoWhile {
            origin: Default::default(),
            body: Rc::new(body),
            cond: PreHirExpr::Var("loop_cond".to_owned()),
        }
    }

    #[test]
    fn hoists_a_pure_assignment_from_a_do_while_prefix() {
        let mut func = PreHirFunction {
            body: vec![do_while(vec![assign(
                "invariant",
                PreHirExpr::Const(7, u32_ty()),
            )])],
            ..Default::default()
        };

        assert!(apply_licm_pass(&mut func));
        assert!(matches!(
            &func.body[..],
            [PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs: PreHirExpr::Const(7, _), .. }, PreHirStmt::DoWhile { body, .. }] if name == "invariant" && body.is_empty()
        ));
    }

    #[test]
    fn does_not_hoist_when_the_target_has_another_definition() {
        let mut func = PreHirFunction {
            body: vec![do_while(vec![
                assign("value", PreHirExpr::Const(1, u32_ty())),
                assign("value", PreHirExpr::Const(2, u32_ty())),
            ])],
            ..Default::default()
        };

        assert!(!apply_licm_pass(&mut func));
        assert!(matches!(&func.body[0], PreHirStmt::DoWhile { body, .. } if body.len() == 2));
    }

    #[test]
    fn does_not_speculate_into_a_maybe_zero_iteration_loop() {
        let mut func = PreHirFunction {
            body: vec![PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Var("loop_cond".to_owned()),
                body: Rc::new(vec![assign("value", PreHirExpr::Const(1, u32_ty()))]),
            }],
            ..Default::default()
        };

        assert!(!apply_licm_pass(&mut func));
        assert!(matches!(&func.body[0], PreHirStmt::While { body, .. } if body.len() == 1));
    }

    #[test]
    fn keeps_a_value_observed_after_the_loop_in_the_loop_body() {
        let mut func = PreHirFunction {
            body: vec![
                do_while(vec![assign("value", PreHirExpr::Const(1, u32_ty()))]),
                PreHirStmt::Return(
                    Some(PreHirExpr::Var("value".to_owned())),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        assert!(!apply_licm_pass(&mut func));
        assert!(matches!(&func.body[0], PreHirStmt::DoWhile { body, .. } if body.len() == 1));
    }

    fn guarded(body: Vec<PreHirStmt>) -> PreHirStmt {
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("guard".to_owned()),
            then_body: Rc::new(body),
            else_body: Rc::new(vec![]),
        }
    }

    /// The pass reaches a loop nested in a branch that sits among plain
    /// statements, and hoists within that branch.
    #[test]
    fn hoists_from_a_loop_nested_in_a_branch() {
        let mut func = PreHirFunction {
            body: vec![
                assign("before", PreHirExpr::Const(0, u32_ty())),
                guarded(vec![do_while(vec![assign(
                    "invariant",
                    PreHirExpr::Const(7, u32_ty()),
                )])]),
                assign("after", PreHirExpr::Const(0, u32_ty())),
            ],
            ..Default::default()
        };

        assert!(apply_licm_pass(&mut func));
        assert!(matches!(
            &func.body[1],
            PreHirStmt::If { then_body, .. } if matches!(
                &then_body[..],
                [PreHirStmt::Assign { .. }, PreHirStmt::DoWhile { body, .. }] if body.is_empty()
            )
        ));
    }

    /// A read after the enclosing branch is a read after the loop: the
    /// liveness handed into the branch must carry it.
    #[test]
    fn keeps_a_value_observed_after_the_enclosing_branch() {
        let mut func = PreHirFunction {
            body: vec![
                assign("before", PreHirExpr::Const(0, u32_ty())),
                guarded(vec![do_while(vec![assign(
                    "value",
                    PreHirExpr::Const(1, u32_ty()),
                )])]),
                assign("after", PreHirExpr::Const(0, u32_ty())),
                PreHirStmt::Return(
                    Some(PreHirExpr::Var("value".to_owned())),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        assert!(!apply_licm_pass(&mut func));
        assert!(matches!(
            &func.body[1],
            PreHirStmt::If { then_body, .. } if matches!(
                &then_body[..],
                [PreHirStmt::DoWhile { body, .. }] if body.len() == 1
            )
        ));
    }

    #[test]
    fn only_hoists_the_unconditional_prefix() {
        let mut func = PreHirFunction {
            body: vec![do_while(vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("guard".to_owned()),
                    then_body: Rc::new(vec![]),
                    else_body: Rc::new(vec![]),
                },
                assign("value", PreHirExpr::Const(1, u32_ty())),
            ])],
            ..Default::default()
        };

        assert!(!apply_licm_pass(&mut func));
        assert!(matches!(&func.body[0], PreHirStmt::DoWhile { body, .. } if body.len() == 2));
    }

    fn field_expr(base: &str, field: &str) -> PreHirExpr {
        PreHirExpr::FieldAccess {
            base: Box::new(PreHirExpr::Var(base.to_owned())),
            field_name: field.to_owned(),
            offset: 0,
            ty: u32_ty(),
        }
    }

    #[test]
    fn does_not_hoist_field_or_index_read_when_base_or_memory_mutated() {
        // 1. `s.f = 2` mutates `s`, so `y = s.f + 1` must stay in the loop.
        let mut field_mut = PreHirFunction {
            body: vec![do_while(vec![
                assign(
                    "y",
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(field_expr("s", "f")),
                        rhs: Box::new(PreHirExpr::Const(1, u32_ty())),
                        ty: u32_ty(),
                    },
                ),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::FieldAccess {
                        base: Box::new(PreHirExpr::Var("s".to_owned())),
                        field_name: "f".to_owned(),
                        offset: 0,
                        ty: u32_ty(),
                    },
                    rhs: PreHirExpr::Const(2, u32_ty()),
                },
            ])],
            ..Default::default()
        };
        assert!(!apply_licm_pass(&mut field_mut));
        assert!(matches!(&field_mut.body[0], PreHirStmt::DoWhile { .. }));

        // 2. `arr[0] = 2` mutates `arr`, so `y = arr[i]` must stay in the loop.
        let mut index_mut = PreHirFunction {
            body: vec![do_while(vec![
                assign(
                    "y",
                    PreHirExpr::Index {
                        base: Box::new(PreHirExpr::Var("arr".to_owned())),
                        index: Box::new(PreHirExpr::Var("i".to_owned())),
                        elem_ty: u32_ty(),
                    },
                ),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Index {
                        base: Box::new(PreHirExpr::Var("arr".to_owned())),
                        index: Box::new(PreHirExpr::Const(0, u32_ty())),
                        elem_ty: u32_ty(),
                    },
                    rhs: PreHirExpr::Const(2, u32_ty()),
                },
            ])],
            ..Default::default()
        };
        assert!(!apply_licm_pass(&mut index_mut));
        assert!(matches!(&index_mut.body[0], PreHirStmt::DoWhile { .. }));

        // 3. `*p = 2` or call in body blocks `y = s.f + 1`.
        let mut call_mut = PreHirFunction {
            body: vec![do_while(vec![
                assign("y", field_expr("s", "f")),
                PreHirStmt::Expr(
                    PreHirExpr::Call {
                        origin: None,
                        target: "helper".to_owned(),
                        args: vec![],
                        ty: u32_ty(),
                    },
                    Default::default(),
                ),
            ])],
            ..Default::default()
        };
        assert!(!apply_licm_pass(&mut call_mut));
        assert!(matches!(&call_mut.body[0], PreHirStmt::DoWhile { .. }));

        // Positive control: `s.f` read WITH ONLY pure local updates still hoists.
        let mut positive = PreHirFunction {
            body: vec![do_while(vec![
                assign("y", field_expr("s", "f")),
                assign(
                    "i",
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Var("i".to_owned())),
                        rhs: Box::new(PreHirExpr::Const(1, u32_ty())),
                        ty: u32_ty(),
                    },
                ),
            ])],
            ..Default::default()
        };
        assert!(apply_licm_pass(&mut positive));
        assert!(matches!(
            &positive.body[0],
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } if name == "y"
        ));
    }

    #[test]
    fn does_not_hoist_address_taken_operand_or_target_across_deref_or_call() {
        // 1. Address-taken operand `a`: `p = &a; do { x = a + 1; *p = 2; } while (...)`.
        let mut aliased_operand = PreHirFunction {
            body: vec![
                assign("p", PreHirExpr::AddressOfLocal("a".to_owned())),
                do_while(vec![
                    assign(
                        "x",
                        PreHirExpr::Binary {
                            op: PreHirBinaryOp::Add,
                            lhs: Box::new(PreHirExpr::Var("a".to_owned())),
                            rhs: Box::new(PreHirExpr::Const(1, u32_ty())),
                            ty: u32_ty(),
                        },
                    ),
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Deref {
                            ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                            ty: u32_ty(),
                        },
                        rhs: PreHirExpr::Const(2, u32_ty()),
                    },
                ]),
            ],
            ..Default::default()
        };
        assert!(!apply_licm_pass(&mut aliased_operand));
        assert!(matches!(
            &aliased_operand.body[1],
            PreHirStmt::DoWhile { body, .. } if body.len() == 2
        ));

        // 2. Address-taken target `y`: `p = &y; do { y = 1; *p = 2; } while (...)`.
        let mut aliased_target = PreHirFunction {
            body: vec![
                assign("p", PreHirExpr::AddressOfLocal("y".to_owned())),
                do_while(vec![
                    assign("y", PreHirExpr::Const(1, u32_ty())),
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Deref {
                            ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                            ty: u32_ty(),
                        },
                        rhs: PreHirExpr::Const(2, u32_ty()),
                    },
                ]),
            ],
            ..Default::default()
        };
        assert!(!apply_licm_pass(&mut aliased_target));
        assert!(matches!(
            &aliased_target.body[1],
            PreHirStmt::DoWhile { body, .. } if body.len() == 2
        ));

        // 3. Call in `DoWhile.cond` mutating address-taken `a` must also block hoisting.
        let mut call_in_cond = PreHirFunction {
            body: vec![
                assign("p", PreHirExpr::AddressOfLocal("a".to_owned())),
                PreHirStmt::DoWhile {
                    origin: Default::default(),
                    body: Rc::new(vec![assign("x", PreHirExpr::Var("a".to_owned()))]),
                    cond: PreHirExpr::Call {
                        origin: None,
                        target: "step".to_owned(),
                        args: vec![PreHirExpr::Var("p".to_owned())],
                        ty: u32_ty(),
                    },
                },
            ],
            ..Default::default()
        };
        assert!(!apply_licm_pass(&mut call_in_cond));
    }

    #[test]
    fn aggregate_base_writes_block_hoisting_a_read_of_the_base() {
        // `s` is not address-taken, so only the lvalue-base def (not the
        // memory-write gate) says the store changes what `t = s` reads.
        let field_store = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::FieldAccess {
                base: Box::new(PreHirExpr::Var("s".to_owned())),
                field_name: "f".to_owned(),
                offset: 0,
                ty: u32_ty(),
            },
            rhs: PreHirExpr::Const(1, u32_ty()),
        };
        let index_store = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Index {
                base: Box::new(PreHirExpr::Var("s".to_owned())),
                index: Box::new(PreHirExpr::Const(0, u32_ty())),
                elem_ty: u32_ty(),
            },
            rhs: PreHirExpr::Const(1, u32_ty()),
        };
        for store in [field_store, index_store] {
            let mut func = PreHirFunction {
                body: vec![do_while(vec![
                    assign("t", PreHirExpr::Var("s".to_owned())),
                    store,
                ])],
                ..Default::default()
            };
            assert!(!apply_licm_pass(&mut func), "{:#?}", func.body);
        }
    }

    /// `do { y = g; writer(); } while (loop_cond);` reads `g` anew on every
    /// iteration, since the call or store may write it. A body FCS nested
    /// keeps the read in the loop.
    #[test]
    fn a_read_of_a_global_is_not_hoisted_out_of_a_loop_that_may_write_it() {
        let call = PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: "writer".to_owned(),
                args: Vec::new(),
                ty: u32_ty(),
            },
            Default::default(),
        );
        let store = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                ty: u32_ty(),
            },
            rhs: PreHirExpr::Const(0, u32_ty()),
        };
        for write in [call, store] {
            // (`g` is storage, the body is one FCS nested) -> the read moves
            for (g_is_global, calls_change_storage, hoisted) in [
                (true, true, false),
                (false, true, true),
                (true, false, true),
            ] {
                let mut func = PreHirFunction {
                    body: vec![do_while(vec![
                        assign("y", PreHirExpr::Var("g".to_owned())),
                        write.clone(),
                    ])],
                    ..Default::default()
                };
                let changed = crate::pipeline::with_storage_context(
                    g_is_global,
                    calls_change_storage,
                    || apply_licm_pass(&mut func),
                );
                assert_eq!(
                    changed, hoisted,
                    "global {g_is_global}, decided {calls_change_storage}: {:#?}",
                    func.body
                );
            }
        }
    }

    /// The pass as it was before the suffix liveness became lazy: the set is
    /// folded for every statement that has a body, before recursing into it.
    /// `use_enclosing` off drops what is live after the enclosing list, to
    /// count how often that part decides anything.
    fn hoist_eagerly(
        stmts: &mut Vec<PreHirStmt>,
        inherited: &HashSet<String>,
        address_taken: &HashSet<String>,
        use_enclosing: bool,
    ) -> bool {
        let live_after_index = |stmts: &[PreHirStmt], index: usize| {
            let mut live_after = if use_enclosing {
                inherited.clone()
            } else {
                HashSet::default()
            };
            live_after.extend(
                LivenessTransfer::for_stmts(&stmts[index + 1..])
                    .uses_before_definition()
                    .map(str::to_owned),
            );
            live_after
        };
        let mut changed = false;
        for idx in 0..stmts.len() {
            if !has_nested_body(&stmts[idx]) {
                continue;
            }
            let live_after = live_after_index(stmts, idx);
            let mut recurse = |body: &mut Rc<Vec<PreHirStmt>>| {
                changed |= hoist_eagerly(
                    Rc::make_mut(body),
                    &live_after,
                    address_taken,
                    use_enclosing,
                );
            };
            match &mut stmts[idx] {
                PreHirStmt::While { body, .. }
                | PreHirStmt::DoWhile { body, .. }
                | PreHirStmt::For { body, .. }
                | PreHirStmt::Block(body) => recurse(body),
                PreHirStmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    recurse(then_body);
                    recurse(else_body);
                }
                PreHirStmt::Switch { cases, default, .. } => {
                    for case in cases.iter_mut() {
                        recurse(&mut case.body);
                    }
                    recurse(default);
                }
                _ => {}
            }
        }
        let mut i = 0;
        while i < stmts.len() {
            let hoisted = match &stmts[i] {
                PreHirStmt::DoWhile { .. } => {
                    let live_after = live_after_index(stmts, i);
                    extract_invariants_from_loop(&mut stmts[i], &live_after, address_taken)
                }
                _ => vec![],
            };
            if !hoisted.is_empty() {
                let insert_pos = i;
                for (offset, stmt) in hoisted.into_iter().enumerate() {
                    stmts.insert(insert_pos + offset, stmt);
                    i += 1;
                }
                changed = true;
            }
            i += 1;
        }
        changed
    }

    struct Lcg(u64);

    impl Lcg {
        fn below(&mut self, bound: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((self.0 >> 33) as usize) % bound
        }

        fn name(&mut self) -> String {
            ["a", "b", "c", "d", "e"][self.below(5)].to_owned()
        }
    }

    fn random_list(rng: &mut Lcg, depth: usize) -> Vec<PreHirStmt> {
        let len = rng.below(4) + usize::from(depth == 0);
        (0..len).map(|_| random_stmt(rng, depth)).collect()
    }

    fn random_stmt(rng: &mut Lcg, depth: usize) -> PreHirStmt {
        let kind = if depth >= 3 {
            rng.below(3)
        } else {
            rng.below(11)
        };
        let var = |rng: &mut Lcg| PreHirExpr::Var(rng.name());
        match kind {
            0 => assign(&rng.name(), PreHirExpr::Const(7, u32_ty())),
            1 => {
                let target = rng.name();
                assign(&target, var(rng))
            }
            2 => PreHirStmt::Expr(var(rng), Default::default()),
            3 | 4 | 5 => {
                // A loop that starts with something hoistable.
                let mut body = vec![assign(&rng.name(), PreHirExpr::Const(1, u32_ty()))];
                body.extend(random_list(rng, depth + 1));
                do_while(body)
            }
            6 => PreHirStmt::If {
                origin: Default::default(),
                cond: var(rng),
                then_body: Rc::new(random_list(rng, depth + 1)),
                else_body: Rc::new(random_list(rng, depth + 1)),
            },
            7 => PreHirStmt::While {
                origin: Default::default(),
                cond: var(rng),
                body: Rc::new(random_list(rng, depth + 1)),
            },
            8 => PreHirStmt::Block(Rc::new(random_list(rng, depth + 1))),
            9 => PreHirStmt::Switch {
                origin: Default::default(),
                expr: var(rng),
                cases: vec![
                    PreHirSwitchCase {
                        values: vec![0],
                        body: Rc::new(random_list(rng, depth + 1)),
                    },
                    PreHirSwitchCase {
                        values: vec![1],
                        body: Rc::new(random_list(rng, depth + 1)),
                    },
                ],
                default: Rc::new(random_list(rng, depth + 1)),
            },
            _ => PreHirStmt::For {
                origin: Default::default(),
                init: None,
                cond: Some(var(rng)),
                update: None,
                body: Rc::new(random_list(rng, depth + 1)),
            },
        }
    }

    /// Asking for the suffix liveness only when a loop needs it hoists exactly
    /// what folding it for every statement with a body hoisted.
    #[test]
    fn lazy_suffix_liveness_hoists_what_the_eager_fold_hoisted() {
        let mut rng = Lcg(0x5eed_1e55);
        let (mut hoisting, mut decided_by_enclosing, mut asked_enclosing) = (0, 0, 0);
        for case in 0..600 {
            let body = random_list(&mut rng, 0);
            let address_taken = HashSet::default();

            let mut eager = body.clone();
            let eager_changed =
                hoist_eagerly(&mut eager, &HashSet::default(), &address_taken, true);
            let mut blind = body.clone();
            hoist_eagerly(&mut blind, &HashSet::default(), &address_taken, false);

            let mut func = PreHirFunction {
                body,
                ..Default::default()
            };
            SUFFIX_FOLDS.with(|folds| folds.set(0));
            let changed = apply_licm_pass(&mut func);

            assert_eq!(changed, eager_changed, "case {case}");
            assert_eq!(func.body, eager, "case {case}");
            hoisting += usize::from(changed);
            decided_by_enclosing += usize::from(blind != eager);
            asked_enclosing += usize::from(SUFFIX_FOLDS.with(std::cell::Cell::get) > 1);
        }
        assert!(hoisting >= 150, "only {hoisting} cases hoist");
        assert!(
            decided_by_enclosing >= 40,
            "what is live after the enclosing list decided only {decided_by_enclosing} cases"
        );
        assert!(asked_enclosing >= 150, "only {asked_enclosing} cases asked");
    }

    fn folds_of(body: Vec<PreHirStmt>) -> usize {
        let mut func = PreHirFunction {
            body,
            ..Default::default()
        };
        SUFFIX_FOLDS.with(|folds| folds.set(0));
        apply_licm_pass(&mut func);
        SUFFIX_FOLDS.with(std::cell::Cell::get)
    }

    /// No loop that can give up an invariant, no suffix folded: branches and
    /// zero-trip loops, however nested, never ask what is live after them.
    #[test]
    fn a_body_without_a_do_while_folds_no_suffix() {
        let leaf = || vec![assign("value", PreHirExpr::Const(1, u32_ty()))];
        let nested = guarded(vec![
            guarded(leaf()),
            PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Var("loop_cond".to_owned()),
                body: Rc::new(vec![guarded(leaf()), PreHirStmt::Block(Rc::new(leaf()))]),
            },
        ]);
        let body = vec![nested.clone(), nested.clone(), nested];
        assert_eq!(folds_of(body), 0);
    }

    /// One loop two branches deep folds its own suffix and the suffix of each
    /// enclosing statement once; its sibling branches fold nothing.
    #[test]
    fn a_nested_do_while_folds_only_the_suffixes_that_enclose_it() {
        let leaf = || vec![assign("value", PreHirExpr::Const(1, u32_ty()))];
        let with_loop = guarded(vec![
            guarded(leaf()),
            guarded(vec![do_while(leaf()), guarded(leaf())]),
            guarded(leaf()),
        ]);
        let body = vec![guarded(leaf()), with_loop, guarded(leaf())];
        // The loop's own suffix, the inner branch's and the outer branch's.
        assert_eq!(folds_of(body), 3);
    }
}
