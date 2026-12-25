use crate::analysis::defuse::{DefUseMap, collect_address_taken_locals, collect_expr_vars};
use crate::analysis::liveness::LivenessTransfer;
use crate::cleanup::{expr_has_side_effects, expr_reads_memory, stmt_may_write_memory};
use crate::global_opt::collect_written_vars;
/// x86 EFLAGS condition-code recovery pass.
///
/// After HIR building, branch conditions that reference raw flag variables
/// (`cf`, `zf`, `sf`, `of`, `pf`) are recovered into high-level comparisons
/// using the 16 x86 Jcc semantics:
///
/// | Jcc   | Raw HIR condition   | Recovered            |
/// |-------|---------------------|----------------------|
/// | JE    | `zf`                | `a == b`             |
/// | JNE   | `!zf`               | `a != b`             |
/// | JB    | `cf`                | `a < b` (unsigned)   |
/// | JAE   | `!cf`               | `a >= b` (unsigned)  |
/// | JBE   | `cf \|\| zf`        | `a <= b` (unsigned)  |
/// | JA    | `!cf && !zf`        | `a > b`  (unsigned)  |
/// | JL    | `sf != of`          | `a < b`  (signed)    |
/// | JGE   | `sf == of`          | `a >= b` (signed)    |
/// | JLE   | `zf \|\| sf != of`  | `a <= b` (signed)    |
/// | JG    | `!zf && sf == of`   | `a > b`  (signed)    |
/// | JS    | `sf`                | `result < 0`         |
/// | JNS   | `!sf`               | `result >= 0`        |
/// | JO    | `of`                | (overflow)           |
/// | JNO   | `!of`               | (!overflow)          |
/// | JP    | `pf`                | (parity)             |
/// | JNP   | `!pf`               | (!parity)            |
///
/// Algorithm:
/// 1. Walk straight-line statement streams with a local reaching-definition map
///    for raw flags. Conditions use the most recent flag definitions in that
///    stream. Labels and terminating control-flow statements clear the map so
///    definitions never cross a possible non-linear predecessor. A recorded
///    definition is a snapshot of an expression, so it is also dropped as soon
///    as anything that expression reads may have been written
///    (`kill_clobbered_defs`): substituting it past that point would read the
///    new value where the flag held the old one.
/// 2. Also keep the older single-definition scan as a whole-function fallback
///    for already-structured shapes where a flag has only one definition. It
///    has no notion of position, so it only takes definitions whose value
///    cannot depend on where they are evaluated
///    (`definition_is_position_independent`).
/// 3. Reconstruct the high-level expression using the flag definitions.
/// 4. Return `true` if any substitution was made (caller re-runs cleanup passes).
use crate::prelude::*;
use crate::{HashMap, HashSet};

/// x86 EFLAGS variable names produced by `arch::x86::unique_x86_register_name`.
const FLAG_NAMES: &[&str] = &["cf", "pf", "af", "zf", "sf", "of"];

/// The flag register a variable names: the bare register (`zf`) or one of
/// its SSA versions (`zf.1`). Anything else -- `of_count`, a DWARF local
/// named `cy_index` -- is an ordinary variable.
fn flag_family(name: &str) -> Option<&str> {
    let (base, version) = match name.split_once('.') {
        Some((base, version)) => (base, Some(version)),
        None => (name, None),
    };
    if version.is_some_and(|v| v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    matches!(
        base,
        "cf" | "pf"
            | "af"
            | "zf"
            | "sf"
            | "of"
            | "ng"
            | "zr"
            | "cy"
            | "ov"
            | "tmpng"
            | "tmpzr"
            | "tmpcy"
            | "tmpov"
    )
    .then_some(base)
}

fn is_flag_var(name: &str) -> bool {
    flag_family(name).is_some()
}

// ── Phase 1: Definition scan ──────────────────────────────────────────────────

/// Count how many times each flag variable is assigned in the entire body.
fn count_flag_defs(stmts: &[PreHirStmt], counts: &mut HashMap<String, usize>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } if is_flag_var(name) => {
                *counts.entry(name.clone()).or_insert(0) += 1;
            }
            PreHirStmt::Block(body) => count_flag_defs(body, counts),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                count_flag_defs(then_body, counts);
                count_flag_defs(else_body, counts);
            }
            PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                count_flag_defs(body, counts)
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    count_flag_defs(std::slice::from_ref(init.as_ref()), counts);
                }
                count_flag_defs(body, counts);
                if let Some(update) = update {
                    count_flag_defs(std::slice::from_ref(update.as_ref()), counts);
                }
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    count_flag_defs(&case.body, counts);
                }
                count_flag_defs(default, counts);
            }
            _ => {}
        }
    }
}

/// Every flag variable the body assigns.
pub(crate) fn assigned_flag_vars(stmts: &[PreHirStmt]) -> HashSet<String> {
    let mut counts = HashMap::default();
    count_flag_defs(stmts, &mut counts);
    counts.into_keys().collect()
}

/// Collect definitions for flags that have exactly ONE assignment in the body.
fn collect_single_defs(stmts: &[PreHirStmt]) -> HashMap<String, PreHirExpr> {
    // First pass: count assignments per flag.
    let mut counts: HashMap<String, usize> = HashMap::default();
    count_flag_defs(stmts, &mut counts);

    // Only retain singly-defined flags (conservative correctness).
    let single: crate::HashSet<String> = counts
        .into_iter()
        .filter(|(_, c)| *c == 1)
        .map(|(k, _)| k)
        .collect();

    if single.is_empty() {
        return HashMap::default();
    }

    // Second pass: collect the actual definition expressions.
    let mut defs: HashMap<String, PreHirExpr> = HashMap::default();
    collect_defs_for(stmts, &single, &mut defs);
    defs
}

fn collect_defs_for(
    stmts: &[PreHirStmt],
    wanted: &crate::HashSet<String>,
    defs: &mut HashMap<String, PreHirExpr>,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } if wanted.contains(name.as_str()) => {
                defs.entry(name.clone()).or_insert_with(|| rhs.clone());
            }
            PreHirStmt::Block(body) => collect_defs_for(body, wanted, defs),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_defs_for(then_body, wanted, defs);
                collect_defs_for(else_body, wanted, defs);
            }
            PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                collect_defs_for(body, wanted, defs)
            }
            PreHirStmt::For { body, .. } => collect_defs_for(body, wanted, defs),
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_defs_for(&case.body, wanted, defs);
                }
                collect_defs_for(default, wanted, defs);
            }
            _ => {}
        }
    }
}

// ── Phase 2: Pattern extraction helpers ──────────────────────────────────────

/// Extract `(a, b)` from `__sborrow(a, b)`, `__scarry(a, b)`, or `__overflow(a, b)`.
fn extract_sborrow_args(expr: &PreHirExpr) -> Option<(PreHirExpr, PreHirExpr)> {
    if let PreHirExpr::Call { target, args, .. } = expr {
        if (target == "__sborrow" || target == "__scarry" || target == "__overflow")
            && args.len() >= 2
        {
            return Some((args[0].clone(), args[1].clone()));
        }
    }
    None
}

/// Extract `(a, b)` from `a < b` (unsigned Lt).
fn extract_lt_args(expr: &PreHirExpr) -> Option<(PreHirExpr, PreHirExpr)> {
    if let PreHirExpr::Binary {
        op: PreHirBinaryOp::Lt,
        lhs,
        rhs,
        ..
    } = expr
    {
        return Some((*lhs.clone(), *rhs.clone()));
    }
    None
}

/// Extract `(a, b)` from `a == b`.
fn extract_eq_args(expr: &PreHirExpr) -> Option<(PreHirExpr, PreHirExpr)> {
    if let PreHirExpr::Binary {
        op: PreHirBinaryOp::Eq,
        lhs,
        rhs,
        ..
    } = expr
    {
        return Some((*lhs.clone(), *rhs.clone()));
    }
    None
}

// ── Phase 3: Condition pattern matching ──────────────────────────────────────

/// Check whether `expr` is `Var(flag)`.
fn is_flag_expr(expr: &PreHirExpr, flag: &str) -> bool {
    matches!(expr, PreHirExpr::Var(n) if flag_family(n) == Some(flag))
}

/// Check whether `expr` is `!Var(flag)`.
fn is_not_flag(expr: &PreHirExpr, flag: &str) -> bool {
    matches!(expr, PreHirExpr::Unary { op: PreHirUnaryOp::Not, expr: inner, .. }
             if is_flag_expr(inner, flag))
}

/// Check whether `expr` is `Var(sf) == Var(of)` or `Var(of) == Var(sf)`.
fn is_sf_eq_of(expr: &PreHirExpr) -> bool {
    matches!(expr,
        PreHirExpr::Binary { op: PreHirBinaryOp::Eq, lhs, rhs, .. }
        if (is_flag_expr(lhs, "sf") && is_flag_expr(rhs, "of"))
            || (is_flag_expr(lhs, "of") && is_flag_expr(rhs, "sf")))
}

/// Check whether `expr` is `Var(sf) != Var(of)` or `Var(of) != Var(sf)`.
fn is_sf_ne_of(expr: &PreHirExpr) -> bool {
    matches!(expr,
        PreHirExpr::Binary { op: PreHirBinaryOp::Ne, lhs, rhs, .. }
        if (is_flag_expr(lhs, "sf") && is_flag_expr(rhs, "of"))
            || (is_flag_expr(lhs, "of") && is_flag_expr(rhs, "sf")))
}

/// Lookup a flag variable in `defs` matching flag name prefix case-insensitively.
/// The definition of `flag` (a full name, or a bare family such as `of`).
/// A bare family resolves only when exactly one version of it is defined:
/// with several, HashMap order would decide which one pairs with the
/// condition, so the rewrite is refused instead.
fn get_flag_def<'a>(defs: &'a HashMap<String, PreHirExpr>, flag: &str) -> Option<&'a PreHirExpr> {
    if let Some(def) = defs.get(flag) {
        return Some(def);
    }
    let mut versions = defs
        .iter()
        .filter(|(name, _)| flag_family(name) == Some(flag))
        .map(|(_, def)| def);
    let only = versions.next()?;
    versions.next().is_none().then_some(only)
}

/// Helper: build `Binary { op, lhs, rhs, ty: Bool }`.
fn bool_binary(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: NirType::Bool,
    }
}

/// Substitute any raw flag `Var` references in `expr` with their definitions.
/// Returns `Some(new_expr)` if any substitution occurred, `None` otherwise.
fn substitute_single_flags(
    expr: &PreHirExpr,
    defs: &HashMap<String, PreHirExpr>,
) -> Option<PreHirExpr> {
    match expr {
        PreHirExpr::Var(name) if is_flag_var(name) => get_flag_def(defs, name).cloned(),
        PreHirExpr::Unary {
            op,
            expr: inner,
            ty,
        } => substitute_single_flags(inner, defs).map(|new_inner| PreHirExpr::Unary {
            op: *op,
            expr: Box::new(new_inner),
            ty: ty.clone(),
        }),
        PreHirExpr::Binary { op, lhs, rhs, ty } => {
            let new_lhs = substitute_single_flags(lhs, defs);
            let new_rhs = substitute_single_flags(rhs, defs);
            if new_lhs.is_some() || new_rhs.is_some() {
                Some(PreHirExpr::Binary {
                    op: *op,
                    lhs: Box::new(new_lhs.unwrap_or_else(|| *lhs.clone())),
                    rhs: Box::new(new_rhs.unwrap_or_else(|| *rhs.clone())),
                    ty: ty.clone(),
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Try to recover a high-level comparison from a condition that references
/// raw x86 flag variables. Returns `Some(recovered)` on success.
pub(super) fn try_recover_flag_condition(
    cond: &PreHirExpr,
    defs: &HashMap<String, PreHirExpr>,
) -> Option<PreHirExpr> {
    // ── JL / JGE: signed SF != OF / SF == OF ──────────────────────────────
    // JL (signed less than): SF != OF → a < b (signed)
    if is_sf_ne_of(cond) {
        if let Some(of_def) = get_flag_def(defs, "of") {
            if let Some((a, b)) = extract_sborrow_args(of_def) {
                return Some(bool_binary(PreHirBinaryOp::SLt, a, b));
            }
        }
    }
    // JGE (signed greater or equal): SF == OF → a >= b (signed) = !(a < b)
    if is_sf_eq_of(cond) {
        if let Some(of_def) = get_flag_def(defs, "of") {
            if let Some((a, b)) = extract_sborrow_args(of_def) {
                return Some(PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: Box::new(bool_binary(PreHirBinaryOp::SLt, a, b)),
                    ty: NirType::Bool,
                });
            }
        }
    }

    // ── JLE / JG: zf + sf/of ─────────────────────────────────────────────
    // JLE (signed <=): ZF=1 OR (SF != OF) → a <= b signed
    // Try: LogicalOr(zf, sf_ne_of) or LogicalOr(sf_ne_of, zf)
    if let PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalOr | PreHirBinaryOp::Or,
        lhs,
        rhs,
        ..
    } = cond
    {
        let (lhs, rhs) = (lhs.as_ref(), rhs.as_ref());
        if (is_flag_expr(lhs, "zf") && is_sf_ne_of(rhs))
            || (is_sf_ne_of(lhs) && is_flag_expr(rhs, "zf"))
        {
            if let Some(of_def) = get_flag_def(defs, "of") {
                if let Some((a, b)) = extract_sborrow_args(of_def) {
                    return Some(bool_binary(PreHirBinaryOp::SLe, a, b));
                }
            }
        }
        // JBE (unsigned <=): CF=1 OR ZF=1 → a <= b unsigned
        if (is_flag_expr(lhs, "cf") && is_flag_expr(rhs, "zf"))
            || (is_flag_expr(lhs, "zf") && is_flag_expr(rhs, "cf"))
        {
            if let Some(cf_def) = get_flag_def(defs, "cf") {
                if let Some((a, b)) = extract_lt_args(cf_def) {
                    return Some(bool_binary(PreHirBinaryOp::Le, a, b));
                }
            }
        }
    }

    // JG (signed >): !ZF AND (SF == OF) → a > b signed = b < a
    // Try: LogicalAnd(!zf, sf_eq_of) or LogicalAnd(sf_eq_of, !zf)
    if let PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalAnd | PreHirBinaryOp::And,
        lhs,
        rhs,
        ..
    } = cond
    {
        let (lhs, rhs) = (lhs.as_ref(), rhs.as_ref());
        if (is_not_flag(lhs, "zf") && is_sf_eq_of(rhs))
            || (is_sf_eq_of(lhs) && is_not_flag(rhs, "zf"))
        {
            if let Some(of_def) = get_flag_def(defs, "of") {
                if let Some((a, b)) = extract_sborrow_args(of_def) {
                    // a > b signed = b < a signed
                    return Some(bool_binary(PreHirBinaryOp::SLt, b, a));
                }
            }
        }
        // JA (unsigned >): !CF AND !ZF → a > b unsigned = b < a
        if (is_not_flag(lhs, "cf") && is_not_flag(rhs, "zf"))
            || (is_not_flag(lhs, "zf") && is_not_flag(rhs, "cf"))
        {
            if let Some(cf_def) = get_flag_def(defs, "cf") {
                if let Some((a, b)) = extract_lt_args(cf_def) {
                    // a > b unsigned = b < a
                    return Some(bool_binary(PreHirBinaryOp::Lt, b, a));
                }
            }
        }
    }

    // ── Single-flag substitution ──────────────────────────────────────────
    // For any remaining flag var references, substitute definitions directly.
    // The existing normalizer will further simplify (e.g. !(a==b) → a!=b).
    substitute_single_flags(cond, defs)
}

// ── Phase 4: Walk statements ──────────────────────────────────────────────────

fn recover_in_cond(cond: &mut PreHirExpr, defs: &HashMap<String, PreHirExpr>, changed: &mut bool) {
    if let Some(recovered) = try_recover_flag_condition(cond, defs) {
        *cond = recovered;
        *changed = true;
        // Re-normalize the substituted expression.
        super::super::pipeline::normalize_expr(cond);
    }
}

fn recover_in_stmts_box(
    stmt: &mut Box<PreHirStmt>,
    defs: &HashMap<String, PreHirExpr>,
    changed: &mut bool,
) {
    let mut tmp = vec![*stmt.clone()];
    recover_in_stmts(&mut tmp, defs, changed);
    if let Some(s) = tmp.into_iter().next() {
        **stmt = s;
    }
}

fn recover_in_stmts(
    stmts: &mut Vec<PreHirStmt>,
    defs: &HashMap<String, PreHirExpr>,
    changed: &mut bool,
) {
    for stmt in stmts.iter_mut() {
        match stmt {
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                recover_in_cond(cond, defs, changed);
                recover_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    defs,
                    changed,
                );
                recover_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    defs,
                    changed,
                );
            }
            PreHirStmt::While { cond, body, .. } => {
                recover_in_cond(cond, defs, changed);
                recover_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    defs,
                    changed,
                );
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                recover_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    defs,
                    changed,
                );
                recover_in_cond(cond, defs, changed);
            }
            PreHirStmt::For {
                cond,
                body,
                init,
                update,
                ..
            } => {
                if let Some(c) = cond {
                    recover_in_cond(c, defs, changed);
                }
                if let Some(i) = init {
                    recover_in_stmts_box(i, defs, changed);
                }
                if let Some(u) = update {
                    recover_in_stmts_box(u, defs, changed);
                }
                recover_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    defs,
                    changed,
                );
            }
            PreHirStmt::Block(body) => recover_in_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                defs,
                changed,
            ),
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases.iter_mut() {
                    recover_in_stmts(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        defs,
                        changed,
                    );
                }
                recover_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    defs,
                    changed,
                );
            }
            _ => {}
        }
    }
}

/// Substitute reaching flag-var reads inside a plain *value* position (an
/// assignment RHS, a `return`/statement expression, ...) -- as opposed to
/// [`recover_in_cond`], which only handles actual branch/loop conditions.
/// Raw flags read as ordinary 0/1 values (GCC/Clang's "materialize a flag
/// into a register" idiom, e.g. `x = -(uint)zf;`) never went through any
/// condition path at all, so without this they're left as opaque `Var`
/// references forever.
fn recover_flag_value_use(
    expr: &mut PreHirExpr,
    defs: &HashMap<String, PreHirExpr>,
    changed: &mut bool,
) {
    if let Some(substituted) = substitute_single_flags(expr, defs) {
        *expr = substituted;
        *changed = true;
        super::super::pipeline::normalize_expr(expr);
    }
}

/// What executing a statement may change underneath a recorded flag
/// definition.
struct Clobbers {
    /// Variables the statement may assign, including locals whose address it
    /// hands to a call.
    vars: HashSet<String>,
    /// Whether it may write memory.
    memory: bool,
    /// Whether control can enter it at a label, from somewhere other than
    /// the statement before it.
    side_entry: bool,
}

fn stmt_clobbers_list(stmts: &[&PreHirStmt]) -> Clobbers {
    let mut vars = HashSet::default();
    let mut memory = false;
    let mut side_entry = false;
    for stmt in stmts {
        let slice = std::slice::from_ref(*stmt);
        collect_written_vars(slice, &mut vars);
        if let PreHirStmt::While { cond, .. } | PreHirStmt::DoWhile { cond, .. } = stmt {
            let cond_stmt = PreHirStmt::Expr(cond.clone(), Default::default());
            collect_written_vars(std::slice::from_ref(&cond_stmt), &mut vars);
            memory |= expr_has_side_effects(cond);
        }
        memory |= stmt_may_write_memory(stmt);
        side_entry |= contains_label(slice);
    }
    Clobbers {
        vars,
        memory,
        side_entry,
    }
}

fn stmt_clobbers(stmt: &PreHirStmt) -> Clobbers {
    stmt_clobbers_list(&[stmt])
}

pub(crate) fn contains_label(stmts: &[PreHirStmt]) -> bool {
    stmts.iter().any(|stmt| match stmt {
        PreHirStmt::Label(_) => true,
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => contains_label(body),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => contains_label(then_body) || contains_label(else_body),
        PreHirStmt::For {
            init, update, body, ..
        } => {
            init.as_deref()
                .is_some_and(|stmt| contains_label(std::slice::from_ref(stmt)))
                || update
                    .as_deref()
                    .is_some_and(|stmt| contains_label(std::slice::from_ref(stmt)))
                || contains_label(body)
        }
        PreHirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|case| contains_label(&case.body)) || contains_label(default)
        }
        _ => false,
    })
}

/// Drop every recorded definition `clobbers` may have invalidated.
///
/// A definition is a snapshot: substituting it at a later use re-evaluates
/// its expression there, which is the flag's value only while nothing the
/// expression reads has been written in between. `cmp r0, #1; movne r0, #1;
/// moveq r0, #0` is the shape that needs this: the second predicate tests
/// the flags of the compare, not the register the first one just replaced.
///
/// `escaped` are the locals whose address is taken somewhere in the
/// function; a memory write may reach those without naming them.
fn kill_clobbered_defs(
    defs: &mut HashMap<String, PreHirExpr>,
    clobbers: &Clobbers,
    escaped: &HashSet<String>,
) {
    if clobbers.side_entry {
        defs.clear();
        return;
    }
    if clobbers.vars.is_empty() && !clobbers.memory {
        return;
    }
    defs.retain(|flag, def| {
        if clobbers.vars.contains(flag) {
            return false;
        }
        let mut reads = HashSet::default();
        collect_expr_vars(def, &mut reads);
        if reads.iter().any(|name| clobbers.vars.contains(name)) {
            return false;
        }
        !(clobbers.memory
            && (expr_reads_memory(def) || reads.iter().any(|name| escaped.contains(name))))
    });
}

/// Whether evaluating a flag definition a second time would repeat an
/// effect. The overflow primitives this pass reads comparisons out of
/// (`extract_sborrow_args`) are computations under every name it accepts.
fn flag_def_has_effects(def: &PreHirExpr) -> bool {
    match def {
        PreHirExpr::Call { args, .. } if extract_sborrow_args(def).is_some() => {
            args.iter().any(expr_has_side_effects)
        }
        _ => expr_has_side_effects(def),
    }
}

/// Whether `rhs` can be recorded as the definition of `flag`: evaluating it
/// again must be free, and it must not describe the flag in terms of the
/// value the flag held before the assignment.
fn is_recordable_flag_def(flag: &str, rhs: &PreHirExpr) -> bool {
    if flag_def_has_effects(rhs) {
        return false;
    }
    let mut reads = HashSet::default();
    collect_expr_vars(rhs, &mut reads);
    !reads.contains(flag)
}

fn recover_in_stmts_with_reaching_defs(
    stmts: &mut Vec<PreHirStmt>,
    defs: &mut HashMap<String, PreHirExpr>,
    escaped: &HashSet<String>,
    changed: &mut bool,
) {
    for stmt in stmts.iter_mut() {
        // Taken before the statement is rewritten: substitution changes what
        // a statement reads, never what it writes. With nothing recorded
        // there is nothing to invalidate.
        let clobbers = (!defs.is_empty()).then(|| stmt_clobbers(stmt));
        // A loop body runs again after itself and a switch arm can be
        // entered from the arm above it, so what they clobber is already
        // in effect at their own entry.
        if let (
            Some(clobbers),
            PreHirStmt::While { .. }
            | PreHirStmt::DoWhile { .. }
            | PreHirStmt::For { .. }
            | PreHirStmt::Switch { .. },
        ) = (&clobbers, &*stmt)
        {
            kill_clobbered_defs(defs, clobbers, escaped);
        }
        let mut new_def = None;
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } if is_flag_var(name) => {
                recover_flag_value_use(rhs, defs, changed);
                if is_recordable_flag_def(name, rhs) {
                    new_def = Some((name.clone(), rhs.clone()));
                }
            }
            PreHirStmt::Assign { lhs, rhs, .. } => {
                match lhs {
                    PreHirLValue::Deref { ptr, .. } => recover_flag_value_use(ptr, defs, changed),
                    PreHirLValue::Index { base, index, .. } => {
                        recover_flag_value_use(base, defs, changed);
                        recover_flag_value_use(index, defs, changed);
                    }
                    PreHirLValue::FieldAccess { base, .. } => {
                        recover_flag_value_use(base, defs, changed)
                    }
                    PreHirLValue::Var(_) => {}
                }
                recover_flag_value_use(rhs, defs, changed);
            }
            PreHirStmt::Expr(expr, _) => recover_flag_value_use(expr, defs, changed),
            PreHirStmt::VaStart { va_list, .. } => recover_flag_value_use(va_list, defs, changed),
            PreHirStmt::Block(body) => {
                let mut nested_defs = defs.clone();
                recover_in_stmts_with_reaching_defs(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    &mut nested_defs,
                    escaped,
                    changed,
                );
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                recover_in_cond(cond, defs, changed);
                if let Some(clobbers) = &clobbers
                    && expr_has_side_effects(cond)
                {
                    kill_clobbered_defs(defs, clobbers, escaped);
                }
                let mut then_defs = defs.clone();
                recover_in_stmts_with_reaching_defs(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    &mut then_defs,
                    escaped,
                    changed,
                );
                let mut else_defs = defs.clone();
                recover_in_stmts_with_reaching_defs(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    &mut else_defs,
                    escaped,
                    changed,
                );
            }
            PreHirStmt::While { cond, body, .. } => {
                if !defs.is_empty() && expr_has_side_effects(cond) {
                    let cond_stmt = PreHirStmt::Expr(cond.clone(), Default::default());
                    let cond_clobbers = stmt_clobbers(&cond_stmt);
                    let mut body_defs = defs.clone();
                    recover_in_cond(cond, defs, changed);
                    kill_clobbered_defs(&mut body_defs, &cond_clobbers, escaped);
                    recover_in_stmts_with_reaching_defs(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                        &mut body_defs,
                        escaped,
                        changed,
                    );
                } else {
                    recover_in_cond(cond, defs, changed);
                    let mut body_defs = defs.clone();
                    recover_in_stmts_with_reaching_defs(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                        &mut body_defs,
                        escaped,
                        changed,
                    );
                }
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                let mut body_defs = defs.clone();
                if !body_defs.is_empty() && expr_has_side_effects(cond) {
                    let cond_stmt = PreHirStmt::Expr(cond.clone(), Default::default());
                    let cond_clobbers = stmt_clobbers(&cond_stmt);
                    kill_clobbered_defs(&mut body_defs, &cond_clobbers, escaped);
                }
                recover_in_stmts_with_reaching_defs(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    &mut body_defs,
                    escaped,
                    changed,
                );
                recover_in_cond(cond, &body_defs, changed);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                let mut loop_defs = defs.clone();
                if let Some(init) = init {
                    recover_in_stmts_box_with_reaching_defs(init, &mut loop_defs, escaped, changed);
                }
                if !loop_defs.is_empty() {
                    let mut loop_stmts: Vec<&PreHirStmt> = body.iter().collect();
                    if let Some(update) = update.as_deref() {
                        loop_stmts.push(update);
                    }
                    let mut loop_clobbers = stmt_clobbers_list(&loop_stmts);
                    if let Some(cond) = cond.as_ref()
                        && expr_has_side_effects(cond)
                    {
                        let cond_stmt = PreHirStmt::Expr(cond.clone(), Default::default());
                        let cond_clobbers = stmt_clobbers(&cond_stmt);
                        loop_clobbers.vars.extend(cond_clobbers.vars);
                        loop_clobbers.memory |= cond_clobbers.memory;
                    }
                    kill_clobbered_defs(&mut loop_defs, &loop_clobbers, escaped);
                }
                if let Some(cond) = cond {
                    recover_in_cond(cond, &loop_defs, changed);
                }
                let mut body_defs = loop_defs.clone();
                recover_in_stmts_with_reaching_defs(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    &mut body_defs,
                    escaped,
                    changed,
                );
                if let Some(update) = update {
                    recover_in_stmts_box_with_reaching_defs(
                        update,
                        &mut body_defs,
                        escaped,
                        changed,
                    );
                }
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                recover_flag_value_use(expr, defs, changed);
                for case in cases {
                    let mut case_defs = defs.clone();
                    recover_in_stmts_with_reaching_defs(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        &mut case_defs,
                        escaped,
                        changed,
                    );
                }
                let mut default_defs = defs.clone();
                recover_in_stmts_with_reaching_defs(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    &mut default_defs,
                    escaped,
                    changed,
                );
            }
            PreHirStmt::Return(expr, _) => {
                if let Some(expr) = expr {
                    recover_flag_value_use(expr, defs, changed);
                }
                defs.clear();
            }
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {
                defs.clear();
            }
        }
        if let Some(clobbers) = &clobbers {
            kill_clobbered_defs(defs, clobbers, escaped);
        }
        if let Some((name, def)) = new_def {
            defs.insert(name, def);
        } else if let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            ..
        } = &*stmt
        {
            // An assignment that could not be recorded still ends the
            // previous definition of that flag.
            defs.remove(name.as_str());
        }
    }
}

fn recover_in_stmts_box_with_reaching_defs(
    stmt: &mut Box<PreHirStmt>,
    defs: &mut HashMap<String, PreHirExpr>,
    escaped: &HashSet<String>,
    changed: &mut bool,
) {
    let mut tmp = vec![*stmt.clone()];
    recover_in_stmts_with_reaching_defs(&mut tmp, defs, escaped, changed);
    if let Some(s) = tmp.into_iter().next() {
        **stmt = s;
    }
}

// ── Dead flag assignment elimination ─────────────────────────────────────────

#[derive(Debug)]
struct FlagBasicBlock {
    start: usize,
    end: usize,
    successors: Vec<usize>,
}

fn collect_goto_targets(stmt: &PreHirStmt, targets: &mut HashSet<String>) {
    match stmt {
        PreHirStmt::Goto(label) => {
            targets.insert(label.clone());
        }
        PreHirStmt::Block(body) => {
            for stmt in body.iter() {
                collect_goto_targets(stmt, targets);
            }
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for stmt in then_body.iter().chain(else_body.iter()) {
                collect_goto_targets(stmt, targets);
            }
        }
        PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
            for stmt in body.iter() {
                collect_goto_targets(stmt, targets);
            }
        }
        PreHirStmt::For {
            init, update, body, ..
        } => {
            if let Some(init) = init {
                collect_goto_targets(init, targets);
            }
            for stmt in body.iter() {
                collect_goto_targets(stmt, targets);
            }
            if let Some(update) = update {
                collect_goto_targets(update, targets);
            }
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                for stmt in case.body.iter() {
                    collect_goto_targets(stmt, targets);
                }
            }
            for stmt in default.iter() {
                collect_goto_targets(stmt, targets);
            }
        }
        _ => {}
    }
}

fn build_flag_cfg(stmts: &[PreHirStmt]) -> Vec<FlagBasicBlock> {
    if stmts.is_empty() {
        return Vec::new();
    }

    let mut starts = vec![0];
    for (index, stmt) in stmts.iter().enumerate() {
        if index != 0 && matches!(stmt, PreHirStmt::Label(_)) {
            starts.push(index);
        }
        if index + 1 < stmts.len() && matches!(stmt, PreHirStmt::Goto(_) | PreHirStmt::Return(_, _))
        {
            starts.push(index + 1);
        }
    }
    starts.sort_unstable();
    starts.dedup();

    let mut blocks: Vec<FlagBasicBlock> = starts
        .iter()
        .enumerate()
        .map(|(index, start)| FlagBasicBlock {
            start: *start,
            end: starts.get(index + 1).copied().unwrap_or(stmts.len()),
            successors: Vec::new(),
        })
        .collect();

    let mut label_blocks = HashMap::default();
    for (block_index, block) in blocks.iter().enumerate() {
        for stmt in &stmts[block.start..block.end] {
            if let PreHirStmt::Label(label) = stmt {
                label_blocks.insert(label.clone(), block_index);
            }
        }
    }

    for block_index in 0..blocks.len() {
        let start = blocks[block_index].start;
        let end = blocks[block_index].end;
        let mut targets = HashSet::default();
        for stmt in &stmts[start..end] {
            collect_goto_targets(stmt, &mut targets);
        }
        let mut successors: Vec<usize> = targets
            .into_iter()
            .filter_map(|target| label_blocks.get(&target).copied())
            .collect();

        let terminal = &stmts[end - 1];
        if !matches!(terminal, PreHirStmt::Goto(_) | PreHirStmt::Return(_, _))
            && block_index + 1 < blocks.len()
        {
            successors.push(block_index + 1);
        }
        successors.sort_unstable();
        successors.dedup();
        blocks[block_index].successors = successors;
    }
    blocks
}

fn flag_uses(stmt: &PreHirStmt) -> HashSet<String> {
    LivenessTransfer::for_stmt(stmt)
        .uses_before_definition()
        .map(str::to_string)
        .filter(|name| is_flag_var(name))
        .collect()
}

fn flag_definition(stmt: &PreHirStmt) -> Option<(&str, &PreHirExpr)> {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } if is_flag_var(name) => Some((name, rhs)),
        _ => None,
    }
}

fn transfer_flag_block(
    block: &FlagBasicBlock,
    stmt_uses: &[HashSet<String>],
    stmts: &[PreHirStmt],
    live_out: &HashSet<String>,
) -> HashSet<String> {
    let mut live = live_out.clone();
    for index in (block.start..block.end).rev() {
        if let Some((name, _)) = flag_definition(&stmts[index]) {
            live.remove(name);
        }
        live.extend(stmt_uses[index].iter().cloned());
    }
    live
}

/// Find pure top-level flag definitions that are dead under the label/goto CFG.
///
/// Nested structured statements are summarized conservatively as uses and are
/// cleaned only when the flag has no use anywhere. This avoids inventing a
/// second structured-CFG engine inside normalization.
fn dead_flag_definition_sites(stmts: &[PreHirStmt]) -> HashSet<usize> {
    let blocks = build_flag_cfg(stmts);
    if blocks.is_empty() {
        return HashSet::default();
    }

    let stmt_uses: Vec<HashSet<String>> = stmts.iter().map(flag_uses).collect();
    let mut live_in = vec![HashSet::default(); blocks.len()];
    loop {
        let mut changed = false;
        for block_index in (0..blocks.len()).rev() {
            let mut live_out = HashSet::default();
            for successor in &blocks[block_index].successors {
                live_out.extend(live_in[*successor].iter().cloned());
            }
            let next = transfer_flag_block(&blocks[block_index], &stmt_uses, stmts, &live_out);
            if next != live_in[block_index] {
                live_in[block_index] = next;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut dead = HashSet::default();
    for block in &blocks {
        let mut live = HashSet::default();
        for successor in &block.successors {
            live.extend(live_in[*successor].iter().cloned());
        }
        for index in (block.start..block.end).rev() {
            if let Some((name, rhs)) = flag_definition(&stmts[index]) {
                if !live.contains(name) && !expr_has_side_effects(rhs) {
                    dead.insert(index);
                }
                live.remove(name);
            }
            live.extend(stmt_uses[index].iter().cloned());
        }
    }
    dead
}

fn remove_dead_sites(stmts: &mut Vec<PreHirStmt>, dead_sites: &HashSet<usize>, changed: &mut bool) {
    if dead_sites.is_empty() {
        return;
    }
    let mut idx = 0;
    stmts.retain(|_| {
        let remove = dead_sites.contains(&idx);
        idx += 1;
        *changed |= remove;
        !remove
    });
}

fn remove_globally_unused_flags(
    stmts: &mut Vec<PreHirStmt>,
    uses: &HashMap<String, usize>,
    changed: &mut bool,
) {
    for stmt in stmts.iter_mut() {
        match stmt {
            PreHirStmt::Block(body) => remove_globally_unused_flags(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                uses,
                changed,
            ),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                remove_globally_unused_flags(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    uses,
                    changed,
                );
                remove_globally_unused_flags(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    uses,
                    changed,
                );
            }
            PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                remove_globally_unused_flags(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    uses,
                    changed,
                );
            }
            PreHirStmt::For { body, .. } => remove_globally_unused_flags(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                uses,
                changed,
            ),
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    remove_globally_unused_flags(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        uses,
                        changed,
                    );
                }
                remove_globally_unused_flags(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    uses,
                    changed,
                );
            }
            _ => {}
        }
    }
    stmts.retain(|stmt| {
        let remove = flag_definition(stmt).is_some_and(|(name, rhs)| {
            uses.get(name).copied().unwrap_or(0) == 0 && !expr_has_side_effects(rhs)
        });
        *changed |= remove;
        !remove
    });
}

fn flag_expr_uses(expr: &PreHirExpr) -> HashSet<String> {
    let mut vars = HashSet::default();
    collect_expr_vars(expr, &mut vars);
    vars.retain(|name| is_flag_var(name));
    vars
}

/// `true` if `stmts` contains a `Goto`/`Label` anywhere within the reach of
/// [`dead_flag_sites_recursive`]'s own recursion (`Block`/`If`/`Switch`
/// bodies -- the constructs it descends into). A live `Goto` can jump past
/// whatever this backward walk assumes is "live after this point" (which
/// only accounts for falling through normally), so a flag definition right
/// before one could look dead to a naive backward scan while still being
/// needed at the jump target. Bailing the whole list to the conservative
/// whole-subtree summary when either appears keeps the walk purely additive:
/// it can only find *more* dead sites than today, never fewer, and never an
/// unsafe one.
fn contains_goto_or_label(stmts: &[PreHirStmt]) -> bool {
    stmts.iter().any(|stmt| match stmt {
        PreHirStmt::Goto(_) | PreHirStmt::Label(_) => true,
        PreHirStmt::Block(body) => contains_goto_or_label(body),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => contains_goto_or_label(then_body) || contains_goto_or_label(else_body),
        PreHirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|case| contains_goto_or_label(&case.body))
                || contains_goto_or_label(default)
        }
        _ => false,
    })
}

/// Recursively finds and prunes pure flag definitions that are dead given `live_out`
/// (the flag names some code after `stmts` needs) in-place, returning the live-in set for `stmts`.
///
/// This complements `dead_flag_definition_sites`, which only inspects
/// `stmts`' own direct elements and treats any nested compound statement as
/// one opaque, whole-subtree-summarized unit (documented there as avoiding
/// "a second structured-CFG engine"). That leaves flag definitions inside a
/// `Block`/`If`/`Switch` -- including the single wrapping `Block` almost
/// every function body starts with -- entirely unexamined by precise
/// per-definition liveness; they fall through to `remove_globally_unused_
/// flags`' coarser whole-function zero-use check instead, which a single
/// genuine use anywhere (e.g. a variable-shift-count flag-preservation
/// idiom like `sf = cond ? new_sf : sf;`) poisons for *every* other,
/// locally-dead definition of that flag in the entire function.
///
/// `While`/`For`/`DoWhile` bodies, and any list containing a `Goto`/`Label`
/// (see `contains_goto_or_label`), stay opaque here too -- deliberately
/// narrower in scope than a full structured-CFG liveness engine, matching
/// this pass's existing precedent of preferring a safe, bounded
/// approximation over a proof this analysis can't cheaply make.
fn prune_dead_flag_sites_recursive(
    stmts: &mut Vec<PreHirStmt>,
    live_out: &HashSet<String>,
    changed: &mut bool,
) -> HashSet<String> {
    if contains_goto_or_label(stmts) {
        let mut live_in = live_out.clone();
        live_in.extend(
            LivenessTransfer::for_stmts(stmts)
                .uses_before_definition()
                .filter(|name| is_flag_var(name))
                .map(str::to_string),
        );
        return live_in;
    }

    let mut is_dead = vec![false; stmts.len()];
    let mut live = live_out.clone();

    for i in (0..stmts.len()).rev() {
        if let Some((name, rhs)) = flag_definition(&stmts[i]) {
            if !live.contains(name) && !expr_has_side_effects(rhs) {
                is_dead[i] = true;
            } else {
                live.remove(name);
                live.extend(flag_expr_uses(rhs));
            }
            continue;
        }

        match &mut stmts[i] {
            PreHirStmt::Block(body) => {
                live = prune_dead_flag_sites_recursive(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    &live,
                    changed,
                );
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let then_live = prune_dead_flag_sites_recursive(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    &live,
                    changed,
                );
                let else_live = prune_dead_flag_sites_recursive(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    &live,
                    changed,
                );
                let mut live_in: HashSet<String> = then_live.union(&else_live).cloned().collect();
                live_in.extend(flag_expr_uses(cond));
                live = live_in;
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                let mut live_in = HashSet::default();
                for case in cases {
                    live_in.extend(prune_dead_flag_sites_recursive(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        &live,
                        changed,
                    ));
                }
                live_in.extend(prune_dead_flag_sites_recursive(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    &live,
                    changed,
                ));
                live_in.extend(flag_expr_uses(expr));
                live = live_in;
            }
            _ => {
                live.extend(
                    LivenessTransfer::for_stmt(&stmts[i])
                        .uses_before_definition()
                        .filter(|name| is_flag_var(name))
                        .map(str::to_string),
                );
            }
        }
    }

    if is_dead.iter().any(|&d| d) {
        let mut idx = 0;
        stmts.retain(|_| {
            let remove = is_dead[idx];
            idx += 1;
            !remove
        });
        *changed = true;
    }

    live
}

/// Remove pure x86 flag definitions using CFG liveness for unstructured HIR
/// plus structured liveness summaries for nested bodies.
fn remove_dead_flag_assigns(func: &mut PreHirFunction) {
    let dead_sites = dead_flag_definition_sites(&func.body);
    let mut changed = false;
    remove_dead_sites(&mut func.body, &dead_sites, &mut changed);

    // Second, more precise pass: descends into Block/If/Switch bodies
    // to prune dead flag definitions in-place without raw pointer hashing.
    prune_dead_flag_sites_recursive(&mut func.body, &HashSet::default(), &mut changed);

    // Flag definitions form dependency chains (for example CF feeds ZF/PF).
    // Removing the terminal dead definition can expose its predecessors, so
    // recompute uses until no more pure flag definitions become dead.
    loop {
        let uses = DefUseMap::build(&func.body);
        let mut round_changed = false;
        remove_globally_unused_flags(&mut func.body, &uses.use_count, &mut round_changed);
        changed |= round_changed;
        if !round_changed {
            break;
        }
    }

    let uses = DefUseMap::build(&func.body);
    let mut assigned = HashMap::default();
    count_flag_defs(&func.body, &mut assigned);
    let init_reads = crate::analysis::defuse::names_read_by_initializers(func);
    func.locals.retain(|binding| {
        !is_flag_var(&binding.name)
            || init_reads.contains(&binding.name)
            || uses.use_count.get(&binding.name).copied().unwrap_or(0) > 0
            || assigned.contains_key(&binding.name)
    });
}

/// Whether a flag's only definition has the same value wherever it is
/// evaluated, which is what substituting it into every condition of the
/// function -- with no regard for what runs between the two -- requires:
/// nothing it reads is ever assigned, it reads no memory, and evaluating it
/// has no effect.
fn definition_is_position_independent(
    flag: &str,
    def: &PreHirExpr,
    written: &HashSet<String>,
    escaped: &HashSet<String>,
) -> bool {
    if flag_def_has_effects(def) || expr_reads_memory(def) {
        return false;
    }
    let mut reads = HashSet::default();
    collect_expr_vars(def, &mut reads);
    !reads
        .iter()
        .any(|name| name == flag || written.contains(name) || escaped.contains(name))
}

// ── Public entry point ────────────────────────────────────────────────────────

/// Apply the x86 EFLAGS condition-code recovery pass to `func`.
///
/// Returns `true` if any branch condition was rewritten **or** dead flag
/// assignments were removed. Always runs dead-flag cleanup: flag writes may
/// be pure noise even when no condition was rewritten in this pass (e.g. the
/// compare was already high-level while CF/OF/SF/ZF/PF stores remain).
pub fn apply_flag_recovery_pass(func: &mut PreHirFunction) -> bool {
    let mut changed = false;
    // Only consulted once a definition is recorded, which takes a flag write.
    let escaped = if flag_assign_count(&func.body) == 0 {
        HashSet::default()
    } else {
        crate::analysis::exposure::exposed_locals(func)
    };
    let mut reaching_defs = HashMap::default();
    recover_in_stmts_with_reaching_defs(&mut func.body, &mut reaching_defs, &escaped, &mut changed);

    let mut defs = collect_single_defs(&func.body);
    if !defs.is_empty() {
        let mut written = HashSet::default();
        collect_written_vars(&func.body, &mut written);
        defs.retain(|flag, def| definition_is_position_independent(flag, def, &written, &escaped));
    }
    if !defs.is_empty() {
        recover_in_stmts(&mut func.body, &defs, &mut changed);
    }
    // Always scrub dead flag stores — not only when a condition was rewritten.
    // Leaving `cf = …; of = …;` without rvalue uses produces undeclared-ident
    // compile errors once flags are named (SLA 0x200 layout).
    let before = flag_assign_count(&func.body);
    remove_dead_flag_assigns(func);
    let after = flag_assign_count(&func.body);
    changed || before != after
}

/// Late cleanup: drop unused flag assignments after other normalize waves may
/// have left residual CF/OF/SF/ZF/PF stores.
pub fn apply_dead_flag_cleanup_pass(func: &mut PreHirFunction) -> bool {
    let before = flag_assign_count(&func.body);
    remove_dead_flag_assigns(func);
    flag_assign_count(&func.body) != before
}

fn flag_assign_count(stmts: &[PreHirStmt]) -> usize {
    let mut n = 0;
    count_flag_assigns(stmts, &mut n);
    n
}

fn count_flag_assigns(stmts: &[PreHirStmt], n: &mut usize) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } if is_flag_var(name) => *n += 1,
            PreHirStmt::Block(body) => count_flag_assigns(body, n),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                count_flag_assigns(then_body, n);
                count_flag_assigns(else_body, n);
            }
            PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                count_flag_assigns(body, n)
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    count_flag_assigns(std::slice::from_ref(init.as_ref()), n);
                }
                count_flag_assigns(body, n);
                if let Some(update) = update {
                    count_flag_assigns(std::slice::from_ref(update.as_ref()), n);
                }
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    count_flag_assigns(&case.body, n);
                }
                count_flag_assigns(default, n);
            }
            _ => {}
        }
    }
}

// ── Helpers used by other passes ─────────────────────────────────────────────

/// Returns `true` if `name` is an x86 flag variable name.
pub(super) fn is_x86_flag_variable(name: &str) -> bool {
    is_flag_var(name)
}

/// Returns the set of all x86 flag variable names.
pub(super) fn x86_flag_names() -> &'static [&'static str] {
    FLAG_NAMES
}

#[cfg(test)]
mod tests {
    use super::*;
    // prelude via parent

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn int(value: i64) -> PreHirExpr {
        PreHirExpr::Const(
            value,
            NirType::Int {
                bits: 32,
                signed: false,
            },
        )
    }

    fn eq(lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
        bool_binary(PreHirBinaryOp::Eq, lhs, rhs)
    }

    fn not(expr: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(expr),
            ty: NirType::Bool,
        }
    }

    fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_string()),
            rhs,
        }
    }

    fn first_if_cond(func: &PreHirFunction) -> &PreHirExpr {
        func.body
            .iter()
            .find_map(|stmt| match stmt {
                PreHirStmt::If { cond, .. } => Some(cond),
                _ => None,
            })
            .expect("function contains if")
    }

    #[test]
    fn local_reaching_flag_recovery_uses_latest_straight_line_definition() {
        let mut func = PreHirFunction {
            body: vec![
                assign("zf", eq(var("stale_row"), var("stale_limit"))),
                assign("tmp", int(0)),
                assign("zf", eq(var("row"), var("limit"))),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: not(var("zf")),
                    then_body: Vec::new().into(),
                    else_body: Vec::new().into(),
                },
            ],
            ..PreHirFunction::default()
        };

        assert!(apply_flag_recovery_pass(&mut func));
        assert_eq!(
            first_if_cond(&func),
            &bool_binary(PreHirBinaryOp::Ne, var("row"), var("limit"))
        );
    }

    fn guarded(cond: PreHirExpr, body: Vec<PreHirStmt>) -> PreHirStmt {
        PreHirStmt::If {
            origin: Default::default(),
            cond,
            then_body: body.into(),
            else_body: Vec::new().into(),
        }
    }

    fn if_conds(func: &PreHirFunction) -> Vec<&PreHirExpr> {
        func.body
            .iter()
            .filter_map(|stmt| match stmt {
                PreHirStmt::If { cond, .. } => Some(cond),
                _ => None,
            })
            .collect()
    }

    fn load(ptr: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Load {
            ptr: Box::new(ptr),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
        }
    }

    /// `cmp r0, #1; movne r0, #1; moveq r0, #0`: both predicates test the
    /// flags of the compare. Substituting the compare into the second one
    /// would test the register the first one just replaced, and the pair
    /// would always leave zero.
    #[test]
    fn reaching_flag_recovery_stops_at_a_redefined_operand() {
        let mut func = PreHirFunction {
            body: vec![
                assign("tmpzr", eq(var("r0"), int(1))),
                guarded(not(var("tmpzr")), vec![assign("r0", int(1))]),
                guarded(var("tmpzr"), vec![assign("r0", int(0))]),
                PreHirStmt::Return(Some(var("r0")), Default::default()),
            ],
            ..PreHirFunction::default()
        };

        assert!(apply_flag_recovery_pass(&mut func));
        assert_eq!(
            if_conds(&func),
            [
                &bool_binary(PreHirBinaryOp::Ne, var("r0"), int(1)),
                &var("tmpzr")
            ]
        );
        assert_eq!(flag_assign_count(&func.body), 1);
    }

    #[test]
    fn reaching_flag_recovery_stops_at_a_memory_write() {
        let mut func = PreHirFunction {
            body: vec![
                assign("zf", eq(load(var("p")), int(0))),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(var("q")),
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    },
                    rhs: int(1),
                },
                guarded(var("zf"), Vec::new()),
            ],
            ..PreHirFunction::default()
        };

        apply_flag_recovery_pass(&mut func);
        assert_eq!(if_conds(&func), [&var("zf")]);
        assert_eq!(flag_assign_count(&func.body), 1);
    }

    /// After the branch the flag holds one of two values; the definition
    /// before it is no longer the one that reaches.
    #[test]
    fn reaching_flag_recovery_stops_at_a_branch_that_redefines_the_flag() {
        let mut func = PreHirFunction {
            body: vec![
                assign("zf", eq(var("a"), var("b"))),
                guarded(var("c"), vec![assign("zf", eq(var("a"), var("d")))]),
                guarded(var("zf"), Vec::new()),
            ],
            ..PreHirFunction::default()
        };

        apply_flag_recovery_pass(&mut func);
        assert_eq!(if_conds(&func), [&var("c"), &var("zf")]);
        assert_eq!(flag_assign_count(&func.body), 2);
    }

    /// Substituting a definition evaluates it again; one that calls would
    /// call twice, since its own assignment has to stay for the effect.
    #[test]
    fn a_flag_definition_with_a_call_is_not_substituted() {
        let call = PreHirExpr::Call {
            origin: None,
            target: "probe".to_string(),
            args: Vec::new(),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
        };
        let mut func = PreHirFunction {
            body: vec![
                assign("zf", eq(call, int(0))),
                guarded(var("zf"), Vec::new()),
            ],
            ..PreHirFunction::default()
        };

        apply_flag_recovery_pass(&mut func);
        assert_eq!(if_conds(&func), [&var("zf")]);
        assert_eq!(flag_assign_count(&func.body), 1);
    }

    /// The whole-function fallback reaches across a label, where the local
    /// walk gives up. It may do so only for a definition that reads nothing
    /// the function ever assigns.
    #[test]
    fn single_definition_fallback_requires_a_position_independent_definition() {
        let body = |clobber: Option<PreHirStmt>| {
            let mut body = vec![
                assign("zf", eq(var("a"), var("b"))),
                PreHirStmt::Label("join".to_string()),
            ];
            body.extend(clobber);
            body.push(guarded(var("zf"), Vec::new()));
            body
        };

        let mut stable = PreHirFunction {
            body: body(None),
            ..PreHirFunction::default()
        };
        assert!(apply_flag_recovery_pass(&mut stable));
        assert_eq!(if_conds(&stable), [&eq(var("a"), var("b"))]);

        let mut clobbered = PreHirFunction {
            body: body(Some(assign("a", int(7)))),
            ..PreHirFunction::default()
        };
        apply_flag_recovery_pass(&mut clobbered);
        assert_eq!(if_conds(&clobbered), [&var("zf")]);
    }

    #[test]
    fn local_reaching_flag_recovery_does_not_cross_label_boundary() {
        let mut func = PreHirFunction {
            body: vec![
                assign("zf", eq(var("stale_row"), var("stale_limit"))),
                PreHirStmt::Label("join".to_string()),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: not(var("zf")),
                    then_body: Vec::new().into(),
                    else_body: Vec::new().into(),
                },
                assign("zf", eq(var("later_row"), var("later_limit"))),
            ],
            ..PreHirFunction::default()
        };

        // The label still blocks expression substitution. The pass reports a
        // change only because the definition after the condition is dead.
        assert!(apply_flag_recovery_pass(&mut func));
        assert_eq!(first_if_cond(&func), &not(var("zf")));
        assert_eq!(flag_assign_count(&func.body), 1);
    }

    /// ARM's SLEIGH computes `tmpNG`/`tmpZR`/`tmpCY`/`tmpOV` and copies them
    /// into the architectural flags only for flag-setting forms; a predicated
    /// `movne` inside an IT block writes the temporaries and nothing reads
    /// them. They are flags, so their dead writes go the same way.
    #[test]
    fn dead_flag_cleanup_removes_dead_sleigh_temporary_flag_writes() {
        let mut func = PreHirFunction {
            body: vec![
                assign("tmpzr", eq(var("value"), int(0))),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: not(var("tmpzr")),
                    then_body: vec![
                        assign("value", int(1)),
                        assign("tmpzr", eq(var("value"), int(0))),
                    ]
                    .into(),
                    else_body: Vec::new().into(),
                },
                PreHirStmt::Return(Some(var("value")), Default::default()),
            ],
            ..PreHirFunction::default()
        };

        assert!(apply_dead_flag_cleanup_pass(&mut func));
        assert!(matches!(
            &func.body[1],
            PreHirStmt::If { then_body, .. } if then_body.len() == 1
        ));
    }

    #[test]
    fn dead_flag_cleanup_removes_only_overwritten_definition() {
        let live_rhs = eq(var("current_value"), var("current_limit"));
        let mut func = PreHirFunction {
            body: vec![
                assign("cf", eq(var("stale_value"), var("stale_limit"))),
                assign("cf", live_rhs.clone()),
                PreHirStmt::Return(Some(var("cf")), Default::default()),
            ],
            ..PreHirFunction::default()
        };

        assert!(apply_dead_flag_cleanup_pass(&mut func));
        assert_eq!(flag_assign_count(&func.body), 1);
        assert!(matches!(
            &func.body[0],
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs, .. } if name == "cf" && rhs == &live_rhs
        ));
    }

    #[test]
    fn dead_flag_cleanup_removes_entry_definition_hidden_by_loop_definition() {
        let live_rhs = eq(var("current_value"), var("current_limit"));
        let mut func = PreHirFunction {
            body: vec![
                assign("cf", eq(var("entry_stack"), int(16))),
                PreHirStmt::While {
                    origin: Default::default(),
                    cond: int(1),
                    body: vec![
                        assign("cf", live_rhs.clone()),
                        PreHirStmt::If {
                            origin: Default::default(),
                            cond: var("cf"),
                            then_body: Vec::new().into(),
                            else_body: Vec::new().into(),
                        },
                    ]
                    .into(),
                },
            ],
            ..PreHirFunction::default()
        };

        assert!(apply_dead_flag_cleanup_pass(&mut func));
        assert_eq!(flag_assign_count(&func.body), 1);
        assert!(matches!(
            &func.body[0],
            PreHirStmt::While { body, .. }
                if matches!(
                    &body[0],
                    PreHirStmt::Assign {
                        lhs: PreHirLValue::Var(name),
                        rhs, .. } if name == "cf" && rhs == &live_rhs
                )
        ));
    }

    #[test]
    fn dead_flag_cleanup_reaches_fixed_point_across_flag_dependencies() {
        let mut func = PreHirFunction {
            body: vec![
                assign("cf", eq(var("entry_stack"), int(16))),
                assign("zf", not(var("cf"))),
                assign("pf", var("zf")),
            ],
            ..PreHirFunction::default()
        };

        assert!(apply_dead_flag_cleanup_pass(&mut func));
        assert_eq!(flag_assign_count(&func.body), 0);
    }

    #[test]
    fn dead_flag_cleanup_prunes_locally_dead_definition_inside_wrapping_block_despite_global_use() {
        // Mirrors the real shape almost every function body has: a single
        // top-level `Block` wrapping everything. Without recursing into it,
        // the precise CFG pass can't see either `zf` definition (neither is
        // a direct element of `func.body`), and the coarser whole-function
        // fallback sees `zf` used at least once (in the `If` below) and so
        // refuses to prune *either* definition -- even the first one, which
        // is unconditionally overwritten by the second before ever being
        // read.
        let mut func = PreHirFunction {
            body: vec![
                PreHirStmt::Block(
                    vec![
                        assign("zf", eq(var("stale_a"), var("stale_b"))),
                        assign("zf", eq(var("live_a"), var("live_b"))),
                        PreHirStmt::If {
                            origin: Default::default(),
                            cond: var("zf"),
                            then_body: Vec::new().into(),
                            else_body: Vec::new().into(),
                        },
                    ]
                    .into(),
                ),
                PreHirStmt::Return(None, Default::default()),
            ],
            ..PreHirFunction::default()
        };

        assert!(apply_dead_flag_cleanup_pass(&mut func));
        assert_eq!(flag_assign_count(&func.body), 1);
    }

    #[test]
    fn dead_flag_cleanup_keeps_definitions_from_both_branch_predecessors() {
        let mut func = PreHirFunction {
            body: vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: var("selector"),
                    then_body: vec![assign("cf", eq(var("left"), var("limit")))].into(),
                    else_body: vec![assign("cf", eq(var("right"), var("limit")))].into(),
                },
                PreHirStmt::Return(Some(var("cf")), Default::default()),
            ],
            ..PreHirFunction::default()
        };

        assert!(!apply_dead_flag_cleanup_pass(&mut func));
        assert_eq!(flag_assign_count(&func.body), 2);
    }

    #[test]
    fn dead_flag_cleanup_keeps_definitions_at_label_cfg_join() {
        let mut func = PreHirFunction {
            body: vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: var("selector"),
                    then_body: vec![PreHirStmt::Goto("left_path".to_string())].into(),
                    else_body: vec![PreHirStmt::Goto("right_path".to_string())].into(),
                },
                PreHirStmt::Label("left_path".to_string()),
                assign("cf", eq(var("left"), var("limit"))),
                PreHirStmt::Goto("join".to_string()),
                PreHirStmt::Label("right_path".to_string()),
                assign("cf", eq(var("right"), var("limit"))),
                PreHirStmt::Goto("join".to_string()),
                PreHirStmt::Label("join".to_string()),
                PreHirStmt::Return(Some(var("cf")), Default::default()),
            ],
            ..PreHirFunction::default()
        };

        assert!(!apply_dead_flag_cleanup_pass(&mut func));
        assert_eq!(flag_assign_count(&func.body), 2);
    }

    #[test]
    fn dead_flag_cleanup_follows_goto_edges_and_definition_kills() {
        let live_rhs = eq(var("live_value"), var("live_limit"));
        let mut func = PreHirFunction {
            body: vec![
                assign("cf", eq(var("stale_value"), var("stale_limit"))),
                PreHirStmt::Goto("redefine_flag".to_string()),
                PreHirStmt::Label("redefine_flag".to_string()),
                assign("cf", live_rhs.clone()),
                PreHirStmt::Goto("use_flag".to_string()),
                PreHirStmt::Label("use_flag".to_string()),
                PreHirStmt::Return(Some(var("cf")), Default::default()),
            ],
            ..PreHirFunction::default()
        };

        assert!(apply_dead_flag_cleanup_pass(&mut func));
        assert_eq!(flag_assign_count(&func.body), 1);
        assert!(func.body.iter().any(|stmt| matches!(
            stmt,
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs, .. } if name == "cf" && rhs == &live_rhs
        )));
    }

    #[test]
    fn dead_flag_cleanup_retains_effectful_dead_definition() {
        let mut func = PreHirFunction {
            body: vec![assign(
                "cf",
                PreHirExpr::Call {
                    origin: None,
                    target: "observe_machine_state".to_string(),
                    args: Vec::new(),
                    ty: NirType::Bool,
                },
            )],
            ..PreHirFunction::default()
        };

        assert!(!apply_dead_flag_cleanup_pass(&mut func));
        assert_eq!(flag_assign_count(&func.body), 1);
    }

    #[test]
    fn flag_condition_recovery_handles_ssa_flags_and_overflow() {
        let mut func = PreHirFunction {
            body: vec![
                assign(
                    "of.1",
                    PreHirExpr::Call {
                        origin: None,
                        target: "__overflow".to_string(),
                        args: vec![var("a"), var("b")],
                        ty: NirType::Bool,
                    },
                ),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: bool_binary(PreHirBinaryOp::Ne, var("sf.1"), var("of.1")),
                    then_body: Vec::new().into(),
                    else_body: Vec::new().into(),
                },
            ],
            ..PreHirFunction::default()
        };

        assert!(apply_flag_recovery_pass(&mut func));
        assert_eq!(
            first_if_cond(&func),
            &bool_binary(PreHirBinaryOp::SLt, var("a"), var("b"))
        );
    }

    #[test]
    fn flag_family_accepts_ssa_versions_only() {
        assert_eq!(flag_family("of"), Some("of"));
        assert_eq!(flag_family("of.12"), Some("of"));
        assert_eq!(flag_family("of_count"), None);
        assert_eq!(flag_family("cy_index"), None);
        assert_eq!(flag_family("zf."), None);
        assert_eq!(flag_family("zf.x"), None);
    }

    #[test]
    fn get_flag_def_refuses_ambiguous_flag_versions() {
        let mut defs = HashMap::default();
        defs.insert("of.1".to_string(), var("a"));
        assert_eq!(get_flag_def(&defs, "of"), Some(&var("a")));
        defs.insert("of.2".to_string(), var("b"));
        assert_eq!(get_flag_def(&defs, "of"), None);
        assert_eq!(get_flag_def(&defs, "of.2"), Some(&var("b")));
    }

    #[test]
    fn dead_flag_cleanup_removes_dead_definition_in_nested_block() {
        let mut func = PreHirFunction {
            body: vec![PreHirStmt::Block(
                vec![
                    assign("zf.1", eq(var("x"), var("y"))),
                    PreHirStmt::Return(Some(int(0)), Default::default()),
                ]
                .into(),
            )],
            ..PreHirFunction::default()
        };

        assert!(apply_dead_flag_cleanup_pass(&mut func));
        assert_eq!(flag_assign_count(&func.body), 0);
    }

    #[test]
    fn for_init_flag_def_is_killed_when_loop_update_clobbers_operand() {
        let mut func = PreHirFunction {
            body: vec![PreHirStmt::For {
                origin: Default::default(),
                init: Some(Box::new(assign("zf", eq(var("a"), int(0))))),
                cond: Some(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Ne,
                    lhs: Box::new(var("zf")),
                    rhs: Box::new(int(0)),
                    ty: NirType::Bool,
                }),
                update: Some(Box::new(assign(
                    "a",
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(var("a")),
                        rhs: Box::new(int(1)),
                        ty: NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    },
                ))),
                body: vec![].into(),
            }],
            ..PreHirFunction::default()
        };

        assert!(!apply_flag_recovery_pass(&mut func));
        let PreHirStmt::For { cond, .. } = &func.body[0] else {
            panic!("expected For");
        };
        assert!(matches!(
            cond,
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::Ne,
                lhs,
                ..
            }) if matches!(lhs.as_ref(), PreHirExpr::Var(n) if n == "zf")
        ));
    }
}
