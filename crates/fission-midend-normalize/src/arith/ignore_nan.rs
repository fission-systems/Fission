use crate::cleanup::expr_reads_memory;
use crate::cleanup::utils::{
    count_uses_in_stmt_list, count_var_uses, expr_has_side_effects, replace_var_in_expr,
    replace_var_in_stmt,
};
use crate::prelude::*;
use crate::{HashMap, HashSet};

/// Simplifies floating-point comparison expressions by removing NaN guards
/// only when the guarded comparison already has the same NaN behavior.
///
/// - `!__isnan(x) && (x < y)` -> `x < y` (ordered compares are false on NaN)
/// - `!__isnan(x) && (x != y)` is left alone (`!=` is true on NaN)
/// - `__isnan(x) || (x != y)` -> `x != y` (`!=` is unordered-true)
/// - `__isnan(x) || (x < y)` is left alone (`<` is false on NaN, the guard
///   makes the whole expression true)
pub fn apply_ignore_nan_pass(func: &mut PreHirFunction) -> bool {
    let mut changed = false;
    for stmt in &mut func.body {
        changed |= visit_stmt(stmt, visit_expr);
    }
    changed
}

/// Restates float predicates that still carry `__isnan` guards as the C
/// operators with the same truth table: `isnan(x) || isnan(y) || x < y` is
/// `!(x >= y)`, and its negation is `x >= y`.
///
/// Run this after the last pass that moves a `!` into a comparison.
/// `!(x >= y)` is not `x < y` when an operand is NaN, and the integer rules in
/// boolean normalization would say it is.
pub fn fold_unordered_predicates(func: &mut PreHirFunction) -> bool {
    let mut changed = rejoin_nan_flags(func);
    for stmt in &mut func.body {
        changed |= visit_stmt(stmt, restate_expr);
    }
    changed |= merge_nested_checks(&mut func.body);
    changed
}

/// x86 may branch on one flag and then on the other, which nests a test for
/// unordered-or-equal around one for ordered. With no `else` on either, the two
/// are one test of their conjunction.
fn merge_nested_checks(stmts: &mut [PreHirStmt]) -> bool {
    let mut changed = false;
    for stmt in stmts {
        for list in child_lists(stmt) {
            changed |= merge_nested_checks(list);
        }
        if let Some(merged) = merged_check(stmt) {
            *stmt = merged;
            changed = true;
        }
    }
    changed
}

/// `stmt` as a single branch, when its two conditions come to one comparison.
fn merged_check(stmt: &PreHirStmt) -> Option<PreHirStmt> {
    let PreHirStmt::If {
        cond: outer,
        then_body,
        else_body,
        origin,
    } = stmt
    else {
        return None;
    };
    let [
        PreHirStmt::If {
            cond: inner,
            then_body: body,
            else_body: inner_else,
            ..
        },
    ] = then_body.as_slice()
    else {
        return None;
    };
    if !else_body.is_empty() || !inner_else.is_empty() {
        return None;
    }
    let both = PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalAnd,
        lhs: Box::new(outer.clone()),
        rhs: Box::new(inner.clone()),
        ty: NirType::Bool,
    };
    let cond = restate_predicate(&both).filter(|cond| {
        matches!(cond, PreHirExpr::Binary { op, .. }
            if ordered_nan_false(*op) || unordered_nan_true(*op))
    })?;
    Some(PreHirStmt::If {
        cond,
        then_body: body.clone(),
        else_body: else_body.clone(),
        origin: origin.clone(),
    })
}

/// x86 keeps a float comparison in flags, and `==` reads two of them: `ZF`
/// (unordered or equal) and not `PF` (unordered). Each holds its own NaN test,
/// so a flag that is read once goes back to where it is read, for one truth
/// table to cover both.
fn rejoin_nan_flags(func: &mut PreHirFunction) -> bool {
    let mut names = Vec::new();
    collect_nan_flags(&mut func.body, &mut names);
    // Only a local: writing a global is a store.
    let read_once: HashSet<String> = names
        .into_iter()
        .filter(|name| func.locals.iter().any(|local| local.name == *name))
        .filter(|name| count_uses_in_stmt_list(&func.body, name) == 1)
        .collect();
    if read_once.is_empty() {
        return false;
    }
    let types = func
        .params
        .iter()
        .chain(&func.locals)
        .map(|binding| (binding.name.as_str(), &binding.ty))
        .collect();
    move_nan_flags(&mut func.body, &read_once, &types)
}

/// The variable and value of a statement that stores a NaN test.
fn nan_flag(stmt: &PreHirStmt) -> Option<(&str, &PreHirExpr)> {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } if tests_nan(rhs) && !expr_has_side_effects(rhs) => Some((name, rhs)),
        _ => None,
    }
}

fn tests_nan(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Call { target, .. } => target == "__isnan",
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => tests_nan(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => tests_nan(lhs) || tests_nan(rhs),
        _ => false,
    }
}

fn collect_nan_flags(stmts: &mut Vec<PreHirStmt>, names: &mut Vec<String>) {
    for stmt in stmts {
        names.extend(nan_flag(stmt).map(|(name, _)| name.to_string()));
        for list in child_lists(stmt) {
            collect_nan_flags(list, names);
        }
    }
}

/// `value` read through the plain copies made just before it: the two flags of
/// one comparison may name an operand through different copies.
fn read_through_copies(
    before: &[PreHirStmt],
    value: &mut PreHirExpr,
    types: &HashMap<&str, &NirType>,
) {
    let mut written = HashSet::<&str>::default();
    for stmt in before.iter().rev() {
        let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(to),
            rhs,
            ..
        } = stmt
        else {
            return;
        };
        if expr_has_side_effects(rhs) {
            return;
        }
        // A copy between types converts, and a source written since no
        // longer holds the copied value.
        if let PreHirExpr::Var(from) = rhs
            && !written.contains(to.as_str())
            && !written.contains(from.as_str())
            && types.get(to.as_str()).is_some()
            && types.get(to.as_str()) == types.get(from.as_str())
        {
            replace_var_in_expr(value, to, rhs);
        }
        written.insert(to);
    }
}

fn move_nan_flags(
    stmts: &mut Vec<PreHirStmt>,
    read_once: &HashSet<String>,
    types: &HashMap<&str, &NirType>,
) -> bool {
    let mut changed = false;
    let mut at = 0;
    while at < stmts.len() {
        let moved = nan_flag(&stmts[at])
            .filter(|(name, _)| read_once.contains(*name))
            .and_then(|(name, value)| {
                let mut value = value.clone();
                read_through_copies(&stmts[..at], &mut value, types);
                let reader = flag_reader(&stmts[at + 1..], name, &value, read_once)?;
                Some((at + 1 + reader, name.to_string(), value))
            });
        if let Some((reader, name, value)) = moved {
            replace_var_in_stmt(&mut stmts[reader], &name, &value);
            stmts.remove(at);
            changed = true;
            continue;
        }
        for list in child_lists(&mut stmts[at]) {
            changed |= move_nan_flags(list, read_once, types);
        }
        at += 1;
    }
    changed
}

/// The statement of `rest` that reads the flag `name`, when `value` still
/// means there what it meant where it was stored. Only assignments of
/// effect-free values to other variables that `value` does not read may lie
/// between, and only to other flags when `value` reads memory: any other
/// local may be what one of its pointers points at.
fn flag_reader(
    rest: &[PreHirStmt],
    name: &str,
    value: &PreHirExpr,
    flags: &HashSet<String>,
) -> Option<usize> {
    for (index, stmt) in rest.iter().enumerate() {
        // What the statement evaluates before it does anything else.
        let first = match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(_),
                rhs,
                ..
            } => rhs,
            PreHirStmt::If { cond, .. } => cond,
            PreHirStmt::Return(Some(expr), _) => expr,
            _ => return None,
        };
        if expr_has_side_effects(first) {
            return None;
        }
        if count_var_uses(first, name) == 1 {
            // `&name` counts as a use, and has no value to put in its place.
            let mut probe = first.clone();
            replace_var_in_expr(&mut probe, name, value);
            return (count_var_uses(&probe, name) == 0).then_some(index);
        }
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(written),
                ..
            } if written != name
                && count_var_uses(value, written) == 0
                && (flags.contains(written.as_str()) || !expr_reads_memory(value)) => {}
            _ => return None,
        }
    }
    None
}

fn child_lists(stmt: &mut PreHirStmt) -> Vec<&mut Vec<PreHirStmt>> {
    use std::rc::Rc;
    match stmt {
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => vec![Rc::make_mut(body)],
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => vec![Rc::make_mut(then_body), Rc::make_mut(else_body)],
        PreHirStmt::Switch { cases, default, .. } => cases
            .iter_mut()
            .map(|case| Rc::make_mut(&mut case.body))
            .chain([Rc::make_mut(default)])
            .collect(),
        _ => Vec::new(),
    }
}

// The outcomes of comparing `x` with `y`; exactly one of them holds.
const LESS: u8 = 1;
const EQUAL: u8 = 1 << 1;
const GREATER: u8 = 1 << 2;
const X_NAN: u8 = 1 << 3;
const Y_NAN: u8 = 1 << 4;
const BOTH_NAN: u8 = 1 << 5;
const ORDERED: u8 = LESS | EQUAL | GREATER;
const UNORDERED: u8 = X_NAN | Y_NAN | BOTH_NAN;
const LESS_EQUAL: u8 = LESS | EQUAL;
const GREATER_EQUAL: u8 = GREATER | EQUAL;
const LESS_GREATER: u8 = LESS | GREATER;

/// A truth value over one operand pair, read as the set of outcomes on which
/// it holds. `universe` is the outcomes the operands can produce.
struct OperandPair<'a> {
    x: &'a PreHirExpr,
    y: &'a PreHirExpr,
    universe: u8,
}

impl<'a> OperandPair<'a> {
    fn new(x: &'a PreHirExpr, y: &'a PreHirExpr) -> Self {
        let mut universe = ORDERED | UNORDERED;
        if is_number_constant(x) {
            universe &= !(X_NAN | BOTH_NAN);
        }
        if is_number_constant(y) {
            universe &= !(Y_NAN | BOTH_NAN);
        }
        Self { x, y, universe }
    }

    /// `None` when `expr` says anything about another value. `guarded` is set
    /// when it tests for NaN.
    fn outcomes(&self, expr: &PreHirExpr, guarded: &mut bool) -> Option<u8> {
        Some(match expr {
            PreHirExpr::Call { target, args, .. } if target == "__isnan" && args.len() == 1 => {
                *guarded = true;
                let tested = strip_float_casts(&args[0]);
                if is_number_constant(tested) {
                    0
                } else if tested == strip_float_casts(self.x) {
                    self.universe & (X_NAN | BOTH_NAN)
                } else if tested == strip_float_casts(self.y) {
                    self.universe & (Y_NAN | BOTH_NAN)
                } else {
                    return None;
                }
            }
            PreHirExpr::Cast {
                ty: NirType::Bool | NirType::Int { .. },
                expr,
            } => self.outcomes(expr, guarded)?,
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr,
                ..
            } => self.universe & !self.outcomes(expr, guarded)?,
            PreHirExpr::Binary { op, lhs, rhs, .. } => match op {
                PreHirBinaryOp::LogicalAnd | PreHirBinaryOp::And => {
                    self.outcomes(lhs, guarded)? & self.outcomes(rhs, guarded)?
                }
                PreHirBinaryOp::LogicalOr | PreHirBinaryOp::Or => {
                    self.outcomes(lhs, guarded)? | self.outcomes(rhs, guarded)?
                }
                _ => self.compared(*op, lhs, rhs)?,
            },
            _ => return None,
        })
    }

    fn compared(&self, op: PreHirBinaryOp, lhs: &PreHirExpr, rhs: &PreHirExpr) -> Option<u8> {
        let (less, greater) = if lhs == self.x && rhs == self.y {
            (LESS, GREATER)
        } else if lhs == self.y && rhs == self.x {
            (GREATER, LESS)
        } else {
            return None;
        };
        Some(match op {
            PreHirBinaryOp::Lt => less,
            PreHirBinaryOp::Le => less | EQUAL,
            PreHirBinaryOp::Gt => greater,
            PreHirBinaryOp::Ge => greater | EQUAL,
            PreHirBinaryOp::Eq => EQUAL,
            PreHirBinaryOp::Ne => self.universe & !EQUAL,
            _ => return None,
        })
    }

    /// The expression without `__isnan` that holds on the `ordered` outcomes,
    /// and on the unordered ones when `unordered`; `None` if no operators
    /// say that.
    fn state(&self, ordered: u8, unordered: bool) -> Option<PreHirExpr> {
        let binary = |op, lhs: PreHirExpr, rhs: PreHirExpr| PreHirExpr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: NirType::Bool,
        };
        let compare = |op| binary(op, self.x.clone(), self.y.clone());
        let less_or_greater = || {
            binary(
                PreHirBinaryOp::LogicalOr,
                compare(PreHirBinaryOp::Lt),
                compare(PreHirBinaryOp::Gt),
            )
        };
        let negated = |expr| PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(expr),
            ty: NirType::Bool,
        };
        Some(match (ordered, unordered) {
            (LESS, false) => compare(PreHirBinaryOp::Lt),
            (EQUAL, false) => compare(PreHirBinaryOp::Eq),
            (GREATER, false) => compare(PreHirBinaryOp::Gt),
            (LESS_EQUAL, false) => compare(PreHirBinaryOp::Le),
            (GREATER_EQUAL, false) => compare(PreHirBinaryOp::Ge),
            (LESS_GREATER, false) => less_or_greater(),
            (LESS, true) => negated(compare(PreHirBinaryOp::Ge)),
            (EQUAL, true) => negated(less_or_greater()),
            (GREATER, true) => negated(compare(PreHirBinaryOp::Le)),
            (LESS_EQUAL, true) => negated(compare(PreHirBinaryOp::Gt)),
            (GREATER_EQUAL, true) => negated(compare(PreHirBinaryOp::Lt)),
            (LESS_GREATER, true) => compare(PreHirBinaryOp::Ne),
            _ => return None,
        })
    }
}

/// The operands of the first comparison under the truth-value connectives.
fn first_comparison(expr: &PreHirExpr) -> Option<(&PreHirExpr, &PreHirExpr)> {
    match expr {
        PreHirExpr::Binary { op, lhs, rhs, .. } => match op {
            PreHirBinaryOp::Eq
            | PreHirBinaryOp::Ne
            | PreHirBinaryOp::Lt
            | PreHirBinaryOp::Le
            | PreHirBinaryOp::Gt
            | PreHirBinaryOp::Ge => Some((lhs, rhs)),
            PreHirBinaryOp::LogicalAnd
            | PreHirBinaryOp::And
            | PreHirBinaryOp::LogicalOr
            | PreHirBinaryOp::Or => first_comparison(lhs).or_else(|| first_comparison(rhs)),
            _ => None,
        },
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        }
        | PreHirExpr::Cast { expr, .. } => first_comparison(expr),
        _ => None,
    }
}

fn restate_predicate(expr: &PreHirExpr) -> Option<PreHirExpr> {
    // Only a node that combines or negates truth values: replacing a cast
    // would change the type its user computes in.
    let ty = match expr {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            ty,
            ..
        }
        | PreHirExpr::Binary {
            op:
                PreHirBinaryOp::LogicalAnd
                | PreHirBinaryOp::And
                | PreHirBinaryOp::LogicalOr
                | PreHirBinaryOp::Or,
            ty,
            ..
        } => ty,
        _ => return None,
    };
    let (x, y) = first_comparison(expr)?;
    // The restatement may read an operand twice and in another order. That
    // changes nothing for a memory read, and everything for a call.
    if x == y || expr_has_side_effects(expr) {
        return None;
    }
    let pair = OperandPair::new(x, y);
    let mut guarded = false;
    let outcomes = pair.outcomes(expr, &mut guarded)?;
    if !guarded {
        return None;
    }
    let unordered = match outcomes & UNORDERED {
        0 => false,
        held if held == pair.universe & UNORDERED => true,
        // True when one operand is NaN and false for the other: no operator
        // does that.
        _ => return None,
    };
    let restated = pair.state(outcomes & ORDERED, unordered)?;
    // A comparison is an `int` 0 or 1. Only a type whose arithmetic differs
    // from `int`'s has to be said.
    Some(match ty {
        NirType::Int { bits, signed } if *bits > 32 || (*bits == 32 && !signed) => {
            PreHirExpr::Cast {
                ty: ty.clone(),
                expr: Box::new(restated),
            }
        }
        _ => restated,
    })
}

fn restate_expr(expr: &mut PreHirExpr) -> bool {
    if let Some(restated) = restate_predicate(expr) {
        *expr = restated;
        return true;
    }
    visit_children(expr, restate_expr)
}

fn strip_float_casts(expr: &PreHirExpr) -> &PreHirExpr {
    match expr {
        PreHirExpr::Cast {
            ty: NirType::Float { .. },
            expr,
        } => strip_float_casts(expr),
        _ => expr,
    }
}

/// A constant that is not NaN, so comparing with it needs no guard.
fn is_number_constant(expr: &PreHirExpr) -> bool {
    match strip_float_casts(expr) {
        PreHirExpr::Const(0, _) => true,
        PreHirExpr::Const(bits, NirType::Float { bits: 32 }) => {
            !f32::from_bits(*bits as u32).is_nan()
        }
        PreHirExpr::Const(bits, NirType::Float { bits: 64 }) => {
            !f64::from_bits(*bits as u64).is_nan()
        }
        _ => false,
    }
}

/// The variable `expr` is, or converts to another float type: it is NaN
/// exactly when `expr` is.
fn get_var_name(expr: &PreHirExpr) -> Option<&str> {
    match strip_float_casts(expr) {
        PreHirExpr::Var(name) => Some(name),
        _ => None,
    }
}

fn get_isnan_var(expr: &PreHirExpr) -> Option<&str> {
    match expr {
        PreHirExpr::Call { target, args, .. } if target == "__isnan" => {
            if args.len() == 1 {
                get_var_name(&args[0])
            } else {
                None
            }
        }
        _ => None,
    }
}

fn get_negated_isnan_var(expr: &PreHirExpr) -> Option<&str> {
    match expr {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: inner,
            ..
        } => get_isnan_var(inner),
        _ => None,
    }
}

/// The unordered half of an x86 floating-point compare.
///
/// `fucompe` (x86 `ia.sinc`) is what `ucomisd`/`comiss` and friends expand to,
/// and it defines the three flags a conditional jump can read as:
///
/// ```text
/// PF = nan(a) || nan(b)
/// ZF = PF | ( a f== b )
/// CF = PF | ( a f<  b )
/// ```
///
/// `PF` has one use in each of the other two, so it inlines, and every
/// comparison that survives to the emitted C carries its own
/// `__isnan(a) || __isnan(b)`.  A five-node source range check comes out
/// holding eleven `||`s.  Dropping the unordered case would change IEEE
/// behavior (e.g. `isnan(x) || x < 1.0` is true for NaN while `x < 1.0` is
/// false), so only `!=` -- which is already unordered-true -- may lose its
/// guard.
///
/// `PF` read on its own is left alone -- that is a real `jp`/`jnp` NaN test,
/// not this idiom.
fn nan_guard_args(expr: &PreHirExpr, out: &mut Vec<PreHirExpr>) -> bool {
    match expr {
        PreHirExpr::Call { target, args, .. } if target == "__isnan" && args.len() == 1 => {
            out.push(strip_float_casts(&args[0]).clone());
            true
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr | PreHirBinaryOp::Or,
            lhs,
            rhs,
            ..
        } => nan_guard_args(lhs, out) && nan_guard_args(rhs, out),
        PreHirExpr::Cast { expr: inner, .. } => nan_guard_args(inner, out),
        _ => false,
    }
}

/// Structural match that ignores the width a float cast claims and the type a
/// constant carries.  `nan(0)` and the `0` in `x f> 0` are the same operand
/// even though the guard reads it as a double and the compare as a float.
fn same_operand(a: &PreHirExpr, b: &PreHirExpr) -> bool {
    match (strip_float_casts(a), strip_float_casts(b)) {
        (PreHirExpr::Const(x, _), PreHirExpr::Const(y, _)) => x == y,
        (x, y) => x == y,
    }
}

/// Whether evaluating `expr` has no effects and reads no memory a guard
/// removal could newly evaluate or skip.
fn is_nan_fold_effect_free(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => true,
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            is_nan_fold_effect_free(expr)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            is_nan_fold_effect_free(lhs) && is_nan_fold_effect_free(rhs)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            is_nan_fold_effect_free(cond)
                && is_nan_fold_effect_free(then_expr)
                && is_nan_fold_effect_free(else_expr)
        }
        // `__isnan` itself is a pure probe of its operand.
        PreHirExpr::Call { target, args, .. } if target == "__isnan" => {
            args.iter().all(is_nan_fold_effect_free)
        }
        PreHirExpr::Call { .. }
        | PreHirExpr::Load { .. }
        | PreHirExpr::PtrOffset { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::FieldAccess { .. }
        | PreHirExpr::AggregateCopy { .. } => false,
    }
}

/// `(nan(a) || nan(b)) | (a != b)` -> `a != b`.
///
/// Every operand the guard tests has to appear in the comparison, and only
/// `!=` is unordered-true, so `isnan(a) || a < b` and friends are left alone:
/// removing the guard would turn a NaN-true expression into false.
fn fold_unordered_compare(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalOr | PreHirBinaryOp::Or,
        lhs,
        rhs,
        ..
    } = expr
    else {
        return None;
    };
    for (guard, other) in [(lhs, rhs), (rhs, lhs)] {
        let mut args = Vec::new();
        if !nan_guard_args(guard, &mut args) || args.is_empty() {
            continue;
        }
        let PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs: cmp_lhs,
            rhs: cmp_rhs,
            ..
        } = &**other
        else {
            continue;
        };
        if !is_nan_fold_effect_free(other) {
            continue;
        }
        let operands = [&**cmp_lhs, &**cmp_rhs];
        if args
            .iter()
            .all(|arg| operands.iter().any(|o| same_operand(arg, o)))
        {
            return Some((**other).clone());
        }
    }
    None
}

/// Whether `operand` is a direct comparison involving `var_name` whose result
/// on NaN matches what removing the guard needs.
fn operand_is_comparison_involving_var(
    operand: &PreHirExpr,
    var_name: &str,
    accepts: fn(PreHirBinaryOp) -> bool,
) -> bool {
    let PreHirExpr::Binary { op, lhs, rhs, .. } = operand else {
        return false;
    };
    accepts(*op) && (get_var_name(lhs) == Some(var_name) || get_var_name(rhs) == Some(var_name))
}

/// Ordered comparisons are false when either operand is NaN.
fn ordered_nan_false(op: PreHirBinaryOp) -> bool {
    matches!(
        op,
        PreHirBinaryOp::Eq
            | PreHirBinaryOp::Lt
            | PreHirBinaryOp::Le
            | PreHirBinaryOp::Gt
            | PreHirBinaryOp::Ge
    )
}

/// `!=` is the one C comparison that is true when an operand is NaN.
fn unordered_nan_true(op: PreHirBinaryOp) -> bool {
    matches!(op, PreHirBinaryOp::Ne)
}

fn collect_and_operands(expr: &PreHirExpr, operands: &mut Vec<PreHirExpr>) {
    if let PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalAnd,
        lhs,
        rhs,
        ..
    } = expr
    {
        collect_and_operands(lhs, operands);
        collect_and_operands(rhs, operands);
    } else {
        operands.push(expr.clone());
    }
}

fn collect_or_operands(expr: &PreHirExpr, operands: &mut Vec<PreHirExpr>) {
    if let PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalOr,
        lhs,
        rhs,
        ..
    } = expr
    {
        collect_or_operands(lhs, operands);
        collect_or_operands(rhs, operands);
    } else {
        operands.push(expr.clone());
    }
}

fn rebuild_and_tree(mut operands: Vec<PreHirExpr>) -> PreHirExpr {
    if operands.is_empty() {
        return PreHirExpr::Const(1, NirType::Bool);
    }
    let mut expr = operands.remove(0);
    for op in operands {
        expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs: Box::new(expr),
            rhs: Box::new(op),
            ty: NirType::Bool,
        };
    }
    expr
}

fn rebuild_or_tree(mut operands: Vec<PreHirExpr>) -> PreHirExpr {
    if operands.is_empty() {
        return PreHirExpr::Const(0, NirType::Bool);
    }
    let mut expr = operands.remove(0);
    for op in operands {
        expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr,
            lhs: Box::new(expr),
            rhs: Box::new(op),
            ty: NirType::Bool,
        };
    }
    expr
}

fn visit_children(expr: &mut PreHirExpr, visit: fn(&mut PreHirExpr) -> bool) -> bool {
    let mut changed = false;
    match expr {
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            changed |= visit(inner);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            changed |= visit(lhs);
            changed |= visit(rhs);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                changed |= visit(arg);
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            changed |= visit(cond);
            changed |= visit(then_expr);
            changed |= visit(else_expr);
        }
        PreHirExpr::Index { base, index, .. } => {
            changed |= visit(base);
            changed |= visit(index);
        }
        _ => {}
    }
    changed
}

fn visit_expr(expr: &mut PreHirExpr) -> bool {
    // Recurse first
    let changed = visit_children(expr, visit_expr);

    // The unordered-compare idiom first: it rewrites the operand the
    // And/Or rules below want to look at.
    if let Some(folded) = fold_unordered_compare(expr) {
        *expr = folded;
        return true;
    }

    // Now try optimizing the current expression
    if let PreHirExpr::Binary { op, .. } = expr {
        if *op == PreHirBinaryOp::LogicalAnd {
            let mut operands = Vec::new();
            collect_and_operands(expr, &mut operands);

            let mut to_remove = HashSet::default();
            for (idx, operand) in operands.iter().enumerate() {
                if let Some(var_name) = get_negated_isnan_var(operand) {
                    // `!isnan(x) && (x < y)` is `x < y`: an ordered compare is
                    // false on NaN, matching the guard. A `!=` compare is
                    // true on NaN, so that guard must stay.
                    let has_ordered_comparison =
                        operands.iter().enumerate().any(|(o_idx, o_operand)| {
                            o_idx != idx
                                && operand_is_comparison_involving_var(
                                    o_operand,
                                    var_name,
                                    ordered_nan_false,
                                )
                        });
                    if has_ordered_comparison {
                        to_remove.insert(idx);
                    }
                }
            }
            if !to_remove.is_empty()
                && to_remove.len() < operands.len()
                && operands
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| !to_remove.contains(idx))
                    .all(|(_, operand)| is_nan_fold_effect_free(operand))
            {
                let mut new_operands = Vec::new();
                for (idx, operand) in operands.into_iter().enumerate() {
                    if !to_remove.contains(&idx) {
                        new_operands.push(operand);
                    }
                }
                *expr = rebuild_and_tree(new_operands);
                return true;
            }
        } else if *op == PreHirBinaryOp::LogicalOr {
            let mut operands = Vec::new();
            collect_or_operands(expr, &mut operands);

            let mut to_remove = HashSet::default();
            for (idx, operand) in operands.iter().enumerate() {
                if let Some(var_name) = get_isnan_var(operand) {
                    // `isnan(x) || (x != y)` is `x != y`, because `!=` is
                    // true on NaN. For `<`, `==`, ... the guard is the only
                    // operand that is true on NaN, so it must stay.
                    let has_unordered_true_comparison =
                        operands.iter().enumerate().any(|(o_idx, o_operand)| {
                            o_idx != idx
                                && operand_is_comparison_involving_var(
                                    o_operand,
                                    var_name,
                                    unordered_nan_true,
                                )
                        });
                    if has_unordered_true_comparison {
                        to_remove.insert(idx);
                    }
                }
            }
            if !to_remove.is_empty()
                && to_remove.len() < operands.len()
                && operands
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| !to_remove.contains(idx))
                    .all(|(_, operand)| is_nan_fold_effect_free(operand))
            {
                let mut new_operands = Vec::new();
                for (idx, operand) in operands.into_iter().enumerate() {
                    if !to_remove.contains(&idx) {
                        new_operands.push(operand);
                    }
                }
                *expr = rebuild_or_tree(new_operands);
                return true;
            }
        }
    }

    changed
}

fn visit_stmt(stmt: &mut PreHirStmt, visit: fn(&mut PreHirExpr) -> bool) -> bool {
    let mut changed = false;
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            changed |= visit(rhs);
            match lhs {
                PreHirLValue::Deref { ptr, .. } => {
                    changed |= visit(ptr);
                }
                PreHirLValue::Index { base, index, .. } => {
                    changed |= visit(base);
                    changed |= visit(index);
                }
                PreHirLValue::FieldAccess { base, .. } => {
                    changed |= visit(base);
                }
                _ => {}
            }
        }
        PreHirStmt::Expr(expr, _) => {
            changed |= visit(expr);
        }
        PreHirStmt::VaStart { va_list, .. } => {
            changed |= visit(va_list);
        }
        PreHirStmt::Block(body) => {
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body) {
                changed |= visit_stmt(s, visit);
            }
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
            changed |= visit(cond);
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body) {
                changed |= visit_stmt(s, visit);
            }
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(i) = init {
                changed |= visit_stmt(i.as_mut(), visit);
            }
            if let Some(c) = cond {
                changed |= visit(c);
            }
            if let Some(u) = update {
                changed |= visit_stmt(u.as_mut(), visit);
            }
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body) {
                changed |= visit_stmt(s, visit);
            }
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            changed |= visit(cond);
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body) {
                changed |= visit_stmt(s, visit);
            }
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body) {
                changed |= visit_stmt(s, visit);
            }
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            changed |= visit(expr);
            for case in cases {
                for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body) {
                    changed |= visit_stmt(s, visit);
                }
            }
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default) {
                changed |= visit_stmt(s, visit);
            }
        }
        PreHirStmt::Return(Some(expr), _) => {
            changed |= visit(expr);
        }
        _ => {}
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f32_ty() -> NirType {
        NirType::Float { bits: 32 }
    }

    fn bool_ty() -> NirType {
        NirType::Bool
    }

    fn isnan(x: &str) -> PreHirExpr {
        PreHirExpr::Call {
            origin: None,
            target: "__isnan".to_string(),
            args: vec![PreHirExpr::Var(x.to_string())],
            ty: bool_ty(),
        }
    }

    fn not_isnan(x: &str) -> PreHirExpr {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(isnan(x)),
            ty: bool_ty(),
        }
    }

    fn cmp(op: PreHirBinaryOp, x: &str) -> PreHirExpr {
        PreHirExpr::Binary {
            op,
            lhs: Box::new(PreHirExpr::Var(x.to_string())),
            rhs: Box::new(PreHirExpr::Const(1, f32_ty())),
            ty: bool_ty(),
        }
    }

    fn logical(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: bool_ty(),
        }
    }

    fn run_on(rhs: PreHirExpr) -> (bool, PreHirExpr) {
        let mut func = PreHirFunction {
            name: "nan_guard".to_string(),
            body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("res".to_string()),
                rhs,
            }],
            ..Default::default()
        };
        let changed = apply_ignore_nan_pass(&mut func);
        let PreHirStmt::Assign { rhs, .. } = func.body.remove(0) else {
            unreachable!()
        };
        (changed, rhs)
    }

    #[test]
    fn keeps_unordered_predicate_for_ordered_comparisons() {
        // isnan(x) || x < 1.0 is true for NaN; x < 1.0 is false.
        let guarded = logical(
            PreHirBinaryOp::LogicalOr,
            isnan("x"),
            cmp(PreHirBinaryOp::Lt, "x"),
        );
        assert!(fold_unordered_compare(&guarded).is_none());
        let (changed, after) = run_on(guarded.clone());
        assert!(!changed);
        assert_eq!(after, guarded);

        // !isnan(x) && x != 1.0 is false for NaN; x != 1.0 is true.
        let and_not = logical(
            PreHirBinaryOp::LogicalAnd,
            not_isnan("x"),
            cmp(PreHirBinaryOp::Ne, "x"),
        );
        let (changed, after) = run_on(and_not.clone());
        assert!(!changed);
        assert_eq!(after, and_not);
    }

    #[test]
    fn removes_only_nan_guards_the_comparison_already_preserves() {
        let ordered = cmp(PreHirBinaryOp::Lt, "x");
        let (changed, after) = run_on(logical(
            PreHirBinaryOp::LogicalAnd,
            not_isnan("x"),
            ordered.clone(),
        ));
        assert!(changed);
        assert_eq!(after, ordered);

        let unordered = cmp(PreHirBinaryOp::Ne, "x");
        let (changed, after) = run_on(logical(
            PreHirBinaryOp::LogicalOr,
            isnan("x"),
            unordered.clone(),
        ));
        assert!(changed);
        assert_eq!(after, unordered);
    }

    fn against_zero(op: PreHirBinaryOp, ty: NirType) -> PreHirExpr {
        PreHirExpr::Binary {
            op,
            lhs: Box::new(PreHirExpr::Cast {
                ty: ty.clone(),
                expr: Box::new(PreHirExpr::Var("x".to_string())),
            }),
            rhs: Box::new(PreHirExpr::Const(0, ty)),
            ty: bool_ty(),
        }
    }

    /// `(int)x` is some integer for a NaN `x`, so the guard on `x` still
    /// decides the answer. A float conversion keeps a NaN a NaN.
    #[test]
    fn keeps_a_guard_over_a_converted_operand() {
        use PreHirBinaryOp::{Eq, LogicalAnd, LogicalOr, Ne, Or};
        let int = NirType::Int {
            bits: 32,
            signed: true,
        };
        for (join, guard, op) in [
            (LogicalAnd, not_isnan("x"), Eq),
            (LogicalOr, isnan("x"), Ne),
            (Or, isnan("x"), Ne),
        ] {
            let guarded = logical(join, guard, against_zero(op, int.clone()));
            let (changed, after) = run_on(guarded.clone());
            assert!(!changed, "{guarded:?}");
            assert_eq!(after, guarded);
        }

        let widened = against_zero(Eq, NirType::Float { bits: 64 });
        let guarded = logical(LogicalAnd, not_isnan("x"), widened.clone());
        assert_eq!(run_on(guarded).1, widened);
    }

    #[test]
    fn keeps_guard_when_removal_would_evaluate_a_side_effecting_operand() {
        let call = PreHirExpr::Call {
            origin: None,
            target: "probe".to_string(),
            args: vec![],
            ty: bool_ty(),
        };
        let guarded = logical(
            PreHirBinaryOp::LogicalAnd,
            logical(PreHirBinaryOp::LogicalAnd, not_isnan("x"), call),
            cmp(PreHirBinaryOp::Lt, "x"),
        );
        let (changed, after) = run_on(guarded.clone());
        assert!(!changed);
        assert_eq!(after, guarded);
    }
}

#[cfg(test)]
mod unordered_predicate_tests {
    use super::*;
    use PreHirBinaryOp::{Eq, Ge, Gt, Le, LogicalAnd, LogicalOr, Lt, Ne, Or};

    const SAMPLES: [f64; 7] = [
        f64::NEG_INFINITY,
        -1.0,
        -0.0,
        0.0,
        1.0,
        f64::INFINITY,
        f64::NAN,
    ];

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn bin(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: NirType::Bool,
        }
    }

    fn not(expr: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(expr),
            ty: NirType::Bool,
        }
    }

    fn call(target: &str, args: Vec<PreHirExpr>) -> PreHirExpr {
        PreHirExpr::Call {
            origin: None,
            target: target.to_string(),
            args,
            ty: NirType::Bool,
        }
    }

    fn isnan(name: &str) -> PreHirExpr {
        call("__isnan", vec![var(name)])
    }

    /// `PF`: the operands are unordered.
    fn unordered() -> PreHirExpr {
        bin(LogicalOr, isnan("x"), isnan("y"))
    }

    fn cmp(op: PreHirBinaryOp) -> PreHirExpr {
        bin(op, var("x"), var("y"))
    }

    /// A flag as `fucompe` defines it: `PF | (x CMP y)`.
    fn flag(op: PreHirBinaryOp) -> PreHirExpr {
        bin(Or, unordered(), cmp(op))
    }

    fn value(expr: &PreHirExpr, x: f64, y: f64) -> f64 {
        let truth = |holds: bool| f64::from(u8::from(holds));
        match expr {
            PreHirExpr::Var(name) if name == "x" => x,
            PreHirExpr::Var(name) if name == "y" => y,
            PreHirExpr::Const(bits, _) => f64::from_bits(*bits as u64),
            PreHirExpr::Cast { expr, .. } => value(expr, x, y),
            PreHirExpr::Call { target, args, .. } if target == "__isnan" => {
                truth(value(&args[0], x, y).is_nan())
            }
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr,
                ..
            } => truth(value(expr, x, y) == 0.0),
            PreHirExpr::Binary { op, lhs, rhs, .. } => {
                let (a, b) = (value(lhs, x, y), value(rhs, x, y));
                truth(match op {
                    Eq => a == b,
                    Ne => a != b,
                    Lt => a < b,
                    Le => a <= b,
                    Gt => a > b,
                    Ge => a >= b,
                    LogicalAnd | PreHirBinaryOp::And => a != 0.0 && b != 0.0,
                    LogicalOr | Or => a != 0.0 || b != 0.0,
                    other => panic!("no value for {other:?}"),
                })
            }
            other => panic!("no value for {other:?}"),
        }
    }

    fn ret(expr: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Return(Some(expr), Default::default())
    }

    fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name.to_string()),
            rhs,
            origin: Default::default(),
        }
    }

    /// A function of two floats `x` and `y`, with the flags `pf` and `zf`,
    /// their user `r` and a float `a` as locals.
    fn function(body: Vec<PreHirStmt>) -> PreHirFunction {
        let binding = |name: &str, ty: NirType| PreHirBinding {
            name: name.to_string(),
            ty,
            surface_type_name: None,
            origin: None,
            initializer: None,
        };
        let float = || NirType::Float { bits: 32 };
        PreHirFunction {
            params: vec![binding("x", float()), binding("y", float())],
            locals: vec![
                binding("pf", NirType::Bool),
                binding("zf", NirType::Bool),
                binding("r", NirType::Bool),
                binding("a", float()),
            ],
            body,
            ..Default::default()
        }
    }

    fn run(expr: PreHirExpr) -> PreHirExpr {
        let mut func = function(vec![ret(expr)]);
        fold_unordered_predicates(&mut func);
        match func.body.pop() {
            Some(PreHirStmt::Return(Some(expr), _)) => expr,
            other => panic!("return was rewritten into {other:?}"),
        }
    }

    fn assert_same_truth_table(before: &PreHirExpr, after: &PreHirExpr) {
        for x in SAMPLES {
            for y in SAMPLES {
                assert_eq!(
                    value(before, x, y) != 0.0,
                    value(after, x, y) != 0.0,
                    "{before:?} -> {after:?} at x={x} y={y}"
                );
            }
        }
    }

    #[test]
    fn restates_each_unordered_identity() {
        let either = || bin(LogicalOr, cmp(Lt), cmp(Gt));
        let swapped = |op| bin(op, var("y"), var("x"));
        let cases = [
            (flag(Lt), not(cmp(Ge))),
            (flag(Gt), not(cmp(Le))),
            (flag(Le), not(cmp(Gt))),
            (flag(Ge), not(cmp(Lt))),
            (flag(Eq), not(either())),
            (flag(Ne), cmp(Ne)),
            (bin(LogicalOr, flag(Lt), flag(Eq)), not(cmp(Gt))),
            (not(flag(Lt)), cmp(Ge)),
            (not(flag(Le)), cmp(Gt)),
            (not(flag(Eq)), either()),
            (bin(LogicalAnd, not(flag(Lt)), not(flag(Eq))), cmp(Gt)),
            (bin(Or, unordered(), swapped(Lt)), not(swapped(Ge))),
            (
                bin(
                    LogicalAnd,
                    bin(LogicalAnd, not(isnan("x")), not(isnan("y"))),
                    cmp(Lt),
                ),
                cmp(Lt),
            ),
        ];
        for (before, expected) in cases {
            assert_same_truth_table(&before, &expected);
            assert_eq!(run(before.clone()), expected, "{before:?}");
        }
    }

    /// `pair`, its negation, and `pair` joined with each flag either way.
    fn variants(pair: &PreHirExpr, flags: &[PreHirExpr]) -> Vec<PreHirExpr> {
        let joined = [LogicalAnd, Or].into_iter().flat_map(|op| {
            flags
                .iter()
                .map(move |flag| bin(op, flag.clone(), pair.clone()))
        });
        [pair.clone(), not(pair.clone())]
            .into_iter()
            .chain(joined)
            .collect()
    }

    /// Every conjunction and disjunction of the atoms and their negations,
    /// and each of those against a flag: folded or not, NaN on either side
    /// must answer as before.
    #[test]
    fn never_changes_a_truth_table() {
        let atoms = [
            unordered(),
            isnan("x"),
            isnan("y"),
            cmp(Lt),
            cmp(Le),
            cmp(Eq),
            cmp(Ne),
            cmp(Gt),
            cmp(Ge),
            bin(Lt, var("y"), var("x")),
        ];
        let leaves: Vec<PreHirExpr> = atoms
            .iter()
            .cloned()
            .chain(atoms.iter().cloned().map(not))
            .collect();
        let flags = [flag(Lt), flag(Eq), not(flag(Lt)), not(flag(Eq))];
        let pairs = leaves.iter().flat_map(|a| {
            leaves
                .iter()
                .flat_map(move |b| [LogicalAnd, LogicalOr].map(|op| bin(op, a.clone(), b.clone())))
        });
        let mut folded = 0usize;
        for before in pairs.flat_map(|pair| variants(&pair, &flags)) {
            let after = run(before.clone());
            folded += usize::from(after != before);
            assert_same_truth_table(&before, &after);
        }
        assert!(folded > 1000, "only {folded} predicates were restated");
    }

    #[test]
    fn a_constant_operand_needs_no_guard_unless_it_is_nan() {
        let float =
            |value: f64| PreHirExpr::Const(value.to_bits() as i64, NirType::Float { bits: 64 });
        let guarded = |bound| bin(Or, isnan("x"), bin(Lt, var("x"), bound));
        assert_eq!(run(guarded(float(1.0))), not(bin(Ge, var("x"), float(1.0))));
        assert_eq!(run(guarded(float(f64::NAN))), guarded(float(f64::NAN)));
    }

    #[test]
    fn keeps_what_no_operator_states() {
        let probe = || call("probe", vec![]);
        for kept in [
            unordered(),
            not(unordered()),
            bin(Or, isnan("x"), cmp(Lt)),
            bin(Or, isnan("z"), cmp(Lt)),
            bin(Or, unordered(), bin(Lt, var("x"), var("z"))),
            bin(
                Or,
                bin(LogicalOr, call("__isnan", vec![probe()]), isnan("y")),
                bin(Lt, probe(), var("y")),
            ),
        ] {
            assert_eq!(run(kept.clone()), kept);
        }
    }

    /// A flag is a byte to the builder. `int` holds its value, so only a type
    /// that computes unlike `int` keeps a cast.
    #[test]
    fn casts_only_where_the_node_type_computes_unlike_int() {
        let typed = |ty| PreHirExpr::Binary {
            op: Or,
            lhs: Box::new(unordered()),
            rhs: Box::new(cmp(Lt)),
            ty,
        };
        let int = |bits, signed| NirType::Int { bits, signed };
        for ty in [int(8, false), int(8, true), int(16, false), int(32, true)] {
            assert_eq!(run(typed(ty.clone())), not(cmp(Ge)), "{ty:?}");
        }
        for ty in [int(32, false), int(64, false), int(64, true)] {
            let cast = PreHirExpr::Cast {
                ty: ty.clone(),
                expr: Box::new(not(cmp(Ge))),
            };
            assert_eq!(run(typed(ty)), cast);
        }
    }

    #[test]
    fn reaches_nested_predicates_and_keeps_a_wider_type() {
        let wide = NirType::Int {
            bits: 64,
            signed: false,
        };
        let typed = PreHirExpr::Binary {
            op: Or,
            lhs: Box::new(unordered()),
            rhs: Box::new(cmp(Lt)),
            ty: wide.clone(),
        };
        let guard = |cond| PreHirStmt::If {
            cond,
            then_body: std::rc::Rc::new(vec![PreHirStmt::Break]),
            else_body: std::rc::Rc::new(vec![]),
            origin: Default::default(),
        };
        let looped = |cond, value| {
            vec![PreHirStmt::While {
                cond: var("z"),
                body: std::rc::Rc::new(vec![
                    guard(cond),
                    PreHirStmt::Return(Some(value), Default::default()),
                ]),
                origin: Default::default(),
            }]
        };
        let mut func = function(looped(flag(Lt), typed));
        assert!(fold_unordered_predicates(&mut func));
        assert_eq!(
            func.body,
            looped(
                not(cmp(Ge)),
                PreHirExpr::Cast {
                    ty: wide,
                    expr: Box::new(not(cmp(Ge))),
                }
            )
        );
    }

    /// `ZF && !PF` is how x86 spells `==`.
    #[test]
    fn rejoins_the_zero_and_parity_flags_into_equality() {
        let read = || bin(LogicalAnd, var("zf"), not(var("pf")));
        let nest = |stmts| vec![PreHirStmt::Block(std::rc::Rc::new(stmts))];
        let mut func = function(nest(vec![
            assign("pf", unordered()),
            assign("zf", flag(Eq)),
            assign("r", read()),
            ret(var("r")),
        ]));
        assert!(fold_unordered_predicates(&mut func));
        assert_eq!(func.body, nest(vec![assign("r", cmp(Eq)), ret(var("r"))]));

        let branch = |cond| PreHirStmt::If {
            cond,
            then_body: std::rc::Rc::new(vec![PreHirStmt::Break]),
            else_body: std::rc::Rc::new(vec![]),
            origin: Default::default(),
        };
        let mut func = function(vec![
            assign("pf", unordered()),
            assign("zf", flag(Eq)),
            branch(read()),
        ]);
        fold_unordered_predicates(&mut func);
        assert_eq!(func.body, vec![branch(cmp(Eq))]);
    }

    fn when(cond: PreHirExpr, then: Vec<PreHirStmt>, other: Vec<PreHirStmt>) -> PreHirStmt {
        PreHirStmt::If {
            cond,
            then_body: std::rc::Rc::new(then),
            else_body: std::rc::Rc::new(other),
            origin: Default::default(),
        }
    }

    /// `jne` then `jp` tests the flags in turn: unordered-or-equal around
    /// ordered, which together are `==`.
    #[test]
    fn states_nested_flag_branches_as_one_equality() {
        let ordered = || bin(LogicalAnd, not(isnan("x")), not(isnan("y")));
        let body = || vec![PreHirStmt::Break];
        for (outer, inner, expected) in [
            (flag(Eq), ordered(), cmp(Eq)),
            (ordered(), flag(Eq), cmp(Eq)),
            (flag(Lt), ordered(), cmp(Lt)),
        ] {
            let both = bin(LogicalAnd, outer.clone(), inner.clone());
            assert_same_truth_table(&both, &expected);
            let nested = vec![when(inner, body(), vec![])];
            let mut func = function(vec![when(outer, nested, vec![])]);
            assert!(fold_unordered_predicates(&mut func));
            assert_eq!(func.body, vec![when(expected, body(), vec![])]);
        }
    }

    #[test]
    fn keeps_nested_branches_that_are_not_one_test() {
        let ordered = || bin(LogicalAnd, not(isnan("x")), not(isnan("y")));
        let other = || bin(LogicalAnd, not(isnan("x")), not(isnan("z")));
        let body = || vec![PreHirStmt::Break];
        let inner = || when(ordered(), body(), vec![]);
        let outer = |then| when(flag(Eq), then, vec![]);
        for kept in [
            when(flag(Eq), vec![inner()], body()),
            outer(vec![when(ordered(), body(), body())]),
            outer(vec![assign("x", var("z")), inner()]),
            outer(vec![inner(), PreHirStmt::Break]),
            outer(vec![when(other(), body(), vec![])]),
        ] {
            let mut func = function(vec![kept]);
            fold_unordered_predicates(&mut func);
            let Some(PreHirStmt::If { then_body, .. }) = func.body.first() else {
                panic!("not a branch: {:?}", func.body);
            };
            assert!(
                then_body
                    .iter()
                    .any(|stmt| matches!(stmt, PreHirStmt::If { .. } | PreHirStmt::Assign { .. })),
                "{then_body:?}"
            );
        }
    }

    /// The two flags of one comparison may name an operand through different
    /// copies of it.
    #[test]
    fn rejoins_flags_that_name_an_operand_through_a_copy() {
        let zf = || {
            let nan = bin(LogicalOr, isnan("a"), isnan("y"));
            assign("zf", bin(Or, nan, bin(Eq, var("a"), var("y"))))
        };
        let pf = || assign("pf", unordered());
        let read = || assign("r", bin(LogicalAnd, var("zf"), not(var("pf"))));
        let copy = || assign("a", var("x"));

        let mut func = function(vec![copy(), pf(), zf(), read()]);
        fold_unordered_predicates(&mut func);
        assert_eq!(func.body, vec![copy(), assign("r", cmp(Eq))]);

        // `a` no longer says what `x` holds.
        let overwrite = || assign("x", var("z"));
        let mut func = function(vec![copy(), overwrite(), pf(), zf(), read()]);
        fold_unordered_predicates(&mut func);
        assert_ne!(func.body.last(), Some(&assign("r", cmp(Eq))));
    }

    fn load(name: &str) -> PreHirExpr {
        PreHirExpr::Load {
            ptr: Box::new(var(name)),
            ty: NirType::Float { bits: 32 },
        }
    }

    /// `PF` for a value read from memory against `y`.
    fn unordered_load() -> PreHirExpr {
        bin(LogicalOr, call("__isnan", vec![load("p")]), isnan("y"))
    }

    /// A memory read is not an effect: every reading of it in one expression
    /// sees the same value.
    #[test]
    fn restates_a_comparison_of_a_memory_read() {
        let before = bin(Or, unordered_load(), bin(Lt, load("p"), var("y")));
        assert_eq!(run(before), not(bin(Ge, load("p"), var("y"))));
    }

    #[test]
    fn a_flag_that_reads_memory_crosses_only_other_flags() {
        let pf = || assign("pf", unordered_load());
        let zf = || {
            let equal = bin(Eq, load("p"), var("y"));
            assign("zf", bin(Or, unordered_load(), equal))
        };
        let read = || assign("r", bin(LogicalAnd, var("zf"), not(var("pf"))));

        let mut func = function(vec![pf(), zf(), read()]);
        fold_unordered_predicates(&mut func);
        assert_eq!(func.body, vec![assign("r", bin(Eq, load("p"), var("y")))]);

        // `a` may be what `p` points at.
        let mut func = function(vec![pf(), assign("a", var("z")), zf(), read()]);
        fold_unordered_predicates(&mut func);
        assert_eq!(func.body.first(), Some(&pf()));
    }

    #[test]
    fn leaves_a_flag_where_its_value_could_change() {
        let pf = || assign("pf", unordered());
        let read = || assign("r", bin(LogicalAnd, var("zf"), not(var("pf"))));
        let probe = || call("probe", vec![]);
        for between in [
            // an operand is written
            assign("x", var("z")),
            // the flag is written again
            assign("pf", var("z")),
            // a call can write an operand that is a global
            assign("z", probe()),
            PreHirStmt::Expr(probe(), Default::default()),
            // the flag is read a second time
            assign("z", var("pf")),
            // control leaves the straight line
            PreHirStmt::Label("join".to_string()),
        ] {
            let mut func = function(vec![pf(), between.clone(), assign("zf", flag(Eq)), read()]);
            fold_unordered_predicates(&mut func);
            assert_eq!(func.body.first(), Some(&pf()), "{between:?}");
        }

        // A name that is not a local is a global, and writing it is a store.
        let stored = || assign("DAT_1", unordered());
        let mut func = function(vec![stored(), ret(not(var("DAT_1")))]);
        fold_unordered_predicates(&mut func);
        assert_eq!(func.body.first(), Some(&stored()));
    }
}
