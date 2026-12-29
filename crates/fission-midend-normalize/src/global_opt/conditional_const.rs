use super::licm::stmts_write_memory;
use crate::analysis::exposure::{exposed_locals, exposed_names};
use crate::cleanup::expr_has_side_effects;
use crate::prelude::*;
use crate::{HashMap, HashSet};

/// Scans the structured HIR and propagates constant values within branch scopes
/// where they are constrained by conditions (e.g., `if (x == 5) { ... }`).
///
/// Also tracks relational branch constraints (`var CMP const`) as per-variable
/// signed/unsigned intervals. A nested `if` condition on the same, unmodified
/// variable that is fully decided by dominating conditions folds to a constant;
/// the cleanup family (`simplify_empty_and_constant_ifs`) then removes the dead
/// arm. This is what erases re-tests left behind by duplicated join tails.
pub fn apply_conditional_const_pass(func: &mut PreHirFunction) -> bool {
    let mut binding_types = HashMap::default();
    for local in &func.locals {
        binding_types.insert(local.name.clone(), local.ty.clone());
    }
    for param in &func.params {
        binding_types.insert(param.name.clone(), param.ty.clone());
    }

    let mut env = HashMap::default();
    let mut ranges = RangeEnv::default();
    let scope = Scope {
        binding_types,
        exposed: exposed_names(func),
    };
    let mut changed = visit_stmts(&mut func.body, &mut env, &mut ranges, &scope);
    changed |= fold_branch_decided_selects(func);
    changed
}

/// What the walk knows about the whole function.
struct Scope {
    binding_types: HashMap<String, NirType>,
    /// Locals a call or a store through a pointer can change.
    exposed: HashSet<String>,
}

impl Scope {
    /// The variables that running `stmts` may change.
    fn written_by(&self, stmts: &[PreHirStmt], written: &mut HashSet<String>) {
        collect_written_vars(stmts, written);
        if stmts_write_memory(stmts) {
            written.extend(self.exposed.iter().cloned());
        }
    }

    /// The variables that evaluating `expr` may change.
    fn changed_by_expr(&self, expr: &PreHirExpr, written: &mut HashSet<String>) {
        if expr_has_side_effects(expr) {
            written.extend(self.exposed.iter().cloned());
        }
    }

    /// Drop what is known about the locals that evaluating `expr` may change.
    fn forget_changed_by(
        &self,
        expr: &PreHirExpr,
        env: &mut HashMap<String, PreHirExpr>,
        ranges: &mut RangeEnv,
    ) {
        if expr_has_side_effects(expr) {
            self.forget_exposed(env, ranges);
        }
    }

    fn forget_exposed(&self, env: &mut HashMap<String, PreHirExpr>, ranges: &mut RangeEnv) {
        env.retain(|name, _| !self.exposed.contains(name));
        ranges.retain(|name, _| !self.exposed.contains(name));
    }
}

// ── Selects decided by the dominating branch ─────────────────────────────────

/// A condition known to hold (`value`) or fail on the current path because an
/// enclosing `if` arm decided it, and the variables it reads.
#[derive(Clone)]
struct PathFact {
    atom: PreHirExpr,
    value: bool,
    reads: HashSet<String>,
    /// Whether the memory it reads may have been written since the branch.
    stale: bool,
    /// The selects of the branch's other arm.
    sibling: std::rc::Rc<Vec<PreHirExpr>>,
}

/// Fold `c ? a : b` to the arm the enclosing branch already decided.
///
/// A join whose incoming paths carry different values is read as a select on
/// the branch condition; when the structurer then copies the join's tail into
/// each arm of that branch, every copy keeps the whole select although the
/// arm it sits in has settled the condition: `if (set) { ... set ? A : B ...}`.
/// Inside the arm the condition's value is a path fact -- the arm is entered
/// only through that edge -- so the select is exactly the arm's value.
///
/// A fact covers only pure conditions over variables that are not among the
/// [`exposed_locals`], lives until one of those variables is assigned, and is
/// dropped at a label, where other paths join without having taken the edge.
/// After a call or a store that may write the memory a fact reads, such as a
/// global, the fact still folds the copy of a join, told apart by the other
/// arm: a copied tail puts the same select there. A select only one arm has is
/// the program reading the memory again, and stays.
///
/// Runs inside this pass and again on the finished layout, because the
/// layout cleanup is where most tails are copied into the arms.
pub fn fold_branch_decided_selects(func: &mut PreHirFunction) -> bool {
    let scope = PathScope {
        exposed: exposed_locals(func),
        memory: exposed_names(func),
    };
    let mut facts = Vec::new();
    fold_selects_in_stmts(&mut func.body, &mut facts, &scope)
}

struct PathScope {
    /// Names no fact may read: their value changes with no assignment.
    exposed: HashSet<String>,
    /// Names a call or a store through a pointer can write.
    memory: HashSet<String>,
}

/// Split a condition into the atoms it decides on the arm where it is
/// `holds`: both conjuncts of a taken `&&`, both disjuncts of a failed `||`.
fn decided_atoms(cond: &PreHirExpr, holds: bool, out: &mut Vec<(PreHirExpr, bool)>) {
    match cond {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } => decided_atoms(expr, !holds, out),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs,
            rhs,
            ..
        } if holds => {
            decided_atoms(lhs, true, out);
            decided_atoms(rhs, true, out);
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr,
            lhs,
            rhs,
            ..
        } if !holds => {
            decided_atoms(lhs, false, out);
            decided_atoms(rhs, false, out);
        }
        _ => {
            let (atom, polarity) = truth_atom(cond);
            out.push((atom.clone(), holds == polarity));
        }
    }
}

/// The value whose truthiness a condition tests, and whether the condition
/// is that truthiness (`true`) or its negation: `!x`, `x == 0` and `0 == x`
/// all test `x` negated, `x != 0` tests it plainly.
fn truth_atom(cond: &PreHirExpr) -> (&PreHirExpr, bool) {
    match cond {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } => {
            let (atom, polarity) = truth_atom(expr);
            (atom, !polarity)
        }
        PreHirExpr::Binary {
            op: op @ (PreHirBinaryOp::Eq | PreHirBinaryOp::Ne),
            lhs,
            rhs,
            ..
        } => {
            let zero = |e: &PreHirExpr| matches!(e, PreHirExpr::Const(0, _));
            let tested = if zero(rhs) {
                Some(lhs.as_ref())
            } else if zero(lhs) {
                Some(rhs.as_ref())
            } else {
                None
            };
            match tested {
                Some(inner) => {
                    let (atom, polarity) = truth_atom(inner);
                    let is_ne = matches!(op, PreHirBinaryOp::Ne);
                    (atom, if is_ne { polarity } else { !polarity })
                }
                None => (cond, true),
            }
        }
        _ => (cond, true),
    }
}

/// Variables a fact may depend on, or `None` when the expression reads
/// anything a store or call could change.
fn pure_reads(
    expr: &PreHirExpr,
    address_taken: &HashSet<String>,
    out: &mut HashSet<String>,
) -> bool {
    match expr {
        PreHirExpr::Var(name) => {
            if address_taken.contains(name) {
                return false;
            }
            out.insert(name.clone());
            true
        }
        PreHirExpr::Const(_, _) => true,
        PreHirExpr::Unary { expr: inner, .. } | PreHirExpr::Cast { expr: inner, .. } => {
            pure_reads(inner, address_taken, out)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            pure_reads(lhs, address_taken, out) && pure_reads(rhs, address_taken, out)
        }
        _ => false,
    }
}

fn path_facts_for(
    cond: &PreHirExpr,
    holds: bool,
    address_taken: &HashSet<String>,
    sibling: &std::rc::Rc<Vec<PreHirExpr>>,
) -> Vec<PathFact> {
    let mut atoms = Vec::new();
    decided_atoms(cond, holds, &mut atoms);
    atoms
        .into_iter()
        .filter_map(|(atom, value)| {
            let mut reads = HashSet::default();
            (pure_reads(&atom, address_taken, &mut reads) && !reads.is_empty()).then_some(
                PathFact {
                    atom,
                    value,
                    reads,
                    stale: false,
                    sibling: sibling.clone(),
                },
            )
        })
        .collect()
}

/// Which arm of `select`, testing `cond`, the facts choose.
fn decide_by_facts(cond: &PreHirExpr, select: &PreHirExpr, facts: &[PathFact]) -> Option<bool> {
    let (atom, polarity) = truth_atom(cond);
    facts
        .iter()
        .rev()
        .find(|fact| fact.atom == *atom)
        .filter(|fact| !fact.stale || fact.sibling.contains(select))
        .map(|fact| fact.value == polarity)
}

fn drop_facts_reading(facts: &mut Vec<PathFact>, written: &HashSet<String>) {
    facts.retain(|fact| fact.reads.is_disjoint(written));
}

/// A call or a store may have written the memory in `memory`.
fn wrote_memory(facts: &mut [PathFact], memory: &HashSet<String>) {
    for fact in facts {
        fact.stale |= !fact.reads.is_disjoint(memory);
    }
}

/// The selects of `stmts`, as written.
fn collect_selects(stmts: &[PreHirStmt], out: &mut Vec<PreHirExpr>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                collect_selects_in_expr(rhs, out);
                match lhs {
                    PreHirLValue::Var(_) => {}
                    PreHirLValue::Deref { ptr, .. } => collect_selects_in_expr(ptr, out),
                    PreHirLValue::Index { base, index, .. } => {
                        collect_selects_in_expr(base, out);
                        collect_selects_in_expr(index, out);
                    }
                    PreHirLValue::FieldAccess { base, .. } => collect_selects_in_expr(base, out),
                }
            }
            PreHirStmt::Expr(expr, _)
            | PreHirStmt::Return(Some(expr), _)
            | PreHirStmt::VaStart { va_list: expr, .. } => collect_selects_in_expr(expr, out),
            PreHirStmt::Block(body) => collect_selects(body, out),
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
                collect_selects_in_expr(cond, out);
                collect_selects(body, out);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                for part in [init, update].into_iter().flatten() {
                    collect_selects(std::slice::from_ref(part.as_ref()), out);
                }
                if let Some(cond) = cond {
                    collect_selects_in_expr(cond, out);
                }
                collect_selects(body, out);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_selects_in_expr(cond, out);
                collect_selects(then_body, out);
                collect_selects(else_body, out);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                collect_selects_in_expr(expr, out);
                for case in cases {
                    collect_selects(&case.body, out);
                }
                collect_selects(default, out);
            }
            PreHirStmt::Return(None, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

fn collect_selects_in_expr(expr: &PreHirExpr, out: &mut Vec<PreHirExpr>) {
    match expr {
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => collect_selects_in_expr(inner, out),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_selects_in_expr(lhs, out);
            collect_selects_in_expr(rhs, out);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_selects_in_expr(arg, out);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_selects_in_expr(base, out);
            collect_selects_in_expr(index, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            out.push(expr.clone());
            collect_selects_in_expr(cond, out);
            collect_selects_in_expr(then_expr, out);
            collect_selects_in_expr(else_expr, out);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
}

fn fold_selects_in_stmts(
    stmts: &mut [PreHirStmt],
    facts: &mut Vec<PathFact>,
    scope: &PathScope,
) -> bool {
    let mut changed = false;
    for stmt in stmts {
        changed |= fold_selects_in_stmt(stmt, facts, scope);
    }
    changed
}

fn fold_selects_in_body(
    body: &mut std::rc::Rc<Vec<PreHirStmt>>,
    facts: &mut Vec<PathFact>,
    scope: &PathScope,
) -> bool {
    if facts.is_empty() && !stmts_contain_select_under_if(body) {
        return false;
    }
    fold_selects_in_stmts(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body), facts, scope)
}

/// Whether a body could hold anything to fold: an `if` whose arms carry
/// facts. Keeps the walk from cloning shared bodies it will not change.
fn stmts_contain_select_under_if(stmts: &[PreHirStmt]) -> bool {
    stmts.iter().any(|stmt| match stmt {
        PreHirStmt::If { .. } => true,
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => stmts_contain_select_under_if(body),
        PreHirStmt::Switch { cases, default, .. } => {
            cases
                .iter()
                .any(|case| stmts_contain_select_under_if(&case.body))
                || stmts_contain_select_under_if(default)
        }
        _ => false,
    })
}

fn fold_selects_in_stmt(
    stmt: &mut PreHirStmt,
    facts: &mut Vec<PathFact>,
    scope: &PathScope,
) -> bool {
    let writes_memory = stmts_write_memory(std::slice::from_ref(stmt));
    // A loop tests again after its body has run.
    if writes_memory
        && matches!(
            stmt,
            PreHirStmt::While { .. } | PreHirStmt::DoWhile { .. } | PreHirStmt::For { .. }
        )
    {
        wrote_memory(facts, &scope.memory);
    }
    let mut changed = false;
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            changed |= fold_selects_in_expr(rhs, facts);
            changed |= fold_selects_in_lvalue(lhs, facts);
            if let PreHirLValue::Var(name) = lhs {
                let written = HashSet::from_iter([name.clone()]);
                drop_facts_reading(facts, &written);
            }
        }
        PreHirStmt::Expr(expr, _) => changed |= fold_selects_in_expr(expr, facts),
        PreHirStmt::VaStart { va_list, .. } => changed |= fold_selects_in_expr(va_list, facts),
        PreHirStmt::Return(expr, _) => {
            if let Some(expr) = expr {
                changed |= fold_selects_in_expr(expr, facts);
            }
            facts.clear();
        }
        PreHirStmt::Label(_) | PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue => {
            facts.clear();
        }
        PreHirStmt::Block(body) => changed |= fold_selects_in_body(body, facts, scope),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            changed |= fold_selects_in_expr(cond, facts);
            if expr_has_side_effects(cond) {
                wrote_memory(facts, &scope.memory);
            }
            // Before either arm is folded: a copied tail reads alike in both.
            let mut then_selects = Vec::new();
            collect_selects(then_body, &mut then_selects);
            let mut else_selects = Vec::new();
            collect_selects(else_body, &mut else_selects);
            let then_selects = std::rc::Rc::new(then_selects);
            let else_selects = std::rc::Rc::new(else_selects);
            let mut then_facts = facts.clone();
            then_facts.extend(path_facts_for(cond, true, &scope.exposed, &else_selects));
            let mut else_facts = facts.clone();
            else_facts.extend(path_facts_for(cond, false, &scope.exposed, &then_selects));
            changed |= fold_selects_in_body(then_body, &mut then_facts, scope);
            changed |= fold_selects_in_body(else_body, &mut else_facts, scope);
            if stmts_contain_label(then_body) || stmts_contain_label(else_body) {
                facts.clear();
            } else {
                let mut written = HashSet::default();
                collect_written_vars(then_body, &mut written);
                collect_written_vars(else_body, &mut written);
                drop_facts_reading(facts, &written);
            }
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
            let mut written = HashSet::default();
            collect_written_vars(body, &mut written);
            drop_facts_reading(facts, &written);
            if stmts_contain_label(body) {
                facts.clear();
            }
            changed |= fold_selects_in_expr(cond, facts);
            let mut loop_facts = facts.clone();
            changed |= fold_selects_in_body(body, &mut loop_facts, scope);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            let mut written = HashSet::default();
            if let Some(init) = init {
                collect_written_vars(std::slice::from_ref(init.as_ref()), &mut written);
            }
            if let Some(update) = update {
                collect_written_vars(std::slice::from_ref(update.as_ref()), &mut written);
            }
            collect_written_vars(body, &mut written);
            drop_facts_reading(facts, &written);
            if stmts_contain_label(body) {
                facts.clear();
            }
            if let Some(cond) = cond {
                changed |= fold_selects_in_expr(cond, facts);
            }
            let mut loop_facts = facts.clone();
            changed |= fold_selects_in_body(body, &mut loop_facts, scope);
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            changed |= fold_selects_in_expr(expr, facts);
            if expr_has_side_effects(expr) {
                wrote_memory(facts, &scope.memory);
            }
            let mut written = HashSet::default();
            for case in cases.iter_mut() {
                let mut case_facts = facts.clone();
                changed |= fold_selects_in_body(&mut case.body, &mut case_facts, scope);
                collect_written_vars(&case.body, &mut written);
            }
            let mut default_facts = facts.clone();
            changed |= fold_selects_in_body(default, &mut default_facts, scope);
            collect_written_vars(default, &mut written);
            if cases.iter().any(|case| stmts_contain_label(&case.body))
                || stmts_contain_label(default)
            {
                facts.clear();
            } else {
                drop_facts_reading(facts, &written);
            }
        }
    }
    if writes_memory {
        wrote_memory(facts, &scope.memory);
    }
    changed
}

fn fold_selects_in_lvalue(lval: &mut PreHirLValue, facts: &[PathFact]) -> bool {
    match lval {
        PreHirLValue::Var(_) => false,
        PreHirLValue::Deref { ptr, .. } => fold_selects_in_expr(ptr, facts),
        PreHirLValue::Index { base, index, .. } => {
            fold_selects_in_expr(base, facts) | fold_selects_in_expr(index, facts)
        }
        PreHirLValue::FieldAccess { base, .. } => fold_selects_in_expr(base, facts),
    }
}

fn fold_selects_in_expr(expr: &mut PreHirExpr, facts: &[PathFact]) -> bool {
    if facts.is_empty() {
        return false;
    }
    let mut changed = false;
    match expr {
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            changed |= fold_selects_in_expr(inner, facts);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            changed |= fold_selects_in_expr(lhs, facts);
            changed |= fold_selects_in_expr(rhs, facts);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                changed |= fold_selects_in_expr(arg, facts);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            changed |= fold_selects_in_expr(base, facts);
            changed |= fold_selects_in_expr(index, facts);
        }
        PreHirExpr::Select { .. } => {
            // As written, before the facts fold what it holds.
            let written = expr.clone();
            let PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } = expr
            else {
                unreachable!("matched a select");
            };
            changed |= fold_selects_in_expr(cond, facts);
            changed |= fold_selects_in_expr(then_expr, facts);
            changed |= fold_selects_in_expr(else_expr, facts);
            if let Some(decided) = decide_by_facts(cond, &written, facts) {
                let chosen = if decided { then_expr } else { else_expr };
                let chosen =
                    std::mem::replace(chosen.as_mut(), PreHirExpr::Const(0, NirType::Bool));
                *expr = chosen;
                changed = true;
            }
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
    changed
}

// ── Relational interval domain ───────────────────────────────────────────────

type RangeEnv = HashMap<String, VarRanges>;

/// Inclusive interval in i128 space (wide enough for u64 and i64 endpoints).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Interval {
    lo: i128,
    hi: i128,
}

/// Per-variable constraints, kept separately for the signed and unsigned
/// comparison families. Each slot records the operand bit-width the constraint
/// was stated at; a query only consults a slot of the same width.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct VarRanges {
    signed: Option<(u32, Interval)>,
    unsigned: Option<(u32, Interval)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmpKind {
    SLt,
    SLe,
    SGt,
    SGe,
    ULt,
    ULe,
    UGt,
    UGe,
    Eq,
    Ne,
}

fn cmp_kind(op: PreHirBinaryOp) -> Option<CmpKind> {
    Some(match op {
        PreHirBinaryOp::SLt => CmpKind::SLt,
        PreHirBinaryOp::SLe => CmpKind::SLe,
        PreHirBinaryOp::SGt => CmpKind::SGt,
        PreHirBinaryOp::SGe => CmpKind::SGe,
        PreHirBinaryOp::Lt => CmpKind::ULt,
        PreHirBinaryOp::Le => CmpKind::ULe,
        PreHirBinaryOp::Gt => CmpKind::UGt,
        PreHirBinaryOp::Ge => CmpKind::UGe,
        PreHirBinaryOp::Eq => CmpKind::Eq,
        PreHirBinaryOp::Ne => CmpKind::Ne,
        _ => return None,
    })
}

/// Mirror the comparison across sides: `const CMP var` → `var CMP' const`.
fn flip_cmp(kind: CmpKind) -> CmpKind {
    match kind {
        CmpKind::SLt => CmpKind::SGt,
        CmpKind::SLe => CmpKind::SGe,
        CmpKind::SGt => CmpKind::SLt,
        CmpKind::SGe => CmpKind::SLe,
        CmpKind::ULt => CmpKind::UGt,
        CmpKind::ULe => CmpKind::UGe,
        CmpKind::UGt => CmpKind::ULt,
        CmpKind::UGe => CmpKind::ULe,
        CmpKind::Eq => CmpKind::Eq,
        CmpKind::Ne => CmpKind::Ne,
    }
}

/// Logical negation for the else-branch constraint.
fn negate_cmp(kind: CmpKind) -> CmpKind {
    match kind {
        CmpKind::SLt => CmpKind::SGe,
        CmpKind::SLe => CmpKind::SGt,
        CmpKind::SGt => CmpKind::SLe,
        CmpKind::SGe => CmpKind::SLt,
        CmpKind::ULt => CmpKind::UGe,
        CmpKind::ULe => CmpKind::UGt,
        CmpKind::UGt => CmpKind::ULe,
        CmpKind::UGe => CmpKind::ULt,
        CmpKind::Eq => CmpKind::Ne,
        CmpKind::Ne => CmpKind::Eq,
    }
}

fn int_bits(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Bool => Some(1),
        NirType::Int { bits, .. } => Some(*bits),
        _ => None,
    }
}

fn sext_const(value: i64, bits: u32) -> i128 {
    if bits == 0 || bits >= 64 {
        return value as i128;
    }
    let shift = 64 - bits;
    ((value << shift) >> shift) as i128
}

fn zext_const(value: i64, bits: u32) -> i128 {
    if bits == 0 || bits >= 64 {
        return (value as u64) as i128;
    }
    ((value as u64) & ((1u64 << bits) - 1)) as i128
}

fn signed_domain(bits: u32) -> Interval {
    let w = bits.min(64);
    if w == 0 || w >= 64 {
        return Interval {
            lo: i64::MIN as i128,
            hi: i64::MAX as i128,
        };
    }
    Interval {
        lo: -(1_i128 << (w - 1)),
        hi: (1_i128 << (w - 1)) - 1,
    }
}

fn unsigned_domain(bits: u32) -> Interval {
    let w = bits.min(64);
    if w == 0 || w >= 64 {
        return Interval {
            lo: 0,
            hi: u64::MAX as i128,
        };
    }
    Interval {
        lo: 0,
        hi: (1_i128 << w) - 1,
    }
}

/// Decompose `var CMP const` (either operand order) into a var-on-left form.
fn split_var_const_cmp(cond: &PreHirExpr) -> Option<(&str, CmpKind, i64, u32)> {
    let PreHirExpr::Binary { op, lhs, rhs, .. } = cond else {
        return None;
    };
    let kind = cmp_kind(*op)?;
    match (lhs.as_ref(), rhs.as_ref()) {
        (PreHirExpr::Var(name), PreHirExpr::Const(val, cty)) => {
            Some((name.as_str(), kind, *val, int_bits(cty)?))
        }
        (PreHirExpr::Const(val, cty), PreHirExpr::Var(name)) => {
            Some((name.as_str(), flip_cmp(kind), *val, int_bits(cty)?))
        }
        _ => None,
    }
}

fn apply_range_constraint(ranges: &mut RangeEnv, name: &str, kind: CmpKind, val: i64, bits: u32) {
    let entry = ranges.entry(name.to_string()).or_default();
    let sc = sext_const(val, bits);
    let uc = zext_const(val, bits);

    let mut constrain_signed = |lo_bound: Option<i128>, hi_bound: Option<i128>| {
        let mut iv = match entry.signed {
            Some((b, iv)) if b == bits => iv,
            _ => signed_domain(bits),
        };
        if let Some(lo) = lo_bound {
            iv.lo = iv.lo.max(lo);
        }
        if let Some(hi) = hi_bound {
            iv.hi = iv.hi.min(hi);
        }
        entry.signed = if iv.lo <= iv.hi {
            Some((bits, iv))
        } else {
            None
        };
    };

    match kind {
        CmpKind::SLt => constrain_signed(None, Some(sc - 1)),
        CmpKind::SLe => constrain_signed(None, Some(sc)),
        CmpKind::SGt => constrain_signed(Some(sc + 1), None),
        CmpKind::SGe => constrain_signed(Some(sc), None),
        CmpKind::Eq => constrain_signed(Some(sc), Some(sc)),
        CmpKind::Ne => {}
        CmpKind::ULt | CmpKind::ULe | CmpKind::UGt | CmpKind::UGe => {}
    }

    let mut constrain_unsigned = |lo_bound: Option<i128>, hi_bound: Option<i128>| {
        let mut iv = match entry.unsigned {
            Some((b, iv)) if b == bits => iv,
            _ => unsigned_domain(bits),
        };
        if let Some(lo) = lo_bound {
            iv.lo = iv.lo.max(lo);
        }
        if let Some(hi) = hi_bound {
            iv.hi = iv.hi.min(hi);
        }
        entry.unsigned = if iv.lo <= iv.hi {
            Some((bits, iv))
        } else {
            None
        };
    };

    match kind {
        CmpKind::ULt => constrain_unsigned(None, Some(uc - 1)),
        CmpKind::ULe => constrain_unsigned(None, Some(uc)),
        CmpKind::UGt => constrain_unsigned(Some(uc + 1), None),
        CmpKind::UGe => constrain_unsigned(Some(uc), None),
        CmpKind::Eq => constrain_unsigned(Some(uc), Some(uc)),
        CmpKind::Ne => {}
        CmpKind::SLt | CmpKind::SLe | CmpKind::SGt | CmpKind::SGe => {}
    }
}

/// Collect relational constraints implied by `cond` holding (`is_then_branch`)
/// or failing (else). Follows the same polarity rules as `extract_constraints`.
fn extract_range_constraints(cond: &PreHirExpr, is_then_branch: bool, ranges: &mut RangeEnv) {
    match cond {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs,
            rhs,
            ..
        } => {
            if is_then_branch {
                extract_range_constraints(lhs, true, ranges);
                extract_range_constraints(rhs, true, ranges);
            }
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr,
            lhs,
            rhs,
            ..
        } => {
            if !is_then_branch {
                extract_range_constraints(lhs, false, ranges);
                extract_range_constraints(rhs, false, ranges);
            }
        }
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } => {
            extract_range_constraints(expr, !is_then_branch, ranges);
        }
        _ => {
            if let Some((name, kind, val, bits)) = split_var_const_cmp(cond) {
                let eff = if is_then_branch {
                    kind
                } else {
                    negate_cmp(kind)
                };
                apply_range_constraint(ranges, name, eff, val, bits);
            }
        }
    }
}

/// Decide `var CMP const` from inherited intervals: Some(true/false) only when
/// every value in the interval agrees. Width must match the constraint slot.
fn decide_cmp(ranges: &RangeEnv, cond: &PreHirExpr) -> Option<bool> {
    let (name, kind, val, bits) = split_var_const_cmp(cond)?;
    let entry = ranges.get(name)?;

    let signed_iv = match entry.signed {
        Some((b, iv)) if b == bits => Some(iv),
        _ => None,
    };
    let unsigned_iv = match entry.unsigned {
        Some((b, iv)) if b == bits => Some(iv),
        _ => None,
    };

    let decide_interval = |iv: Interval, c: i128, k: CmpKind| -> Option<bool> {
        match k {
            CmpKind::SLt | CmpKind::ULt => {
                if iv.hi < c {
                    Some(true)
                } else if iv.lo >= c {
                    Some(false)
                } else {
                    None
                }
            }
            CmpKind::SLe | CmpKind::ULe => {
                if iv.hi <= c {
                    Some(true)
                } else if iv.lo > c {
                    Some(false)
                } else {
                    None
                }
            }
            CmpKind::SGt | CmpKind::UGt => {
                if iv.lo > c {
                    Some(true)
                } else if iv.hi <= c {
                    Some(false)
                } else {
                    None
                }
            }
            CmpKind::SGe | CmpKind::UGe => {
                if iv.lo >= c {
                    Some(true)
                } else if iv.hi < c {
                    Some(false)
                } else {
                    None
                }
            }
            CmpKind::Eq => {
                if iv.lo == c && iv.hi == c {
                    Some(true)
                } else if c < iv.lo || c > iv.hi {
                    Some(false)
                } else {
                    None
                }
            }
            CmpKind::Ne => decide_interval_ne(iv, c),
        }
    };

    match kind {
        CmpKind::SLt | CmpKind::SLe | CmpKind::SGt | CmpKind::SGe => {
            decide_interval(signed_iv?, sext_const(val, bits), kind)
        }
        CmpKind::ULt | CmpKind::ULe | CmpKind::UGt | CmpKind::UGe => {
            decide_interval(unsigned_iv?, zext_const(val, bits), kind)
        }
        CmpKind::Eq | CmpKind::Ne => {
            let via_signed =
                signed_iv.and_then(|iv| decide_interval(iv, sext_const(val, bits), kind));
            if via_signed.is_some() {
                return via_signed;
            }
            unsigned_iv.and_then(|iv| decide_interval(iv, zext_const(val, bits), kind))
        }
    }
}

fn decide_interval_ne(iv: Interval, c: i128) -> Option<bool> {
    if c < iv.lo || c > iv.hi {
        Some(true)
    } else if iv.lo == c && iv.hi == c {
        Some(false)
    } else {
        None
    }
}

/// Labels are jump targets; a decided-dead arm containing one cannot be
/// discarded safely, so the fold is skipped in that case.
fn stmts_contain_label(stmts: &[PreHirStmt]) -> bool {
    stmts.iter().any(|stmt| match stmt {
        PreHirStmt::Label(_) => true,
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => stmts_contain_label(body),
        PreHirStmt::For {
            init, update, body, ..
        } => {
            init.as_deref()
                .is_some_and(|s| stmts_contain_label(std::slice::from_ref(s)))
                || update
                    .as_deref()
                    .is_some_and(|s| stmts_contain_label(std::slice::from_ref(s)))
                || stmts_contain_label(body)
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => stmts_contain_label(then_body) || stmts_contain_label(else_body),
        PreHirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|c| stmts_contain_label(&c.body)) || stmts_contain_label(default)
        }
        _ => false,
    })
}

fn visit_stmts(
    stmts: &mut [PreHirStmt],
    env: &mut HashMap<String, PreHirExpr>,
    ranges: &mut RangeEnv,
    scope: &Scope,
) -> bool {
    let mut changed = false;
    for stmt in stmts {
        changed |= visit_stmt(stmt, env, ranges, scope);
    }
    changed
}

fn visit_stmt(
    stmt: &mut PreHirStmt,
    env: &mut HashMap<String, PreHirExpr>,
    ranges: &mut RangeEnv,
    scope: &Scope,
) -> bool {
    let mut changed = false;
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            // 1. Substitute in RHS
            changed |= substitute_expr(rhs, env);
            // 2. Substitute in LHS (indices / dereferences)
            changed |= substitute_lvalue(lhs, env);
            // 3. Invalidate written variable in env
            if let PreHirLValue::Var(name) = lhs {
                env.remove(name);
                ranges.remove(name);
            }
            if matches!(lhs, PreHirLValue::Deref { .. }) {
                scope.forget_exposed(env, ranges);
            }
            scope.forget_changed_by(rhs, env, ranges);
        }
        PreHirStmt::Expr(expr, _) => {
            changed |= substitute_expr(expr, env);
            scope.forget_changed_by(expr, env, ranges);
        }
        PreHirStmt::Return(expr, _) => {
            if let Some(e) = expr {
                changed |= substitute_expr(e, env);
            }
            env.clear();
            ranges.clear();
        }
        PreHirStmt::Label(_) | PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue => {
            env.clear();
            ranges.clear();
        }
        PreHirStmt::Block(body) => {
            changed |= visit_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                env,
                ranges,
                scope,
            );
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
            let mut loop_env = env.clone();
            let mut loop_ranges = ranges.clone();
            let mut written = HashSet::default();
            scope.written_by(body, &mut written);
            scope.changed_by_expr(cond, &mut written);
            for v in &written {
                loop_env.remove(v);
                loop_ranges.remove(v);
            }
            changed |= substitute_expr(cond, &loop_env);
            changed |= visit_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                &mut loop_env,
                &mut loop_ranges,
                scope,
            );
            // Facts about variables the loop writes do not survive the loop.
            for v in &written {
                env.remove(v);
                ranges.remove(v);
            }
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            let mut loop_env = env.clone();
            let mut loop_ranges = ranges.clone();
            let mut written = HashSet::default();
            if let Some(i) = init {
                scope.written_by(std::slice::from_ref(i.as_ref()), &mut written);
            }
            if let Some(c) = cond {
                scope.changed_by_expr(c, &mut written);
            }
            if let Some(u) = update {
                scope.written_by(std::slice::from_ref(u.as_ref()), &mut written);
            }
            scope.written_by(body, &mut written);
            for v in &written {
                loop_env.remove(v);
                loop_ranges.remove(v);
            }

            if let Some(i) = init {
                changed |= visit_stmt(i.as_mut(), &mut loop_env, &mut loop_ranges, scope);
            }
            if let Some(c) = cond {
                changed |= substitute_expr(c, &loop_env);
            }
            if let Some(u) = update {
                changed |= visit_stmt(u.as_mut(), &mut loop_env, &mut loop_ranges, scope);
            }
            changed |= visit_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                &mut loop_env,
                &mut loop_ranges,
                scope,
            );
            for v in &written {
                env.remove(v);
                ranges.remove(v);
            }
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            changed |= substitute_expr(cond, env);

            let mut then_env = env.clone();
            let mut else_env = env.clone();
            let mut then_ranges = ranges.clone();
            let mut else_ranges = ranges.clone();

            extract_constraints(cond, true, &mut then_env);
            extract_constraints(cond, false, &mut else_env);
            extract_range_constraints(cond, true, &mut then_ranges);
            extract_range_constraints(cond, false, &mut else_ranges);

            // Fold a condition fully decided by dominating constraints; the
            // constant-if cleanup drops the dead arm afterwards.
            if let Some(decided) = decide_cmp(ranges, cond) {
                let discarded: &[PreHirStmt] = if decided { else_body } else { then_body };
                if !stmts_contain_label(discarded) {
                    let cond_ty = match cond {
                        PreHirExpr::Binary { ty, .. } => ty.clone(),
                        _ => NirType::Bool,
                    };
                    *cond = PreHirExpr::Const(i64::from(decided), cond_ty);
                    changed = true;
                }
            }

            changed |= visit_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                &mut then_env,
                &mut then_ranges,
                scope,
            );
            changed |= visit_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                &mut else_env,
                &mut else_ranges,
                scope,
            );

            // Post-if state: facts about variables written in either arm no
            // longer hold on the joined path.
            let mut written = HashSet::default();
            scope.written_by(then_body, &mut written);
            scope.written_by(else_body, &mut written);
            for v in &written {
                env.remove(v);
                ranges.remove(v);
            }
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            changed |= substitute_expr(expr, env);
            for case in &mut *cases {
                let mut case_env = env.clone();
                let mut case_ranges = ranges.clone();
                if let PreHirExpr::Var(x) = expr {
                    if case.values.len() == 1 {
                        let val = case.values[0];
                        if let Some(ty) = scope.binding_types.get(x) {
                            case_env.insert(x.clone(), PreHirExpr::Const(val, ty.clone()));
                            if let Some(bits) = int_bits(ty) {
                                apply_range_constraint(&mut case_ranges, x, CmpKind::Eq, val, bits);
                            }
                        }
                    }
                }
                changed |= visit_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    &mut case_env,
                    &mut case_ranges,
                    scope,
                );
            }
            let mut def_env = env.clone();
            let mut def_ranges = ranges.clone();
            changed |= visit_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                &mut def_env,
                &mut def_ranges,
                scope,
            );
            let mut written = HashSet::default();
            for case in cases.iter() {
                scope.written_by(&case.body, &mut written);
            }
            scope.written_by(default, &mut written);
            for v in &written {
                env.remove(v);
                ranges.remove(v);
            }
        }
        PreHirStmt::VaStart { va_list, .. } => {
            changed |= substitute_expr(va_list, env);
        }
    }
    changed
}

fn substitute_expr(expr: &mut PreHirExpr, env: &HashMap<String, PreHirExpr>) -> bool {
    let mut changed = false;
    match expr {
        PreHirExpr::Var(name) => {
            if let Some(cst) = env.get(name) {
                *expr = cst.clone();
                changed = true;
            }
        }
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            changed |= substitute_expr(inner, env);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            changed |= substitute_expr(lhs, env);
            changed |= substitute_expr(rhs, env);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                changed |= substitute_expr(arg, env);
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            changed |= substitute_expr(cond, env);
            changed |= substitute_expr(then_expr, env);
            changed |= substitute_expr(else_expr, env);
        }
        PreHirExpr::Index { base, index, .. } => {
            changed |= substitute_expr(base, env);
            changed |= substitute_expr(index, env);
        }
        PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
    changed
}

fn substitute_lvalue(lval: &mut PreHirLValue, env: &HashMap<String, PreHirExpr>) -> bool {
    let mut changed = false;
    match lval {
        PreHirLValue::Var(_) => {}
        PreHirLValue::Deref { ptr, .. } => {
            changed |= substitute_expr(ptr, env);
        }
        PreHirLValue::Index { base, index, .. } => {
            changed |= substitute_expr(base, env);
            changed |= substitute_expr(index, env);
        }
        PreHirLValue::FieldAccess { base, .. } => {
            changed |= substitute_expr(base, env);
        }
    }
    changed
}

fn extract_constraints(
    cond: &PreHirExpr,
    is_then_branch: bool,
    env: &mut HashMap<String, PreHirExpr>,
) {
    match cond {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs,
            rhs,
            ..
        } => {
            if is_then_branch {
                match (lhs.as_ref(), rhs.as_ref()) {
                    (PreHirExpr::Var(name), PreHirExpr::Const(val, ty)) => {
                        env.insert(name.clone(), PreHirExpr::Const(*val, ty.clone()));
                    }
                    (PreHirExpr::Const(val, ty), PreHirExpr::Var(name)) => {
                        env.insert(name.clone(), PreHirExpr::Const(*val, ty.clone()));
                    }
                    _ => {}
                }
            }
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs,
            rhs,
            ..
        } => {
            if !is_then_branch {
                match (lhs.as_ref(), rhs.as_ref()) {
                    (PreHirExpr::Var(name), PreHirExpr::Const(val, ty)) => {
                        env.insert(name.clone(), PreHirExpr::Const(*val, ty.clone()));
                    }
                    (PreHirExpr::Const(val, ty), PreHirExpr::Var(name)) => {
                        env.insert(name.clone(), PreHirExpr::Const(*val, ty.clone()));
                    }
                    _ => {}
                }
            }
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs,
            rhs,
            ..
        } => {
            if is_then_branch {
                extract_constraints(lhs, is_then_branch, env);
                extract_constraints(rhs, is_then_branch, env);
            }
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr,
            lhs,
            rhs,
            ..
        } => {
            if !is_then_branch {
                extract_constraints(lhs, is_then_branch, env);
                extract_constraints(rhs, is_then_branch, env);
            }
        }
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } => {
            extract_constraints(expr, !is_then_branch, env);
        }
        _ => {}
    }
}

pub(crate) fn collect_written_vars(stmts: &[PreHirStmt], written: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                collect_written_vars_lvalue(lhs, written);
                collect_written_vars_expr(rhs, written);
            }
            PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
                collect_written_vars_expr(expr, written);
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => {
                collect_written_vars(body, written);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(i) = init {
                    collect_written_vars(std::slice::from_ref(i.as_ref()), written);
                }
                if let Some(c) = cond {
                    collect_written_vars_expr(c, written);
                }
                if let Some(u) = update {
                    collect_written_vars(std::slice::from_ref(u.as_ref()), written);
                }
                collect_written_vars(body, written);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_written_vars_expr(cond, written);
                collect_written_vars(then_body, written);
                collect_written_vars(else_body, written);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                collect_written_vars_expr(expr, written);
                for case in cases {
                    collect_written_vars(&case.body, written);
                }
                collect_written_vars(default, written);
            }
            PreHirStmt::VaStart { va_list, .. } => {
                collect_written_vars_expr(va_list, written);
            }
            _ => {}
        }
    }
}

fn collect_written_vars_lvalue(lval: &PreHirLValue, written: &mut HashSet<String>) {
    match lval {
        PreHirLValue::Var(name) => {
            written.insert(name.clone());
        }
        PreHirLValue::Deref { ptr, .. } => {
            collect_written_vars_expr(ptr, written);
        }
        PreHirLValue::Index { base, index, .. } => {
            collect_written_vars_expr(base, written);
            collect_written_vars_expr(index, written);
        }
        PreHirLValue::FieldAccess { base, .. } => {
            collect_written_vars_expr(base, written);
        }
    }
}

fn collect_written_vars_expr(expr: &PreHirExpr, written: &mut HashSet<String>) {
    match expr {
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            collect_written_vars_expr(inner, written);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_written_vars_expr(lhs, written);
            collect_written_vars_expr(rhs, written);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_escaped_call_locals(arg, written);
                collect_written_vars_expr(arg, written);
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_written_vars_expr(cond, written);
            collect_written_vars_expr(then_expr, written);
            collect_written_vars_expr(else_expr, written);
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_written_vars_expr(base, written);
            collect_written_vars_expr(index, written);
        }
        _ => {}
    }
}

fn collect_escaped_call_locals(expr: &PreHirExpr, written: &mut HashSet<String>) {
    match expr {
        PreHirExpr::AddressOfLocal(name) => {
            written.insert(name.clone());
        }
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            collect_escaped_call_locals(inner, written);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_escaped_call_locals(lhs, written);
            collect_escaped_call_locals(rhs, written);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fold_branch_decided_selects(body: &mut Vec<PreHirStmt>) -> bool {
        let mut func = PreHirFunction {
            body: std::mem::take(body),
            ..Default::default()
        };
        let changed = super::fold_branch_decided_selects(&mut func);
        *body = func.body;
        changed
    }

    fn u32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }

    #[test]
    fn conditional_const_does_not_corrupt_while_condition_when_written_in_loop() {
        let mut func = PreHirFunction {
            name: "test_while_var".to_string(),
            int_param_offsets: Vec::new(),
            params: vec![],
            locals: vec![
                PreHirBinding {
                    name: "x".to_string(),
                    ty: u32_ty(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
                PreHirBinding {
                    name: "y".to_string(),
                    ty: u32_ty(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
            ],
            body: vec![PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    lhs: Box::new(PreHirExpr::Var("x".to_string())),
                    rhs: Box::new(PreHirExpr::Const(0, u32_ty())),
                    ty: NirType::Bool,
                },
                then_body: vec![PreHirStmt::While {
                    origin: Default::default(),
                    cond: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Lt,
                        lhs: Box::new(PreHirExpr::Var("x".to_string())),
                        rhs: Box::new(PreHirExpr::Const(10, u32_ty())),
                        ty: NirType::Bool,
                    },
                    body: vec![PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("x".to_string()),
                        rhs: PreHirExpr::Binary {
                            op: PreHirBinaryOp::Add,
                            lhs: Box::new(PreHirExpr::Var("x".to_string())),
                            rhs: Box::new(PreHirExpr::Const(1, u32_ty())),
                            ty: u32_ty(),
                        },
                    }]
                    .into(),
                }]
                .into(),
                else_body: vec![].into(),
            }],
            ..Default::default()
        };

        apply_conditional_const_pass(&mut func);

        if let PreHirStmt::If { then_body, .. } = &func.body[0] {
            if let PreHirStmt::While { cond, .. } = &then_body[0] {
                if let PreHirExpr::Binary { lhs, .. } = cond {
                    assert!(
                        matches!(lhs.as_ref(), PreHirExpr::Var(name) if name == "x"),
                        "While condition lhs should remain variable x, found: {:?}",
                        lhs
                    );
                } else {
                    panic!("Expected binary condition");
                }
            } else {
                panic!("Expected While statement");
            }
        } else {
            panic!("Expected If statement");
        }
    }

    #[test]
    fn conditional_const_clears_env_at_label() {
        let mut func = PreHirFunction {
            name: "test_label_clear".to_string(),
            int_param_offsets: Vec::new(),
            params: vec![],
            locals: vec![
                PreHirBinding {
                    name: "x".to_string(),
                    ty: u32_ty(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
                PreHirBinding {
                    name: "y".to_string(),
                    ty: u32_ty(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
            ],
            body: vec![PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    lhs: Box::new(PreHirExpr::Var("x".to_string())),
                    rhs: Box::new(PreHirExpr::Const(5, u32_ty())),
                    ty: NirType::Bool,
                },
                then_body: vec![
                    PreHirStmt::Label("target".to_string()),
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("y".to_string()),
                        rhs: PreHirExpr::Var("x".to_string()),
                    },
                ]
                .into(),
                else_body: vec![].into(),
            }],
            ..Default::default()
        };

        apply_conditional_const_pass(&mut func);

        if let PreHirStmt::If { then_body, .. } = &func.body[0] {
            if let PreHirStmt::Assign { rhs, .. } = &then_body[1] {
                assert!(
                    matches!(rhs, PreHirExpr::Var(name) if name == "x"),
                    "RHS should remain Var(x) after label, found: {:?}",
                    rhs
                );
            } else {
                panic!("Expected Assign statement");
            }
        }
    }

    #[test]
    fn conditional_const_invalidates_escaped_locals_on_call() {
        let mut func = PreHirFunction {
            name: "test_call_escape".to_string(),
            int_param_offsets: Vec::new(),
            params: vec![],
            locals: vec![
                PreHirBinding {
                    name: "x".to_string(),
                    ty: u32_ty(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
                PreHirBinding {
                    name: "y".to_string(),
                    ty: u32_ty(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
            ],
            body: vec![PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    lhs: Box::new(PreHirExpr::Var("x".to_string())),
                    rhs: Box::new(PreHirExpr::Const(5, u32_ty())),
                    ty: NirType::Bool,
                },
                then_body: vec![
                    PreHirStmt::Expr(
                        PreHirExpr::Call {
                            origin: None,
                            target: "mutate".to_string(),
                            args: vec![PreHirExpr::AddressOfLocal("x".to_string())],
                            ty: u32_ty(),
                        },
                        Default::default(),
                    ),
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("y".to_string()),
                        rhs: PreHirExpr::Var("x".to_string()),
                    },
                ]
                .into(),
                else_body: vec![].into(),
            }],
            ..Default::default()
        };

        apply_conditional_const_pass(&mut func);

        if let PreHirStmt::If { then_body, .. } = &func.body[0] {
            if let PreHirStmt::Assign { rhs, .. } = &then_body[1] {
                assert!(
                    matches!(rhs, PreHirExpr::Var(name) if name == "x"),
                    "RHS should remain Var(x) after call escaping &x, found: {:?}",
                    rhs
                );
            } else {
                panic!("Expected Assign statement");
            }
        }
    }

    fn not_set() -> PreHirExpr {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(PreHirExpr::Var("set".to_string())),
            ty: NirType::Bool,
        }
    }

    /// `msg(!set ? 1 : 2)`, the tail every arm of `if (set)` carries.
    fn tail_call() -> PreHirStmt {
        PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: "msg".to_string(),
                args: vec![PreHirExpr::Select {
                    cond: Box::new(not_set()),
                    then_expr: Box::new(PreHirExpr::Const(1, u32_ty())),
                    else_expr: Box::new(PreHirExpr::Const(2, u32_ty())),
                    ty: u32_ty(),
                }],
                ty: u32_ty(),
            },
            Default::default(),
        )
    }

    fn call_arg(stmt: &PreHirStmt) -> &PreHirExpr {
        match stmt {
            PreHirStmt::Expr(PreHirExpr::Call { args, .. }, _) => &args[0],
            other => panic!("expected the tail call, got {other:?}"),
        }
    }

    fn branch_with_tails(then_prefix: Vec<PreHirStmt>) -> Vec<PreHirStmt> {
        let mut then_body = then_prefix;
        then_body.push(tail_call());
        vec![PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("set".to_string()),
            then_body: then_body.into(),
            else_body: vec![tail_call()].into(),
        }]
    }

    fn arms(body: &[PreHirStmt]) -> (&[PreHirStmt], &[PreHirStmt]) {
        match &body[0] {
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => (then_body, else_body),
            other => panic!("expected the branch, got {other:?}"),
        }
    }

    #[test]
    fn select_in_a_duplicated_tail_folds_to_the_value_its_arm_implies() {
        let mut body = branch_with_tails(Vec::new());
        assert!(fold_branch_decided_selects(&mut body));
        let (then_body, else_body) = arms(&body);
        assert!(
            matches!(call_arg(&then_body[0]), PreHirExpr::Const(2, _)),
            "`set` holds in the then arm, so `!set ? 1 : 2` is 2: {:?}",
            then_body[0]
        );
        assert!(
            matches!(call_arg(&else_body[0]), PreHirExpr::Const(1, _)),
            "`set` fails in the else arm, so `!set ? 1 : 2` is 1: {:?}",
            else_body[0]
        );
    }

    /// `if (g) { zero(); msg(g ? 1 : 2); }`: the call, or a store through a
    /// pointer, can write `g`, and the select reads it again.
    #[test]
    fn a_fact_about_a_global_ends_where_the_global_may_be_written() {
        let call = PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: "zero".to_string(),
                args: vec![],
                ty: u32_ty(),
            },
            Default::default(),
        );
        let store = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::Var("p".to_string())),
                ty: u32_ty(),
            },
            rhs: PreHirExpr::Const(0, u32_ty()),
        };
        let branch = PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("q".to_string()),
            then_body: vec![call.clone()].into(),
            else_body: vec![].into(),
        };
        crate::pipeline::with_globals(&[(0x4000, "set", 4)], || {
            for write in [call, store, branch] {
                let mut body = vec![PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("set".to_string()),
                    then_body: vec![write, tail_call()].into(),
                    else_body: vec![].into(),
                }];
                fold_branch_decided_selects(&mut body);
                let (then_body, _) = arms(&body);
                assert!(
                    matches!(call_arg(&then_body[1]), PreHirExpr::Select { .. }),
                    "{:?}",
                    then_body[1]
                );
            }
        });
    }

    /// The tail of `if (set)` copied into both arms: the branch chose before
    /// `zero` ran, so the copy folds although `set` may since have changed.
    #[test]
    fn the_copy_of_a_join_folds_although_its_condition_was_written_since() {
        let zero = PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: "zero".to_string(),
                args: vec![],
                ty: u32_ty(),
            },
            Default::default(),
        );
        let mut body = vec![PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("set".to_string()),
            then_body: vec![zero.clone(), tail_call()].into(),
            else_body: vec![zero, tail_call()].into(),
        }];
        crate::pipeline::with_globals(&[(0x4000, "set", 4)], || {
            fold_branch_decided_selects(&mut body);
        });
        let (then_body, else_body) = arms(&body);
        assert!(
            matches!(call_arg(&then_body[1]), PreHirExpr::Const(2, _)),
            "{:?}",
            then_body[1]
        );
        assert!(
            matches!(call_arg(&else_body[1]), PreHirExpr::Const(1, _)),
            "{:?}",
            else_body[1]
        );
    }

    #[test]
    fn select_after_its_condition_is_reassigned_or_rejoined_stays() {
        // `set = 0;` before the tail: the branch no longer decides it.
        let mut reassigned = branch_with_tails(vec![PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("set".to_string()),
            rhs: PreHirExpr::Const(0, u32_ty()),
        }]);
        fold_branch_decided_selects(&mut reassigned);
        let (then_body, _) = arms(&reassigned);
        assert!(
            matches!(call_arg(&then_body[1]), PreHirExpr::Select { .. }),
            "{:?}",
            then_body[1]
        );

        // A label before the tail: other paths enter without the edge.
        let mut rejoined = branch_with_tails(vec![PreHirStmt::Label("L".to_string())]);
        fold_branch_decided_selects(&mut rejoined);
        let (then_body, _) = arms(&rejoined);
        assert!(
            matches!(call_arg(&then_body[1]), PreHirExpr::Select { .. }),
            "{:?}",
            then_body[1]
        );

        // `&set` escapes: a call may change it, so it is no path fact.
        let mut escaped = branch_with_tails(vec![PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: "mutate".to_string(),
                args: vec![PreHirExpr::AddressOfLocal("set".to_string())],
                ty: u32_ty(),
            },
            Default::default(),
        )]);
        fold_branch_decided_selects(&mut escaped);
        let (then_body, _) = arms(&escaped);
        assert!(
            matches!(call_arg(&then_body[1]), PreHirExpr::Select { .. }),
            "{:?}",
            then_body[1]
        );
    }

    #[test]
    fn switch_default_return_does_not_clear_outer_constants() {
        let u32_ty = || NirType::Int {
            bits: 32,
            signed: false,
        };
        let mut func = PreHirFunction {
            name: "switch_default_ret".to_string(),
            params: vec![
                PreHirBinding {
                    name: "k".to_string(),
                    ty: u32_ty(),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::ParamIndex(0)),
                    initializer: None,
                },
                PreHirBinding {
                    name: "x".to_string(),
                    ty: u32_ty(),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::ParamIndex(1)),
                    initializer: None,
                },
            ],
            body: vec![PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    lhs: Box::new(PreHirExpr::Var("k".to_string())),
                    rhs: Box::new(PreHirExpr::Const(7, u32_ty())),
                    ty: NirType::Bool,
                },
                then_body: vec![
                    PreHirStmt::Switch {
                        origin: Default::default(),
                        expr: PreHirExpr::Var("x".to_string()),
                        cases: vec![PreHirSwitchCase {
                            values: vec![1],
                            body: vec![PreHirStmt::Break].into(),
                        }],
                        default: vec![PreHirStmt::Return(
                            Some(PreHirExpr::Const(0, u32_ty())),
                            Default::default(),
                        )]
                        .into(),
                    },
                    PreHirStmt::Return(Some(PreHirExpr::Var("k".to_string())), Default::default()),
                ]
                .into(),
                else_body: vec![].into(),
            }],
            ..Default::default()
        };

        assert!(apply_conditional_const_pass(&mut func));
        let PreHirStmt::If { then_body, .. } = &func.body[0] else {
            panic!("expected If");
        };
        assert!(matches!(
            &then_body[1],
            PreHirStmt::Return(Some(PreHirExpr::Const(7, _)), _)
        ));
    }
}
