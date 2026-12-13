// SPDX-License-Identifier: Apache-2.0
//! `mutate`: measure the verifier, not the decompiler (ADR 0021 §3.3, #1684).
//!
//! A tier that says `Equivalent` is only worth something if it says
//! `Diverged` when the printed tree is wrong. This module makes the tree wrong
//! on purpose -- small, deterministic, semantics-changing edits to the printed
//! [`HirFunction`] -- and records which tier notices.
//!
//! # Reading a kill matrix
//!
//! - Mutate only a function the tier already calls `Equivalent`. A kill
//!   against a baseline that already diverged means nothing.
//! - **Killed**: the tier reported `diverged` (or `suspect`, which is a
//!   difference it saw and attributed to a recovered prototype).
//! - **Survived**: the tier still reported `equivalent`. A survivor is either
//!   an *equivalent mutant* (the edit happens not to change behavior, e.g. a
//!   constant on a path no input reaches, or a mask that was already a no-op)
//!   or a *blind spot* (the change is observable and the tier does not
//!   compare it, or its samples never reach it). Telling them apart is the
//!   point of looking at survivors; a survivor that another tier kills is a
//!   blind spot of this one.
//! - **Inconclusive**: the tier refused the mutant (unsupported, harness
//!   failure, solver `Unknown`). Neither a kill nor a survival.
//!
//! Mutants change only the HIR side. PreHIR and the machine code stay as
//! they were, so a tier comparing HIR with either sees the edit.

use std::collections::{BTreeMap, HashMap};

use fission_midend_core::ir::{HirBinaryOp, HirExpr, HirFunction, HirLValue, HirStmt, NirType};
use fission_midend_core::util::expr_type;

/// One kind of deliberate, semantics-changing edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MutationOperator {
    /// `<` ↔ `<=`, `>` ↔ `>=` (signed and unsigned), `==` ↔ `!=`.
    FlipComparison,
    /// An integer constant `c` becomes `c + 1`.
    ConstOffByOne,
    /// A store through a pointer, index or field is deleted.
    DropStore,
    /// The first two arguments of a real call are swapped (when they differ).
    SwapCallArgs,
    /// A widening cast reads its operand with the opposite signedness, so a
    /// zero-extension becomes a sign-extension and the reverse, except when
    /// an immediate truncation discards every extension bit.
    SwapExtension,
    /// `x & c` (with `c` constant) becomes `x`, at the `&`'s own width.
    RemoveMask,
    /// A store through a pointer, or to a named global, writes twice its
    /// width (up to 64 bits): `*(u8 *)p = x` becomes `*(u16 *)p = (u16)x`,
    /// the value converted to the wider unsigned type (so the extra bytes are
    /// zeros, or copies of the sign bit for a signed source). Over zero-filled
    /// memory a byte comparison cannot see them.
    WidenStore,
}

impl MutationOperator {
    pub const ALL: [Self; 7] = [
        Self::FlipComparison,
        Self::ConstOffByOne,
        Self::DropStore,
        Self::SwapCallArgs,
        Self::SwapExtension,
        Self::RemoveMask,
        Self::WidenStore,
    ];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FlipComparison => "flip_comparison",
            Self::ConstOffByOne => "const_off_by_one",
            Self::DropStore => "drop_store",
            Self::SwapCallArgs => "swap_call_args",
            Self::SwapExtension => "swap_extension",
            Self::RemoveMask => "remove_mask",
            Self::WidenStore => "widen_store",
        }
    }
}

/// One mutated copy of a function: which operator, at which site (counted in
/// a fixed pre-order walk of the body), and the resulting tree.
#[derive(Debug, Clone)]
pub struct Mutant {
    pub operator: MutationOperator,
    pub site: usize,
    /// The instruction the edited statement was lowered from (the nearest
    /// enclosing statement that carries one), to find the site in the
    /// printed code. `None` for a statement a pass synthesized.
    pub address: Option<u64>,
    pub hir: HirFunction,
    pub before: String,
    pub after: String,
}

/// How many places in `hir` `operator` can apply to.
#[must_use]
pub fn site_count(hir: &HirFunction, operator: MutationOperator) -> usize {
    count_sites(hir, operator).seen
}

fn count_sites(hir: &HirFunction, operator: MutationOperator) -> Cursor {
    let mut copy = hir.clone();
    let mut cursor = Cursor::counting();
    walk_body(&mut copy, operator, &mut cursor);
    cursor
}

/// `operator` applied at site `site`, or `None` when there is no such site.
#[must_use]
pub fn apply(hir: &HirFunction, operator: MutationOperator, site: usize) -> Option<HirFunction> {
    apply_located(hir, operator, site).map(|(hir, _, _, _)| hir)
}

/// [`apply`], with the address of the instruction the edited statement came
/// from.
fn apply_located(
    hir: &HirFunction,
    operator: MutationOperator,
    site: usize,
) -> Option<(HirFunction, Option<u64>, String, String)> {
    let mut copy = hir.clone();
    let mut cursor = Cursor::at(site);
    walk_body(&mut copy, operator, &mut cursor);
    cursor
        .applied
        .then_some((copy, cursor.applied_at, cursor.before, cursor.after))
}

/// Up to `max_sites` mutants of `hir` for `operator`.
///
/// Sites are taken evenly across the body (first, last and between), not
/// just the first few, so a long function's tail is not left unmutated.
/// Deterministic: the same tree always gives the same mutants.
#[must_use]
pub fn mutants(hir: &HirFunction, operator: MutationOperator, max_sites: usize) -> Vec<Mutant> {
    spread_sites(site_count(hir, operator), max_sites)
        .into_iter()
        .filter_map(|site| {
            apply_located(hir, operator, site).map(|(hir, address, before, after)| Mutant {
                operator,
                site,
                address,
                hir,
                before,
                after,
            })
        })
        .collect()
}

/// `take` site indices spread evenly over `0..total`.
fn spread_sites(total: usize, take: usize) -> Vec<usize> {
    if total == 0 || take == 0 {
        return Vec::new();
    }
    if take >= total {
        return (0..total).collect();
    }
    if take == 1 {
        return vec![0];
    }
    let mut out: Vec<usize> = (0..take).map(|i| i * (total - 1) / (take - 1)).collect();
    out.dedup();
    out
}

/// What one tier said about one mutant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MutantFate {
    Killed,
    Survived,
    /// The tier's own outcome category (`unsupported`, `inconclusive`,
    /// `harness`, ...).
    Inconclusive(String),
}

impl MutantFate {
    /// From a tier's outcome category, the strings
    /// [`crate::report::VerifyOutcome::category`] and the CLI use.
    #[must_use]
    pub fn from_category(category: &str) -> Self {
        match category {
            "diverged" | "suspect" => Self::Killed,
            "equivalent" => Self::Survived,
            other => Self::Inconclusive(other.to_string()),
        }
    }
}

/// Counts for one (tier, operator) cell.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KillCounts {
    /// Places the operator could apply to in the function.
    pub sites: usize,
    /// Widenings whose extra bits are immediately discarded.
    pub excluded_equivalent: usize,
    /// Flag intrinsics are not machine call-argument sites.
    pub excluded_pseudo_calls: usize,
    /// Mutants actually run (at most the per-operator budget).
    pub mutants: usize,
    pub killed: usize,
    pub survived: usize,
    pub inconclusive: usize,
}

impl KillCounts {
    pub fn add(&mut self, other: &Self) {
        self.sites += other.sites;
        self.excluded_equivalent += other.excluded_equivalent;
        self.excluded_pseudo_calls += other.excluded_pseudo_calls;
        self.mutants += other.mutants;
        self.killed += other.killed;
        self.survived += other.survived;
        self.inconclusive += other.inconclusive;
    }
}

/// A mutant a tier did not catch, kept so it can be looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Survivor {
    pub tier: String,
    pub operator: MutationOperator,
    pub site: usize,
    pub address: Option<u64>,
    pub before: String,
    pub after: String,
}

/// Every tier's counts for every operator, over one function or a batch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KillMatrix {
    pub cells: BTreeMap<(String, MutationOperator), KillCounts>,
    pub survivors: Vec<Survivor>,
}

impl KillMatrix {
    pub fn merge(&mut self, other: &Self) {
        for (key, counts) in &other.cells {
            self.cells.entry(key.clone()).or_default().add(counts);
        }
        self.survivors.extend(other.survivors.iter().cloned());
    }

    /// Totals per tier, over all operators.
    #[must_use]
    pub fn per_tier(&self) -> BTreeMap<String, KillCounts> {
        let mut out: BTreeMap<String, KillCounts> = BTreeMap::new();
        for ((tier, _), counts) in &self.cells {
            out.entry(tier.clone()).or_default().add(counts);
        }
        out
    }
}

/// A tier to mutate against: its name, and a check that runs it on a
/// candidate HIR and returns its outcome category.
pub struct MutationTier<'a> {
    pub name: &'a str,
    /// The tier's category for the unmutated function when the caller has
    /// already run it; `None` runs `check` on the original first.
    pub baseline: Option<&'a str>,
    pub check: &'a mut dyn FnMut(&HirFunction) -> String,
}

/// Run every operator's mutants of `hir` through every tier in `tiers`.
///
/// A tier whose baseline (given, or run on the unmutated `hir`) is not
/// `equivalent` is skipped (it has no baseline to kill against) and
/// contributes no cells.
pub fn kill_matrix(
    hir: &HirFunction,
    max_sites_per_operator: usize,
    tiers: &mut [MutationTier<'_>],
) -> KillMatrix {
    let all: Vec<(MutationOperator, Cursor, Vec<Mutant>)> = MutationOperator::ALL
        .iter()
        .map(|&op| {
            (
                op,
                count_sites(hir, op),
                mutants(hir, op, max_sites_per_operator),
            )
        })
        .collect();
    let mut matrix = KillMatrix::default();
    for tier in tiers.iter_mut() {
        let baseline = match tier.baseline {
            Some(category) => category.to_string(),
            None => (tier.check)(hir),
        };
        if MutantFate::from_category(&baseline) != MutantFate::Survived {
            continue;
        }
        for (op, sites, mutants) in &all {
            let cell = matrix
                .cells
                .entry((tier.name.to_string(), *op))
                .or_default();
            cell.sites += sites.seen;
            cell.excluded_equivalent += sites.excluded_equivalent;
            cell.excluded_pseudo_calls += sites.excluded_pseudo_calls;
            for mutant in mutants {
                cell.mutants += 1;
                match MutantFate::from_category(&(tier.check)(&mutant.hir)) {
                    MutantFate::Killed => cell.killed += 1,
                    MutantFate::Survived => {
                        cell.survived += 1;
                        matrix.survivors.push(Survivor {
                            tier: tier.name.to_string(),
                            operator: *op,
                            site: mutant.site,
                            address: mutant.address,
                            before: mutant.before.clone(),
                            after: mutant.after.clone(),
                        });
                    }
                    MutantFate::Inconclusive(_) => cell.inconclusive += 1,
                }
            }
        }
    }
    matrix
}

// ---------------------------------------------------------------------------
// The walk. One pre-order traversal visits every candidate site in a fixed
// order; the cursor counts them and edits the one it was asked for.
// ---------------------------------------------------------------------------

struct Cursor {
    target: Option<usize>,
    seen: usize,
    applied: bool,
    /// Origin of the innermost statement being walked that carries one.
    origin: Option<u64>,
    /// `origin` at the moment the target site was edited.
    applied_at: Option<u64>,
    excluded_equivalent: usize,
    excluded_pseudo_calls: usize,
    before: String,
    after: String,
}

impl Cursor {
    fn counting() -> Self {
        Self {
            target: None,
            seen: 0,
            applied: false,
            origin: None,
            applied_at: None,
            excluded_equivalent: 0,
            excluded_pseudo_calls: 0,
            before: String::new(),
            after: String::new(),
        }
    }

    fn at(site: usize) -> Self {
        Self {
            target: Some(site),
            seen: 0,
            applied: false,
            origin: None,
            applied_at: None,
            excluded_equivalent: 0,
            excluded_pseudo_calls: 0,
            before: String::new(),
            after: String::new(),
        }
    }

    /// Record one more site; true when it is the one to edit.
    fn hit(&mut self) -> bool {
        let here = self.target == Some(self.seen);
        self.seen += 1;
        if here {
            self.applied = true;
            self.applied_at = self.origin;
        }
        here
    }

    fn done(&self) -> bool {
        self.applied
    }
}

struct Ctx<'a> {
    op: MutationOperator,
    /// Declared types of params and locals, for an operand that is a bare
    /// variable (`expr_type` cannot see those).
    var_types: HashMap<&'a str, NirType>,
}

fn walk_body(hir: &mut HirFunction, op: MutationOperator, cursor: &mut Cursor) {
    let var_types: HashMap<String, NirType> = hir
        .params
        .iter()
        .chain(hir.locals.iter())
        .map(|b| (b.name.clone(), b.ty.clone()))
        .collect();
    let ctx = Ctx {
        op,
        var_types: var_types
            .iter()
            .map(|(k, v)| (k.as_str(), v.clone()))
            .collect(),
    };
    walk_stmts(&mut hir.body, &ctx, cursor);
}

fn walk_stmts(stmts: &mut Vec<HirStmt>, ctx: &Ctx<'_>, cursor: &mut Cursor) {
    let mut i = 0;
    while i < stmts.len() {
        if cursor.done() {
            return;
        }
        let outer = cursor.origin;
        if let Some(address) = stmts[i].origin().address() {
            cursor.origin = Some(address);
        }
        if ctx.op == MutationOperator::DropStore && is_store(&stmts[i]) && cursor.hit() {
            cursor.before = format!("{:?}", stmts.remove(i));
            cursor.after = "<deleted store>".to_owned();
            return;
        }
        if ctx.op == MutationOperator::WidenStore {
            let before = (cursor.target == Some(cursor.seen)).then(|| format!("{:?}", stmts[i]));
            if widen_store(&mut stmts[i], ctx, cursor) {
                cursor.before = before.expect("edited target");
                cursor.after = format!("{:?}", stmts[i]);
                return;
            }
        }
        walk_stmt(&mut stmts[i], ctx, cursor);
        cursor.origin = outer;
        i += 1;
    }
}

/// `WidenStore` at `stmt`: a store through a pointer, or to a named global
/// (whose width is taken from its value's type: a mutant sees only the tree,
/// and the global's declared type lives in the grounding), of fewer than 64 bits is rewritten to store
/// twice as many (at most 64), the value converted to that unsigned type.
/// Returns true only when it edited the statement.
fn widen_store(stmt: &mut HirStmt, ctx: &Ctx<'_>, cursor: &mut Cursor) -> bool {
    let HirStmt::Assign { lhs, rhs, .. } = stmt else {
        return false;
    };
    let bits = match lhs {
        HirLValue::Deref {
            ty: NirType::Int { bits, .. },
            ..
        } => *bits,
        HirLValue::Var(name) if !name.is_empty() && !ctx.var_types.contains_key(name.as_str()) => {
            match operand_type(rhs, ctx) {
                Some(NirType::Int { bits, .. }) => bits,
                _ => return false,
            }
        }
        _ => return false,
    };
    if !(1..64).contains(&bits) || !cursor.hit() {
        return false;
    }
    let wide = NirType::Int {
        bits: (bits * 2).min(64),
        signed: false,
    };
    match lhs {
        HirLValue::Deref { ty, .. } => *ty = wide.clone(),
        HirLValue::Var(name) => {
            *lhs = HirLValue::Deref {
                ptr: Box::new(HirExpr::AddressOfGlobal(std::mem::take(name))),
                ty: wide.clone(),
            };
        }
        _ => {}
    }
    let narrow = std::mem::replace(rhs, HirExpr::Var(String::new()));
    *rhs = HirExpr::Cast {
        ty: wide,
        expr: Box::new(narrow),
    };
    true
}

fn is_store(stmt: &HirStmt) -> bool {
    matches!(
        stmt,
        HirStmt::Assign {
            lhs: HirLValue::Deref { .. } | HirLValue::Index { .. } | HirLValue::FieldAccess { .. },
            ..
        }
    )
}

fn walk_stmt(stmt: &mut HirStmt, ctx: &Ctx<'_>, cursor: &mut Cursor) {
    match stmt {
        HirStmt::Assign { lhs, rhs, .. } => {
            walk_lvalue(lhs, ctx, cursor);
            walk_expr(rhs, ctx, cursor);
        }
        HirStmt::Expr(expr, _) => walk_expr(expr, ctx, cursor),
        HirStmt::VaStart { va_list, .. } => walk_expr(va_list, ctx, cursor),
        HirStmt::Block(body) => walk_stmts(body, ctx, cursor),
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            walk_expr(expr, ctx, cursor);
            for case in cases {
                walk_stmts(&mut case.body, ctx, cursor);
            }
            walk_stmts(default, ctx, cursor);
        }
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            walk_expr(cond, ctx, cursor);
            walk_stmts(then_body, ctx, cursor);
            walk_stmts(else_body, ctx, cursor);
        }
        HirStmt::While { cond, body, .. } => {
            walk_expr(cond, ctx, cursor);
            walk_stmts(body, ctx, cursor);
        }
        HirStmt::DoWhile { body, cond, .. } => {
            walk_stmts(body, ctx, cursor);
            walk_expr(cond, ctx, cursor);
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                walk_stmt(init, ctx, cursor);
            }
            if let Some(cond) = cond {
                walk_expr(cond, ctx, cursor);
            }
            if let Some(update) = update {
                walk_stmt(update, ctx, cursor);
            }
            walk_stmts(body, ctx, cursor);
        }
        HirStmt::Return(Some(expr), _) => walk_expr(expr, ctx, cursor),
        HirStmt::Return(None, _)
        | HirStmt::Label(_)
        | HirStmt::Goto(_)
        | HirStmt::Break
        | HirStmt::Continue => {}
    }
}

fn walk_lvalue(lhs: &mut HirLValue, ctx: &Ctx<'_>, cursor: &mut Cursor) {
    match lhs {
        HirLValue::Var(_) => {}
        HirLValue::Deref { ptr, .. } => walk_expr(ptr, ctx, cursor),
        HirLValue::Index { base, index, .. } => {
            walk_expr(base, ctx, cursor);
            walk_expr(index, ctx, cursor);
        }
        HirLValue::FieldAccess { base, .. } => walk_expr(base, ctx, cursor),
    }
}

fn walk_expr(expr: &mut HirExpr, ctx: &Ctx<'_>, cursor: &mut Cursor) {
    walk_expr_with_parent_cast(expr, ctx, cursor, None);
}

fn walk_expr_with_parent_cast(
    expr: &mut HirExpr,
    ctx: &Ctx<'_>,
    cursor: &mut Cursor,
    parent_cast_bits: Option<u32>,
) {
    if cursor.done() {
        return;
    }
    let before = (cursor.target == Some(cursor.seen)).then(|| format!("{expr:?}"));
    if try_mutate(expr, ctx, cursor, parent_cast_bits) {
        cursor.before = before.expect("edited target");
        cursor.after = format!("{expr:?}");
        return;
    }
    match expr {
        HirExpr::Var(_)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::Const(..) => {}
        HirExpr::Cast { ty, expr } => {
            let bits = match ty {
                NirType::Int { bits, .. } => Some(*bits),
                _ => None,
            };
            walk_expr_with_parent_cast(expr, ctx, cursor, bits);
        }
        HirExpr::Unary { expr, .. }
        | HirExpr::Load { ptr: expr, .. }
        | HirExpr::PtrOffset { base: expr, .. }
        | HirExpr::FieldAccess { base: expr, .. }
        | HirExpr::AggregateCopy { src: expr, .. } => walk_expr(expr, ctx, cursor),
        HirExpr::Binary { lhs, rhs, .. } => {
            walk_expr(lhs, ctx, cursor);
            walk_expr(rhs, ctx, cursor);
        }
        HirExpr::Index { base, index, .. } => {
            walk_expr(base, ctx, cursor);
            walk_expr(index, ctx, cursor);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            walk_expr(cond, ctx, cursor);
            walk_expr(then_expr, ctx, cursor);
            walk_expr(else_expr, ctx, cursor);
        }
        HirExpr::Call { args, .. } => {
            for arg in args {
                walk_expr(arg, ctx, cursor);
            }
        }
    }
}

/// If `expr` is a site for `ctx.op`, count it, and edit it when it is the
/// target. Returns true only when it was edited.
fn try_mutate(
    expr: &mut HirExpr,
    ctx: &Ctx<'_>,
    cursor: &mut Cursor,
    parent_cast_bits: Option<u32>,
) -> bool {
    match ctx.op {
        MutationOperator::FlipComparison => {
            let HirExpr::Binary { op, .. } = expr else {
                return false;
            };
            let Some(flipped) = flip_comparison(*op) else {
                return false;
            };
            if cursor.hit() {
                *op = flipped;
                return true;
            }
            false
        }
        MutationOperator::ConstOffByOne => {
            let HirExpr::Const(value, ty) = expr else {
                return false;
            };
            if !matches!(ty, NirType::Int { .. } | NirType::Unknown) {
                return false;
            }
            if cursor.hit() {
                *value = value.wrapping_add(1);
                return true;
            }
            false
        }
        MutationOperator::DropStore | MutationOperator::WidenStore => false,
        MutationOperator::SwapCallArgs => {
            let HirExpr::Call { target, args, .. } = expr else {
                return false;
            };
            if args.len() < 2 || args[0] == args[1] {
                return false;
            }
            if crate::scalar_semantics::Intrinsic::from_target(target).is_some() {
                cursor.excluded_pseudo_calls += 1;
                return false;
            }
            if cursor.hit() {
                args.swap(0, 1);
                return true;
            }
            false
        }
        MutationOperator::SwapExtension => {
            let HirExpr::Cast { ty, expr: inner } = expr else {
                return false;
            };
            let NirType::Int { bits: to_bits, .. } = ty else {
                return false;
            };
            let Some(NirType::Int { bits, signed }) = operand_type(inner, ctx) else {
                return false;
            };
            if bits == 0 || bits >= *to_bits {
                return false;
            }
            // Both extensions have exactly the same low source-width bits.
            // An immediate integer cast that keeps no more than those bits
            // makes the change unobservable, regardless of source signedness.
            if parent_cast_bits.is_some_and(|parent| parent > 0 && parent <= bits) {
                cursor.excluded_equivalent += 1;
                return false;
            }
            if cursor.hit() {
                let operand = std::mem::replace(inner.as_mut(), HirExpr::Var(String::new()));
                **inner = HirExpr::Cast {
                    ty: NirType::Int {
                        bits,
                        signed: !signed,
                    },
                    expr: Box::new(operand),
                };
                return true;
            }
            false
        }
        MutationOperator::RemoveMask => {
            let HirExpr::Binary {
                op: HirBinaryOp::And,
                lhs,
                rhs,
                ty,
            } = expr
            else {
                return false;
            };
            let keep = match (lhs.as_ref(), rhs.as_ref()) {
                (HirExpr::Const(..), HirExpr::Const(..)) => return false,
                (_, HirExpr::Const(..)) => lhs.as_ref().clone(),
                (HirExpr::Const(..), _) => rhs.as_ref().clone(),
                _ => return false,
            };
            if cursor.hit() {
                *expr = HirExpr::Cast {
                    ty: ty.clone(),
                    expr: Box::new(keep),
                };
                return true;
            }
            false
        }
    }
}

fn flip_comparison(op: HirBinaryOp) -> Option<HirBinaryOp> {
    use HirBinaryOp::*;
    Some(match op {
        Eq => Ne,
        Ne => Eq,
        Lt => Le,
        Le => Lt,
        Gt => Ge,
        Ge => Gt,
        SLt => SLe,
        SLe => SLt,
        SGt => SGe,
        SGe => SGt,
        _ => return None,
    })
}

fn operand_type(expr: &HirExpr, ctx: &Ctx<'_>) -> Option<NirType> {
    match expr {
        HirExpr::Var(name) => ctx.var_types.get(name.as_str()).cloned(),
        other => Some(expr_type(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_midend_core::ir::{NirBinding, StmtOrigin};

    fn i32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: true,
        }
    }

    fn u8_ty() -> NirType {
        NirType::Int {
            bits: 8,
            signed: false,
        }
    }

    fn param(name: &str, ty: NirType) -> NirBinding {
        NirBinding {
            name: name.to_string(),
            ty,
            surface_type_name: None,
            origin: None,
            initializer: None,
        }
    }

    fn var(name: &str) -> HirExpr {
        HirExpr::Var(name.to_string())
    }

    fn bin(op: HirBinaryOp, lhs: HirExpr, rhs: HirExpr) -> HirExpr {
        HirExpr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: i32_ty(),
        }
    }

    /// `if (a < b) { *p = (int)c; return a & 0xff; } return f(a, b) + 1;`
    fn sample() -> HirFunction {
        HirFunction {
            params: vec![
                param("a", i32_ty()),
                param("b", i32_ty()),
                param("c", u8_ty()),
                param("p", NirType::Ptr(Box::new(i32_ty()))),
            ],
            return_type: i32_ty(),
            body: vec![
                HirStmt::If {
                    cond: bin(HirBinaryOp::SLt, var("a"), var("b")),
                    then_body: vec![
                        HirStmt::Assign {
                            lhs: HirLValue::Deref {
                                ptr: Box::new(var("p")),
                                ty: i32_ty(),
                            },
                            rhs: HirExpr::Cast {
                                ty: i32_ty(),
                                expr: Box::new(var("c")),
                            },
                            origin: StmtOrigin::NONE,
                        },
                        HirStmt::Return(
                            Some(bin(
                                HirBinaryOp::And,
                                var("a"),
                                HirExpr::Const(0xff, i32_ty()),
                            )),
                            StmtOrigin::NONE,
                        ),
                    ],
                    else_body: Vec::new(),
                    origin: StmtOrigin::NONE,
                },
                HirStmt::Return(
                    Some(bin(
                        HirBinaryOp::Add,
                        HirExpr::Call {
                            origin: None,
                            target: "f".to_string(),
                            args: vec![var("a"), var("b")],
                            ty: i32_ty(),
                        },
                        HirExpr::Const(1, i32_ty()),
                    )),
                    StmtOrigin::NONE,
                ),
            ],
            ..HirFunction::default()
        }
    }

    #[test]
    fn flag_pseudo_calls_are_not_call_argument_mutants() {
        let call = |target: &str| HirExpr::Call {
            target: target.to_owned(),
            args: vec![var("a"), var("b")],
            ty: i32_ty(),
            origin: None,
        };
        let hir = HirFunction {
            body: ["__carry", "__scarry", "__sborrow", "real_call"]
                .into_iter()
                .map(|name| HirStmt::Expr(call(name), StmtOrigin::NONE))
                .collect(),
            ..HirFunction::default()
        };
        let op = MutationOperator::SwapCallArgs;
        let counts = count_sites(&hir, op);
        assert_eq!(counts.seen, 1);
        assert_eq!(counts.excluded_pseudo_calls, 3);
        let changed = apply(&hir, op, 0).unwrap();
        assert_eq!(&changed.body[..3], &hir.body[..3]);
        assert_ne!(changed.body[3], hir.body[3]);
    }

    #[test]
    fn extensions_truncated_to_the_source_width_are_not_mutants() {
        let extension = || HirExpr::Cast {
            ty: i32_ty(),
            expr: Box::new(var("c")),
        };
        let hir = HirFunction {
            params: vec![param("c", u8_ty())],
            body: vec![
                HirStmt::Expr(
                    HirExpr::Cast {
                        ty: u8_ty(),
                        expr: Box::new(extension()),
                    },
                    StmtOrigin::NONE,
                ),
                HirStmt::Return(Some(extension()), StmtOrigin::NONE),
            ],
            ..HirFunction::default()
        };
        let op = MutationOperator::SwapExtension;
        let counts = count_sites(&hir, op);
        assert_eq!(counts.seen, 1);
        assert_eq!(counts.excluded_equivalent, 1);
        let changed = apply(&hir, op, 0).unwrap();
        assert_eq!(changed.body[0], hir.body[0]);
        assert_ne!(changed.body[1], hir.body[1]);
    }

    #[test]
    fn every_operator_finds_its_sites() {
        let hir = sample();
        let counts: Vec<(MutationOperator, usize)> = MutationOperator::ALL
            .iter()
            .map(|&op| (op, site_count(&hir, op)))
            .collect();
        assert_eq!(
            counts,
            vec![
                (MutationOperator::FlipComparison, 1),
                (MutationOperator::ConstOffByOne, 2),
                (MutationOperator::DropStore, 1),
                (MutationOperator::SwapCallArgs, 1),
                (MutationOperator::SwapExtension, 1),
                (MutationOperator::RemoveMask, 1),
                (MutationOperator::WidenStore, 1),
            ]
        );
    }

    #[test]
    fn every_mutant_differs_from_the_original_and_counting_does_not_edit() {
        let hir = sample();
        for op in MutationOperator::ALL {
            let before = hir.clone();
            let _ = site_count(&hir, op);
            assert_eq!(hir, before, "{op:?}: counting must not edit");
            for site in 0..site_count(&hir, op) {
                let mutant = apply(&hir, op, site).expect("site exists");
                assert_ne!(mutant, hir, "{op:?} site {site} changed nothing");
            }
            assert!(apply(&hir, op, site_count(&hir, op)).is_none());
        }
    }

    #[test]
    fn edits_are_the_documented_ones() {
        let hir = sample();
        let HirStmt::If { cond, .. } = &apply(&hir, MutationOperator::FlipComparison, 0)
            .unwrap()
            .body[0]
        else {
            panic!("if");
        };
        assert!(matches!(
            cond,
            HirExpr::Binary {
                op: HirBinaryOp::SLe,
                ..
            }
        ));

        let dropped = apply(&hir, MutationOperator::DropStore, 0).unwrap();
        let HirStmt::If { then_body, .. } = &dropped.body[0] else {
            panic!("if");
        };
        assert_eq!(then_body.len(), 1, "the store is gone, the return stays");

        let ext = apply(&hir, MutationOperator::SwapExtension, 0).unwrap();
        let HirStmt::If { then_body, .. } = &ext.body[0] else {
            panic!("if");
        };
        let HirStmt::Assign {
            rhs: HirExpr::Cast { expr, .. },
            ..
        } = &then_body[0]
        else {
            panic!("store of a cast");
        };
        assert!(matches!(
            expr.as_ref(),
            HirExpr::Cast {
                ty: NirType::Int {
                    bits: 8,
                    signed: true
                },
                ..
            }
        ));

        let widened = apply(&hir, MutationOperator::WidenStore, 0).unwrap();
        let HirStmt::If { then_body, .. } = &widened.body[0] else {
            panic!("if");
        };
        let HirStmt::Assign {
            lhs: HirLValue::Deref { ty, .. },
            rhs: HirExpr::Cast { ty: cast_ty, .. },
            ..
        } = &then_body[0]
        else {
            panic!("a widened store of a cast");
        };
        let sixty_four = NirType::Int {
            bits: 64,
            signed: false,
        };
        assert_eq!((ty, cast_ty), (&sixty_four, &sixty_four));

        let unmasked = apply(&hir, MutationOperator::RemoveMask, 0).unwrap();
        let HirStmt::If { then_body, .. } = &unmasked.body[0] else {
            panic!("if");
        };
        assert!(matches!(
            &then_body[1],
            HirStmt::Return(Some(HirExpr::Cast { expr, .. }), _) if **expr == var("a")
        ));
    }

    #[test]
    fn widen_store_covers_a_named_global_store() {
        let hir = HirFunction {
            params: vec![param("a", i32_ty())],
            return_type: i32_ty(),
            body: vec![HirStmt::Assign {
                origin: StmtOrigin::default(),
                lhs: HirLValue::Var("g_bss".to_string()),
                rhs: var("a"),
            }],
            ..HirFunction::default()
        };
        assert_eq!(site_count(&hir, MutationOperator::WidenStore), 1);
        let widened = apply(&hir, MutationOperator::WidenStore, 0).unwrap();
        let HirStmt::Assign {
            lhs: HirLValue::Deref { ptr, ty },
            ..
        } = &widened.body[0]
        else {
            panic!("a store through the global's address");
        };
        assert_eq!(**ptr, HirExpr::AddressOfGlobal("g_bss".to_string()));
        assert_eq!(
            *ty,
            NirType::Int {
                bits: 64,
                signed: false
            }
        );
        // A local is not a global: no site.
        let local = HirFunction {
            locals: vec![param("g_bss", i32_ty())],
            ..hir
        };
        assert_eq!(site_count(&local, MutationOperator::WidenStore), 0);
    }

    #[test]
    fn sites_spread_over_the_body() {
        assert_eq!(spread_sites(0, 3), Vec::<usize>::new());
        assert_eq!(spread_sites(2, 3), vec![0, 1]);
        assert_eq!(spread_sites(10, 1), vec![0]);
        assert_eq!(spread_sites(10, 3), vec![0, 4, 9]);
    }

    /// The harness itself must not be vacuous: a tier that sees the edit
    /// kills, a tier that ignores it lets every mutant survive, and a tier
    /// whose baseline is not equivalent contributes nothing.
    #[test]
    fn kill_matrix_counts_what_each_tier_says() {
        let hir = sample();
        let original = hir.clone();
        let mut sees_any_change = |candidate: &HirFunction| {
            if *candidate == original {
                "equivalent".to_string()
            } else {
                "diverged".to_string()
            }
        };
        let mut blind = |_: &HirFunction| "equivalent".to_string();
        let mut broken_baseline = |_: &HirFunction| "unsupported".to_string();
        let matrix = kill_matrix(
            &hir,
            8,
            &mut [
                MutationTier {
                    name: "sees",
                    baseline: None,
                    check: &mut sees_any_change,
                },
                MutationTier {
                    name: "blind",
                    baseline: None,
                    check: &mut blind,
                },
                MutationTier {
                    name: "broken",
                    baseline: None,
                    check: &mut broken_baseline,
                },
            ],
        );
        let per_tier = matrix.per_tier();
        let total_mutants: usize = MutationOperator::ALL
            .iter()
            .map(|&op| site_count(&hir, op))
            .sum();
        assert_eq!(per_tier["sees"].killed, total_mutants);
        assert_eq!(per_tier["sees"].survived, 0);
        assert_eq!(per_tier["blind"].survived, total_mutants);
        assert_eq!(per_tier["blind"].killed, 0);
        assert!(!per_tier.contains_key("broken"));
        assert_eq!(
            matrix.survivors.len(),
            total_mutants,
            "every blind-tier survivor is listed"
        );
        for survivor in &matrix.survivors {
            assert!(!survivor.before.is_empty());
            assert!(!survivor.after.is_empty());
            assert_ne!(survivor.before, survivor.after);
        }
    }
}
