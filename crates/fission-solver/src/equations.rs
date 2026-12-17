//! Word-level modular linear equation solving for pure `1..=64`-bit
//! bitvectors.
//!
//! Before a pure bitvector equality reaches AIG lowering, normalize both
//! sides as affine forms over the persistent terms. Coefficients over
//! `Z / 2^w Z` are solved with the two-adic structure: a common power of two
//! either makes the equation contradictory (gcd does not divide the constant)
//! or is divided out, leaving an odd coefficient that is invertible. The odd
//! pivot is isolated with [`odd_modular_inverse`], yielding an equivalent
//! equality `pivot = rhs` (or a lower-bit equality for a nontrivial gcd) without
//! building the multiplication/division circuit for the original coefficient.
//!
//! The solver keeps a scope of full-width variable definitions so later
//! assertions and query-scoped assumptions can substitute solved variables.
//! Definitions remain in force as equivalent assertions, so published models
//! and original-assertion model evaluation stay exact; assertion edits/rebuilds
//! reset the scope, and query assumptions are propagated in a clone that is
//! discarded after the query.

use std::collections::{BTreeMap, HashMap};

use crate::aig::{sym_child_at, AigManager, CircuitCost};
use crate::ast::{Sort, SymExpr, SymNodeId};

/// Largest bitvector width handled by the equation solver.
pub const MAX_EQUATION_WIDTH: u32 = 64;
/// Maximum distinct terms retained in one normalized linear form.
pub const MAX_EQUATION_TERMS: usize = 64;
/// Maximum recursive operator visits while normalizing one equation.
pub const MAX_EQUATION_OPS: usize = 256;
const MAX_EQUATION_DEPTH: u32 = 128;
const MAX_SUBSTITUTION_DEPTH: u32 = 128;
const MAX_SUBSTITUTION_OPS: usize = 16_384;
const MAX_SCOPE_SUBSTITUTIONS: usize = 64;

fn width_mask(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

type WidthCache = HashMap<usize, u32>;

fn node_key(expr: &SymExpr) -> usize {
    expr as *const SymExpr as usize
}

fn cached_width(expr: &SymExpr, widths: &WidthCache) -> Option<u32> {
    widths.get(&node_key(expr)).copied()
}

/// Bounded iterative pure-bitvector validation and bottom-up width inference.
/// This avoids recursive `get_sort` walks: every node is visited once with a
/// hard visit cap and malformed equal-width ops/Extract/Concat are rejected.
fn pure_bv_width_map(expr: &SymExpr, max_visits: usize) -> Option<(u32, WidthCache)> {
    enum Step<'a> {
        Enter(&'a SymExpr),
        Exit(&'a SymExpr),
    }
    let mut stack = vec![Step::Enter(expr)];
    let mut widths: WidthCache = HashMap::new();
    let mut visits = 0usize;
    while let Some(step) = stack.pop() {
        match step {
            Step::Enter(node) => {
                visits += 1;
                if visits > max_visits {
                    return None;
                }
                stack.push(Step::Exit(node));
                for index in 0..4u8 {
                    if let Some(child) = sym_child_at(node, index) {
                        stack.push(Step::Enter(child));
                    }
                }
            }
            Step::Exit(node) => {
                let width = match node {
                    SymExpr::Const { size, .. } if (1..=MAX_EQUATION_WIDTH).contains(size) => *size,
                    SymExpr::Const { .. } => return None,
                    SymExpr::Var {
                        sort: Sort::BitVector(width),
                        ..
                    } if (1..=MAX_EQUATION_WIDTH).contains(width) => *width,
                    SymExpr::Var { .. } => return None,
                    SymExpr::Add(a, b)
                    | SymExpr::Sub(a, b)
                    | SymExpr::Mul(a, b)
                    | SymExpr::Udiv(a, b)
                    | SymExpr::Urem(a, b)
                    | SymExpr::And(a, b)
                    | SymExpr::Or(a, b)
                    | SymExpr::Xor(a, b) => {
                        cached_width(a, &widths)?.max(cached_width(b, &widths)?)
                    }
                    SymExpr::Eq(a, b)
                    | SymExpr::Neq(a, b)
                    | SymExpr::Ult(a, b)
                    | SymExpr::Ule(a, b) => {
                        let _ = (cached_width(a, &widths)?, cached_width(b, &widths)?);
                        1
                    }
                    SymExpr::Sdiv(a, b)
                    | SymExpr::Srem(a, b)
                    | SymExpr::Smod(a, b)
                    | SymExpr::Shl(a, b)
                    | SymExpr::Lshr(a, b)
                    | SymExpr::Ashr(a, b) => {
                        let (wa, wb) = (cached_width(a, &widths)?, cached_width(b, &widths)?);
                        if wa != wb {
                            return None;
                        }
                        wa
                    }
                    SymExpr::Slt(a, b) | SymExpr::Sle(a, b) | SymExpr::Sgt(a, b) => {
                        let (wa, wb) = (cached_width(a, &widths)?, cached_width(b, &widths)?);
                        if wa != wb {
                            return None;
                        }
                        1
                    }
                    SymExpr::Concat(a, b) => {
                        let total =
                            cached_width(a, &widths)?.checked_add(cached_width(b, &widths)?)?;
                        if !(1..=MAX_EQUATION_WIDTH).contains(&total) {
                            return None;
                        }
                        total
                    }
                    SymExpr::Extract {
                        expr: inner,
                        lsb,
                        size,
                    } => {
                        if !(1..=MAX_EQUATION_WIDTH).contains(size) {
                            return None;
                        }
                        let source_width = cached_width(inner, &widths)?;
                        if lsb.checked_add(*size)? > source_width {
                            return None;
                        }
                        *size
                    }
                    SymExpr::Ite { cond, t, f } => {
                        if cached_width(cond, &widths)? != 1 {
                            return None;
                        }
                        let width = cached_width(t, &widths)?.max(cached_width(f, &widths)?);
                        if !(1..=MAX_EQUATION_WIDTH).contains(&width) {
                            return None;
                        }
                        width
                    }
                    // Floating point, arrays and other non-pure nodes.
                    _ => return None,
                };
                widths.insert(node_key(node), width);
            }
        }
    }
    let width = cached_width(expr, &widths)?;
    Some((width, widths))
}

/// True when `expr` is a bounded, valid 1..=64-bit pure bitvector expression
/// (no arrays, floating point, malformed widths or out-of-bounds Extract).
pub fn is_pure_bv_equation_expr(expr: &SymExpr) -> bool {
    pure_bv_width_map(expr, MAX_EQUATION_OPS).is_some()
}

/// Compute the modular inverse of an odd `coefficient` modulo `2^width`.
///
/// Returns `None` for width 0/above 64 or an even coefficient. Widths 1..=64
/// are supported; the result is reduced modulo `2^width`.
#[must_use]
pub fn odd_modular_inverse(coefficient: u64, width: u32) -> Option<u64> {
    if !(1..=MAX_EQUATION_WIDTH).contains(&width) {
        return None;
    }
    let mask = width_mask(width);
    let coefficient = coefficient & mask;
    if coefficient & 1 == 0 {
        return None;
    }
    // Newton doubling: if a*inv == 1 (mod 2^k), then a*inv*(2 - a*inv) is
    // 1 modulo 2^(2k). Six iterations take the mod-2 seed to 64 bits.
    let mut inverse = 1u64;
    for _ in 0..6 {
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(coefficient.wrapping_mul(inverse))) & mask;
    }
    debug_assert_eq!(
        coefficient.wrapping_mul(inverse) & mask,
        1 & mask,
        "odd modular inverse"
    );
    Some(inverse)
}

/// A linear form `sum(coeff_i * term_i) + constant` over `Z / 2^width Z`.
/// Terms are expressions of the equation width; nonlinear subexpressions are
/// valid terms (they are solved around when their coefficient is invertible).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinearEquation {
    width: u32,
    constant: u64,
    terms: Vec<(SymExpr, u64)>,
}

impl LinearEquation {
    #[must_use]
    pub fn width(&self) -> u32 {
        self.width
    }

    #[must_use]
    pub fn constant(&self) -> u64 {
        self.constant
    }

    #[must_use]
    pub fn terms(&self) -> &[(SymExpr, u64)] {
        &self.terms
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LinearForm {
    constant: u64,
    terms: Vec<(SymExpr, u64)>,
}

impl LinearForm {
    fn add_term(&mut self, term: SymExpr, coeff: u64, width: u32) -> Option<()> {
        let mask = width_mask(width);
        let coeff = coeff & mask;
        if coeff == 0 {
            return Some(());
        }
        if let Some(existing) = self.terms.iter_mut().find(|(expr, _)| *expr == term) {
            existing.1 = existing.1.wrapping_add(coeff) & mask;
            if existing.1 == 0 {
                self.terms.retain(|(_, value)| *value != 0);
            }
            return Some(());
        }
        if self.terms.len() >= MAX_EQUATION_TERMS {
            return None;
        }
        self.terms.push((term, coeff));
        Some(())
    }

    fn add_scaled(&mut self, other: &Self, scale: u64, width: u32) -> Option<()> {
        let mask = width_mask(width);
        let scale = scale & mask;
        self.constant = self
            .constant
            .wrapping_add(other.constant.wrapping_mul(scale))
            & mask;
        for (term, coeff) in &other.terms {
            self.add_term(term.clone(), coeff.wrapping_mul(scale) & mask, width)?;
        }
        Some(())
    }

    fn scaled(&self, scale: u64, width: u32) -> Option<Self> {
        let mask = width_mask(width);
        let scale = scale & mask;
        let mut out = Self {
            constant: self.constant.wrapping_mul(scale) & mask,
            terms: Vec::with_capacity(self.terms.len()),
        };
        for (term, coeff) in &self.terms {
            let coeff = coeff.wrapping_mul(scale) & mask;
            if coeff != 0 {
                out.terms.push((term.clone(), coeff));
            }
        }
        Some(out)
    }
}

fn const_value_width(expr: &SymExpr, width: u32) -> Option<u64> {
    match expr {
        SymExpr::Const { val, size } if *size == width => Some(*val & width_mask(width)),
        _ => None,
    }
}

fn normalize_form(
    expr: &SymExpr,
    width: u32,
    widths: &WidthCache,
    ops: &mut usize,
    depth: u32,
) -> Option<LinearForm> {
    if depth > MAX_EQUATION_DEPTH || cached_width(expr, widths) != Some(width) {
        return None;
    }
    *ops = ops.checked_sub(1)?;
    match expr {
        SymExpr::Const { .. } => Some(LinearForm {
            constant: const_value_width(expr, width)?,
            terms: Vec::new(),
        }),
        SymExpr::Var { .. } => {
            let mut form = LinearForm {
                constant: 0,
                terms: Vec::new(),
            };
            form.add_term(expr.clone(), 1, width)?;
            Some(form)
        }
        SymExpr::Add(a, b) | SymExpr::Sub(a, b) => {
            if cached_width(a, widths) != Some(width) || cached_width(b, widths) != Some(width) {
                return None;
            }
            let mut left = normalize_form(a, width, widths, ops, depth + 1)?;
            let right = normalize_form(b, width, widths, ops, depth + 1)?;
            let scale = if matches!(expr, SymExpr::Add(..)) {
                1
            } else {
                width_mask(width)
            };
            left.add_scaled(&right, scale, width)?;
            Some(left)
        }
        SymExpr::Mul(a, b) => {
            if let Some(value) = const_value_width(a, width) {
                let inner = normalize_form(b, width, widths, ops, depth + 1)?;
                return inner.scaled(value, width);
            }
            if let Some(value) = const_value_width(b, width) {
                let inner = normalize_form(a, width, widths, ops, depth + 1)?;
                return inner.scaled(value, width);
            }
            // Nonlinear product: keep the whole pure expression as one atom.
            let mut form = LinearForm {
                constant: 0,
                terms: Vec::new(),
            };
            form.add_term(expr.clone(), 1, width)?;
            Some(form)
        }
        // Other pure bitvector operators are opaque atoms with coefficient 1;
        // the surrounding affine equation can still normalize and solve a
        // coefficient multiplying this atom.
        _ => {
            let mut form = LinearForm {
                constant: 0,
                terms: Vec::new(),
            };
            form.add_term(expr.clone(), 1, width)?;
            Some(form)
        }
    }
}

/// A fully normalized linear equation `sum(coeff_i * term_i) + constant = 0`.
#[must_use]
pub fn normalize_linear_equation(expr: &SymExpr) -> Option<LinearEquation> {
    let SymExpr::Eq(a, b) = expr else {
        return None;
    };
    let (_, widths) = pure_bv_width_map(expr, MAX_EQUATION_OPS)?;
    let width = cached_width(a, &widths)?;
    if cached_width(b, &widths)? != width {
        return None;
    }
    let mut ops = MAX_EQUATION_OPS;
    let mut form = normalize_form(a, width, &widths, &mut ops, 0)?;
    let right = normalize_form(b, width, &widths, &mut ops, 0)?;
    form.add_scaled(&right, width_mask(width), width)?;
    if form.terms.len() > MAX_EQUATION_TERMS {
        return None;
    }
    Some(LinearEquation {
        width,
        constant: form.constant & width_mask(width),
        terms: form.terms,
    })
}

/// Result of isolated-pivot solving. `lhs` and `rhs` are equal-width pure
/// bitvector expressions of `normalized_width`; `Eq(lhs, rhs)` is equivalent
/// to the original equation. When the pivot is a full-width variable,
/// `pivot_variable` is that variable and `rhs` is its exact definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolvedEquation {
    pub normalized_width: u32,
    pub lhs: SymExpr,
    pub rhs: SymExpr,
    pub pivot: SymExpr,
    pub pivot_variable: Option<SymNodeId>,
}

impl SolvedEquation {
    #[must_use]
    pub fn substitution(&self) -> Option<(SymNodeId, SymExpr)> {
        self.pivot_variable.map(|id| (id, self.rhs.clone()))
    }

    #[must_use]
    pub fn into_assertion(self) -> SymExpr {
        SymExpr::Eq(Box::new(self.lhs), Box::new(self.rhs))
    }
}

/// Classification of one equality expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EquationOutcome {
    /// Not a top-level pure same-width bitvector equality, or outside limits.
    NotLinear,
    /// The equality is constantly true or false.
    Trivial(bool),
    /// The equation was reduced to one odd pivot equal to its linear RHS.
    Solved(SolvedEquation),
}

fn build_linear_expression(width: u32, constant: u64, terms: &[(SymExpr, u64)]) -> SymExpr {
    let mask = width_mask(width);
    let mut acc: Option<SymExpr> = if constant & mask != 0 {
        Some(SymExpr::Const {
            val: constant & mask,
            size: width,
        })
    } else {
        None
    };
    for (term, coeff) in terms {
        let coeff = coeff & mask;
        if coeff == 0 {
            continue;
        }
        if width > 1 && coeff == mask {
            acc = Some(match acc.take() {
                Some(left) => SymExpr::Sub(Box::new(left), Box::new(term.clone())),
                None => SymExpr::Sub(
                    Box::new(SymExpr::Const {
                        val: 0,
                        size: width,
                    }),
                    Box::new(term.clone()),
                ),
            });
            continue;
        }
        let term = if coeff == 1 {
            term.clone()
        } else {
            SymExpr::Mul(
                Box::new(SymExpr::Const {
                    val: coeff,
                    size: width,
                }),
                Box::new(term.clone()),
            )
        };
        acc = Some(match acc.take() {
            Some(left) => SymExpr::Add(Box::new(left), Box::new(term)),
            None => term,
        });
    }
    acc.unwrap_or(SymExpr::Const {
        val: 0,
        size: width,
    })
}

fn estimate_pivot_rhs_cost(
    width: u32,
    constant: u64,
    terms: &[(SymExpr, u64)],
    pivot_index: usize,
    inverse: u64,
) -> CircuitCost {
    let mask = width_mask(width);
    let rhs_constant = (constant.wrapping_neg() & mask).wrapping_mul(inverse) & mask;
    let mut scaling = CircuitCost::new(0, 0, u64::from(width));
    let mut slots = u64::from(rhs_constant != 0);
    for (index, (_, coeff)) in terms.iter().enumerate() {
        if index == pivot_index {
            continue;
        }
        let coefficient = coeff.wrapping_neg().wrapping_mul(inverse) & mask;
        if coefficient == 0 {
            continue;
        }
        slots += 1;
        if coefficient == 1 {
            continue;
        }
        if width > 1 && coefficient == mask {
            if slots == 1 {
                scaling = scaling.add(AigManager::constant_mul_negate_cost(width as usize));
            }
            continue;
        }
        scaling = scaling.add(AigManager::constant_mul_best_cost(
            coefficient,
            width as usize,
        ));
    }
    let add_cost = AigManager::constant_mul_negate_cost(width as usize);
    let combinations = slots.saturating_sub(1);
    let combination_cost = CircuitCost::new(
        add_cost.and_gates.saturating_mul(combinations),
        add_cost
            .carry_depth
            .saturating_mul(combinations.min(u64::from(u32::MAX)) as u32),
        add_cost.alloc_bits.saturating_mul(combinations),
    );
    scaling.add(combination_cost)
}

/// Solve a modular linear equality or report that it is outside the linear
/// fragment. The returned solved form is equivalent to `expr`.
#[must_use]
pub fn solve_linear_equation(expr: &SymExpr) -> EquationOutcome {
    let Some(normalized) = normalize_linear_equation(expr) else {
        return EquationOutcome::NotLinear;
    };
    let width = normalized.width;
    let mask = width_mask(width);
    if normalized.terms.is_empty() {
        return EquationOutcome::Trivial(normalized.constant & mask == 0);
    }
    let two_adic = normalized
        .terms
        .iter()
        .map(|(_, coeff)| coeff.trailing_zeros().min(width))
        .min()
        .unwrap_or(width);
    if two_adic > 0 {
        let low_mask = (1u64 << two_adic) - 1;
        if normalized.constant & low_mask != 0 {
            return EquationOutcome::Trivial(false);
        }
    }
    let normalized_width = width - two_adic;
    let normalized_mask = width_mask(normalized_width);
    let constant = if two_adic == 0 {
        normalized.constant & normalized_mask
    } else {
        (normalized.constant >> two_adic) & normalized_mask
    };
    let terms: Vec<(SymExpr, u64)> = normalized
        .terms
        .into_iter()
        .filter_map(|(term, coeff)| {
            let coeff = (coeff >> two_adic) & normalized_mask;
            (coeff != 0).then_some((term, coeff))
        })
        .collect();
    // `two_adic` was the minimum valuation, so at least one coefficient is
    // odd. Choose the odd pivot with the cheapest estimated RHS circuit; this
    // prefers coefficient +/-1 variables over introducing a heavy modular
    // inverse coefficient into the RHS.
    let mut candidates: Vec<usize> = terms
        .iter()
        .enumerate()
        .filter_map(|(index, (_, coeff))| ((coeff & 1) == 1).then_some(index))
        .collect();
    candidates.sort_by_key(|&index| match &terms[index].0 {
        SymExpr::Var { id, .. } => (0u8, *id),
        term => (1u8, first_variable_id(term).unwrap_or(u32::MAX)),
    });
    let mut chosen: Option<(usize, u64, CircuitCost)> = None;
    for index in candidates {
        let coeff = terms[index].1;
        let Some(inverse) = odd_modular_inverse(coeff, normalized_width) else {
            continue;
        };
        let cost = estimate_pivot_rhs_cost(normalized_width, constant, &terms, index, inverse);
        let better = match &chosen {
            None => true,
            Some((_, _, best)) => cost.better_than(*best),
        };
        if better {
            chosen = Some((index, inverse, cost));
        }
    }
    let Some((pivot_index, inverse, _)) = chosen else {
        return EquationOutcome::NotLinear;
    };
    let pivot = terms[pivot_index].0.clone();
    let rhs_constant =
        (constant.wrapping_neg() & normalized_mask).wrapping_mul(inverse) & normalized_mask;
    let mut rhs_terms = Vec::with_capacity(terms.len().saturating_sub(1));
    for (index, (term, coeff)) in terms.into_iter().enumerate() {
        if index == pivot_index {
            continue;
        }
        let coefficient = coeff.wrapping_neg().wrapping_mul(inverse) & normalized_mask;
        if coefficient != 0 {
            let lowered = if normalized_width == width {
                term
            } else {
                SymExpr::Extract {
                    expr: Box::new(term),
                    lsb: 0,
                    size: normalized_width,
                }
            };
            rhs_terms.push((lowered, coefficient));
        }
    }
    let rhs = build_linear_expression(normalized_width, rhs_constant, &rhs_terms);
    let lhs = if normalized_width == width {
        pivot.clone()
    } else {
        SymExpr::Extract {
            expr: Box::new(pivot.clone()),
            lsb: 0,
            size: normalized_width,
        }
    };
    let pivot_variable = if normalized_width == width {
        match &pivot {
            SymExpr::Var {
                id,
                sort: Sort::BitVector(var_width),
                ..
            } if *var_width == width => Some(*id),
            _ => None,
        }
    } else {
        None
    };
    EquationOutcome::Solved(SolvedEquation {
        normalized_width,
        lhs,
        rhs,
        pivot,
        pivot_variable,
    })
}

fn first_variable_id(expr: &SymExpr) -> Option<SymNodeId> {
    let mut stack = vec![expr];
    let mut visits = 0usize;
    let mut found: Option<SymNodeId> = None;
    while let Some(node) = stack.pop() {
        visits += 1;
        if visits > MAX_EQUATION_OPS {
            break;
        }
        if let SymExpr::Var { id, .. } = node {
            found = Some(found.map_or(*id, |current| current.min(*id)));
            continue;
        }
        for index in 0..4u8 {
            if let Some(child) = sym_child_at(node, index) {
                stack.push(child);
            }
        }
    }
    found
}
/// Rewrite a top-level equation to its normalized solved form, if it is
/// recognized and produces a concrete Boolean/value expression.
#[must_use]
pub fn rewrite_linear_equation(expr: &SymExpr) -> Option<SymExpr> {
    match solve_linear_equation(expr) {
        EquationOutcome::NotLinear => None,
        EquationOutcome::Trivial(value) => Some(SymExpr::Const {
            val: u64::from(value),
            size: 1,
        }),
        EquationOutcome::Solved(solution) => Some(solution.into_assertion()),
    }
}

/// Counters for scoped equation solving on one solver backend.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EquationStats {
    pub equations_normalized: u64,
    pub solved_variables: u64,
    pub solved_relations: u64,
    pub contradictions: u64,
    pub trivial: u64,
}

fn bounded_node_count(expr: &SymExpr, limit: usize) -> bool {
    let mut stack = vec![expr];
    let mut visits = 0usize;
    while let Some(node) = stack.pop() {
        visits += 1;
        if visits > limit {
            return false;
        }
        for index in 0..4u8 {
            if let Some(child) = sym_child_at(node, index) {
                stack.push(child);
            }
        }
    }
    true
}

fn flatten_conjunction(expr: &SymExpr) -> Option<Vec<SymExpr>> {
    if !matches!(expr, SymExpr::And(..)) || !bounded_node_count(expr, MAX_EQUATION_OPS) {
        return None;
    }
    let mut stack = vec![expr];
    let mut leaves = Vec::new();
    while let Some(node) = stack.pop() {
        if let SymExpr::And(left, right) = node {
            stack.push(right);
            stack.push(left);
        } else {
            if leaves.len() >= MAX_EQUATION_TERMS {
                return None;
            }
            leaves.push(node.clone());
        }
    }
    Some(leaves)
}

/// Persistent-assertion equation scope, cloned for query-scoped assumptions.
#[derive(Clone, Debug, Default)]
pub(crate) struct EquationScope {
    substitutions: BTreeMap<SymNodeId, SymExpr>,
    stats: EquationStats,
}

impl EquationScope {
    pub(crate) fn stats(&self) -> EquationStats {
        self.stats
    }

    /// Substitute known variable definitions into `expr` if it is a pure
    /// bitvector expression. Non-pure or over-budget expressions are left
    /// untouched.
    fn apply_substitutions(&self, expr: &SymExpr) -> Option<SymExpr> {
        let mut remaining = MAX_SUBSTITUTION_OPS;
        resolve_expression(expr, &self.substitutions, &mut remaining, 0)
    }

    /// Rewrite one assertion/assumption in this scope. Full-width variable
    /// definitions discovered here are added to this scope for later
    /// constraints; the returned expression is semantically equivalent to
    /// `expr` under the definitions already retained by the scope.
    fn substitution_occurs(&self, variable: SymNodeId, rhs: &SymExpr) -> bool {
        let mut stack = vec![rhs];
        let mut expanded: Vec<SymNodeId> = Vec::new();
        let mut visits = 0usize;
        while let Some(node) = stack.pop() {
            visits += 1;
            if visits > MAX_SUBSTITUTION_OPS {
                return true;
            }
            if let SymExpr::Var { id, .. } = node {
                if *id == variable {
                    return true;
                }
                if let Some(replacement) = self.substitutions.get(id) {
                    if !expanded.contains(id) {
                        expanded.push(*id);
                        stack.push(replacement);
                    }
                }
                continue;
            }
            for index in 0..4u8 {
                if let Some(child) = sym_child_at(node, index) {
                    stack.push(child);
                }
            }
        }
        false
    }

    fn rewrite_leaf(&mut self, candidate: &SymExpr) -> SymExpr {
        match solve_linear_equation(candidate) {
            EquationOutcome::NotLinear => candidate.clone(),
            EquationOutcome::Trivial(true) => {
                self.stats.equations_normalized += 1;
                self.stats.trivial += 1;
                SymExpr::Const { val: 1, size: 1 }
            }
            EquationOutcome::Trivial(false) => {
                self.stats.equations_normalized += 1;
                self.stats.contradictions += 1;
                SymExpr::Const { val: 0, size: 1 }
            }
            EquationOutcome::Solved(solution) => {
                self.stats.equations_normalized += 1;
                if let Some((variable, rhs)) = solution.substitution() {
                    if self.substitutions.len() < MAX_SCOPE_SUBSTITUTIONS
                        && !self.substitutions.contains_key(&variable)
                        && !self.substitution_occurs(variable, &rhs)
                    {
                        self.substitutions.insert(variable, rhs);
                        self.stats.solved_variables += 1;
                    } else {
                        self.stats.solved_relations += 1;
                    }
                } else {
                    self.stats.solved_relations += 1;
                }
                solution.into_assertion()
            }
        }
    }

    /// Rewrite one assertion/assumption in this scope. Full-width variable
    /// definitions discovered here are added to this scope for later
    /// constraints; the returned expression is semantically equivalent to
    /// `expr` under the definitions already retained by the scope.
    pub(crate) fn rewrite_constraint(&mut self, expr: &SymExpr) -> SymExpr {
        let candidate = if self.substitutions.is_empty() {
            expr.clone()
        } else {
            match self.apply_substitutions(expr) {
                Some(substituted) => substituted,
                None => return expr.clone(),
            }
        };
        // A Boolean conjunction asserts each conjunct independently, so a
        // solved equation in an earlier conjunct may define a variable used by
        // later conjuncts. Flatten iteratively under a bounded total-node cap.
        if let Some(leaves) = flatten_conjunction(&candidate) {
            let mut rebuilt: Option<SymExpr> = None;
            for leaf in leaves {
                let rewritten = self.rewrite_leaf(&leaf);
                if matches!(rewritten, SymExpr::Const { val: 0, size: 1 }) {
                    return rewritten;
                }
                if matches!(rewritten, SymExpr::Const { val: 1, size: 1 }) {
                    continue;
                }
                rebuilt = Some(match rebuilt {
                    Some(previous) => SymExpr::And(Box::new(previous), Box::new(rewritten)),
                    None => rewritten,
                });
            }
            return rebuilt.unwrap_or(SymExpr::Const { val: 1, size: 1 });
        }
        self.rewrite_leaf(&candidate)
    }
}

macro_rules! resolve_binary {
    ($variant:ident, $a:expr, $b:expr, $subs:expr, $remaining:expr, $depth:expr) => {{
        let left = resolve_expression($a, $subs, $remaining, $depth)?;
        let right = resolve_expression($b, $subs, $remaining, $depth)?;
        Some(SymExpr::$variant(Box::new(left), Box::new(right)))
    }};
}

fn resolve_expression(
    expr: &SymExpr,
    substitutions: &BTreeMap<SymNodeId, SymExpr>,
    remaining: &mut usize,
    depth: u32,
) -> Option<SymExpr> {
    if depth > MAX_SUBSTITUTION_DEPTH {
        return None;
    }
    *remaining = remaining.checked_sub(1)?;
    let child_depth = depth + 1;
    match expr {
        SymExpr::Const { .. } => Some(expr.clone()),
        SymExpr::Var {
            id,
            sort: Sort::BitVector(width),
            ..
        } if (1..=MAX_EQUATION_WIDTH).contains(width) => match substitutions.get(id) {
            Some(replacement) => {
                resolve_expression(replacement, substitutions, remaining, child_depth)
            }
            None => Some(expr.clone()),
        },
        SymExpr::Var { .. } => Some(expr.clone()),
        SymExpr::Add(a, b) => {
            resolve_binary!(Add, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Sub(a, b) => {
            resolve_binary!(Sub, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Mul(a, b) => {
            resolve_binary!(Mul, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Udiv(a, b) => {
            resolve_binary!(Udiv, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Urem(a, b) => {
            resolve_binary!(Urem, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Sdiv(a, b) => {
            resolve_binary!(Sdiv, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Srem(a, b) => {
            resolve_binary!(Srem, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Smod(a, b) => {
            resolve_binary!(Smod, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::And(a, b) => {
            resolve_binary!(And, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Or(a, b) => {
            resolve_binary!(Or, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Xor(a, b) => {
            resolve_binary!(Xor, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Shl(a, b) => {
            resolve_binary!(Shl, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Lshr(a, b) => {
            resolve_binary!(Lshr, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Ashr(a, b) => {
            resolve_binary!(Ashr, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Eq(a, b) => {
            resolve_binary!(Eq, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Neq(a, b) => {
            resolve_binary!(Neq, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Ult(a, b) => {
            resolve_binary!(Ult, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Ule(a, b) => {
            resolve_binary!(Ule, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Slt(a, b) => {
            resolve_binary!(Slt, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Sle(a, b) => {
            resolve_binary!(Sle, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Sgt(a, b) => {
            resolve_binary!(Sgt, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Concat(a, b) => {
            resolve_binary!(Concat, a, b, substitutions, remaining, child_depth)
        }
        SymExpr::Extract { expr, lsb, size } => Some(SymExpr::Extract {
            expr: Box::new(resolve_expression(
                expr,
                substitutions,
                remaining,
                child_depth,
            )?),
            lsb: *lsb,
            size: *size,
        }),
        SymExpr::Ite { cond, t, f } => Some(SymExpr::Ite {
            cond: Box::new(resolve_expression(
                cond,
                substitutions,
                remaining,
                child_depth,
            )?),
            t: Box::new(resolve_expression(
                t,
                substitutions,
                remaining,
                child_depth,
            )?),
            f: Box::new(resolve_expression(
                f,
                substitutions,
                remaining,
                child_depth,
            )?),
        }),
        // Floating-point, arrays and other theory-dependent nodes are left to
        // their own lowering paths.
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::SymExpr;

    fn b(expr: SymExpr) -> Box<SymExpr> {
        Box::new(expr)
    }

    fn c(val: u64, width: u32) -> SymExpr {
        SymExpr::new_const(val, width)
    }

    #[test]
    fn odd_modular_inverse_covers_widths_and_rejects_even() {
        assert_eq!(odd_modular_inverse(3, 32), Some(0xaaaa_aaab));
        assert_eq!(odd_modular_inverse(1, 1), Some(1));
        assert_eq!(odd_modular_inverse(5, 8), Some(0xcd));
        assert_eq!(odd_modular_inverse(2, 32), None);
        assert_eq!(odd_modular_inverse(1, 0), None);
        assert_eq!(odd_modular_inverse(1, 65), None);
        for width in 1..=64u32 {
            let mask = width_mask(width);
            for coefficient in [1u64, 3, 5, 0xff, u64::MAX] {
                let coefficient = coefficient & mask | 1;
                let inverse = odd_modular_inverse(coefficient, width).unwrap();
                assert_eq!(coefficient.wrapping_mul(inverse) & mask, 1 & mask);
            }
        }
    }

    #[test]
    fn normalizes_and_solves_examples_without_bit_blasting_structures() {
        let x = SymExpr::new_var("eq_x", 32);
        let eq = SymExpr::Eq(b(SymExpr::Mul(b(c(3, 32)), b(x.clone()))), b(c(15, 32)));
        let normalized = normalize_linear_equation(&eq).unwrap();
        assert_eq!(normalized.width(), 32);
        assert_eq!(normalized.constant(), (-15i64) as u64 & 0xffff_ffff);
        assert_eq!(normalized.terms().len(), 1);
        match solve_linear_equation(&eq) {
            EquationOutcome::Solved(solution) => {
                assert_eq!(solution.lhs, x);
                assert_eq!(solution.rhs, c(5, 32));
                assert_eq!(solution.normalized_width, 32);
                assert!(solution.pivot_variable.is_some());
            }
            other => panic!("unexpected {other:?}"),
        }
        let impossible = SymExpr::Eq(b(SymExpr::Mul(b(c(6, 32)), b(x))), b(c(15, 32)));
        assert_eq!(
            solve_linear_equation(&impossible),
            EquationOutcome::Trivial(false)
        );
    }

    #[test]
    fn even_coefficient_low_bit_solution_and_trivial_constants() {
        let x = SymExpr::new_var("eq_x2", 8);
        let eq = SymExpr::Eq(b(SymExpr::Mul(b(c(4, 8)), b(x.clone()))), b(c(12, 8)));
        match solve_linear_equation(&eq) {
            EquationOutcome::Solved(solution) => {
                assert_eq!(solution.normalized_width, 6);
                assert_eq!(
                    solution.lhs,
                    SymExpr::Extract {
                        expr: b(x),
                        lsb: 0,
                        size: 6
                    }
                );
                assert_eq!(solution.rhs, c(3, 6));
            }
            other => panic!("unexpected {other:?}"),
        }
        let x = SymExpr::new_var("eq_x3", 8);
        assert_eq!(
            solve_linear_equation(&SymExpr::Eq(b(SymExpr::Mul(b(c(0, 8)), b(x))), b(c(0, 8)))),
            EquationOutcome::Trivial(true)
        );
    }

    #[test]
    fn multifactor_and_nonlinear_atoms_are_handled_as_terms() {
        let x = SymExpr::new_var("eq_nx", 16);
        let y = SymExpr::new_var("eq_ny", 16);
        let product = SymExpr::Mul(b(x.clone()), b(y.clone()));
        let grouped = SymExpr::Mul(b(c(3, 16)), b(product));
        let eq = SymExpr::Eq(b(grouped), b(c(15, 16)));
        match solve_linear_equation(&eq) {
            EquationOutcome::Solved(solution) => {
                assert_eq!(solution.lhs, SymExpr::Mul(b(x.clone()), b(y.clone())));
                assert_eq!(solution.rhs, c(5, 16));
            }
            other => panic!("unexpected {other:?}"),
        }
        let linear = SymExpr::Eq(b(SymExpr::Add(b(x.clone()), b(y.clone()))), b(c(7, 16)));
        match solve_linear_equation(&linear) {
            EquationOutcome::Solved(solution) => {
                assert!(solution.pivot_variable.is_some());
                assert_eq!(
                    solution.into_assertion(),
                    SymExpr::Eq(b(x), b(SymExpr::Sub(b(c(7, 16)), b(y))))
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn scoped_substitution_is_acyclic_and_retains_equivalence() {
        let x = SymExpr::new_var("eq_sx", 16);
        let y = SymExpr::new_var("eq_sy", 16);
        let mut scope = EquationScope::default();
        let first = scope.rewrite_constraint(&SymExpr::Eq(
            b(SymExpr::Add(b(x.clone()), b(y.clone()))),
            b(c(7, 16)),
        ));
        assert!(matches!(first, SymExpr::Eq(..)));
        let second = scope.rewrite_constraint(&SymExpr::Eq(
            b(SymExpr::Add(
                b(SymExpr::Mul(b(c(2, 16)), b(x.clone()))),
                b(y.clone()),
            )),
            b(c(9, 16)),
        ));
        assert!(matches!(second, SymExpr::Eq(..)));
        assert_eq!(scope.stats().solved_variables, 2);
        let contradiction =
            scope.rewrite_constraint(&SymExpr::Eq(b(SymExpr::Add(b(x), b(y))), b(c(8, 16))));
        assert_eq!(contradiction, c(0, 1));
        assert_eq!(scope.stats().contradictions, 1);
    }

    #[test]
    fn pivot_cost_prefers_unit_coefficient_variable() {
        let x = SymExpr::new_var("eq_pivot_x", 32);
        let y = SymExpr::new_var("eq_pivot_y", 32);
        let equation = SymExpr::Eq(b(SymExpr::Add(b(x.clone()), b(y.clone()))), b(c(7, 32)));
        match solve_linear_equation(&equation) {
            EquationOutcome::Solved(solution) => {
                assert_eq!(
                    solution.pivot_variable,
                    Some(match &x {
                        SymExpr::Var { id, .. } => *id,
                        _ => unreachable!(),
                    })
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        let weighted = SymExpr::Eq(
            b(SymExpr::Add(
                b(SymExpr::Mul(b(c(3, 32)), b(x.clone()))),
                b(y.clone()),
            )),
            b(c(7, 32)),
        );
        match solve_linear_equation(&weighted) {
            EquationOutcome::Solved(solution) => {
                assert_eq!(
                    solution.pivot_variable,
                    Some(match &y {
                        SymExpr::Var { id, .. } => *id,
                        _ => unreachable!(),
                    })
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn occurs_check_blocks_direct_and_indirect_cycles() {
        let x = SymExpr::new_var("eq_occ_x", 16);
        let y = SymExpr::new_var("eq_occ_y", 16);
        let cyclic = SymExpr::Eq(b(x.clone()), b(SymExpr::Mul(b(x.clone()), b(y.clone()))));
        let mut scope = EquationScope::default();
        let _ = scope.rewrite_constraint(&cyclic);
        assert_eq!(scope.stats().solved_variables, 0);
        assert!(scope.stats().solved_relations >= 1);
        assert!(!scope.substitutions.contains_key(&match &x {
            SymExpr::Var { id, .. } => *id,
            _ => unreachable!(),
        }));
        // The scope is still usable after declining a cyclic definition.
        let _ = scope.rewrite_constraint(&SymExpr::Eq(
            b(SymExpr::Mul(b(c(3, 16)), b(x.clone()))),
            b(c(15, 16)),
        ));
        assert_eq!(scope.stats().solved_variables, 1);

        let x_id = match &x {
            SymExpr::Var { id, .. } => *id,
            _ => unreachable!(),
        };
        let y_id = match &y {
            SymExpr::Var { id, .. } => *id,
            _ => unreachable!(),
        };
        let mut indirect = EquationScope::default();
        indirect.substitutions.insert(x_id, y.clone());
        assert!(indirect.substitution_occurs(y_id, &x));
    }

    #[test]
    fn malformed_public_inputs_return_not_linear() {
        let x = SymExpr::new_var("eq_bad_x", 8);
        let bad_extract = SymExpr::Eq(
            b(SymExpr::Extract {
                expr: b(x.clone()),
                lsb: 4,
                size: 8,
            }),
            b(c(0, 8)),
        );
        assert!(normalize_linear_equation(&bad_extract).is_none());
        assert_eq!(
            solve_linear_equation(&bad_extract),
            EquationOutcome::NotLinear
        );
        let zero_extract = SymExpr::Eq(
            b(SymExpr::Extract {
                expr: b(x.clone()),
                lsb: 0,
                size: 0,
            }),
            b(c(0, 1)),
        );
        assert!(normalize_linear_equation(&zero_extract).is_none());
        let wide_var = SymExpr::new_var("eq_bad_wide", 65);
        let bad_concat = SymExpr::Eq(b(SymExpr::Concat(b(wide_var), b(x.clone()))), b(c(0, 65)));
        assert!(normalize_linear_equation(&bad_concat).is_none());
        let shifted = SymExpr::Eq(b(SymExpr::Shl(b(x), b(c(1, 4)))), b(c(0, 8)));
        assert!(normalize_linear_equation(&shifted).is_none());
    }

    #[test]
    fn deep_and_wide_constraints_are_bounded_without_recursive_walks() {
        let x = SymExpr::new_var("eq_deep_x", 8);
        let mut deep = x.clone();
        for _ in 0..732 {
            deep = SymExpr::Add(b(deep), b(c(1, 8)));
        }
        let deep_eq = SymExpr::Eq(b(deep), b(c(0, 8)));
        assert!(normalize_linear_equation(&deep_eq).is_none());
        assert_eq!(solve_linear_equation(&deep_eq), EquationOutcome::NotLinear);

        let mut conjunction = SymExpr::Eq(b(x.clone()), b(c(0, 8)));
        for index in 1..300u64 {
            conjunction = SymExpr::And(
                b(conjunction),
                b(SymExpr::Eq(b(x.clone()), b(c(index & 0xff, 8)))),
            );
        }
        let mut scope = EquationScope::default();
        let rewritten = scope.rewrite_constraint(&conjunction);
        assert_eq!(rewritten, conjunction);
        assert_eq!(scope.stats(), EquationStats::default());
    }
}
