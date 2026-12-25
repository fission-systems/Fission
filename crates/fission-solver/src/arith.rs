//! Linear arithmetic over `Int` and `Real`: an exact simplex with
//! branch-and-bound, driven lazily over the Boolean abstraction the rest of
//! the solver decides.
//!
//! Every comparison of two linear terms is an [`Atom`], a one-bit variable
//! standing for `Σ aᵢ·xᵢ + c ≤ 0` (or `< 0`). The formula over the atoms is
//! an ordinary bit-vector formula, so the SAT core solves it. [`check_sat`]
//! then asks the theory whether the atoms the model made true (and the ones
//! it made false) can hold together over the arithmetic variables:
//!
//! * if they cannot, the simplex names the few atoms that already conflict
//!   (the Farkas row, or two clashing bounds) and the clause that forbids
//!   exactly that combination is added; the SAT core is asked again;
//! * if they can but an `Int` variable is fractional, a split `x ≤ ⌊v⌋ ∨
//!   x ≥ ⌊v⌋+1` over two new atoms is added (branch and bound); a split on a
//!   new integer of the Omega step is guarded by the atoms of the equation
//!   that introduced it, `¬deps ∨ split` (see [`Branch`]);
//! * otherwise the formula is satisfiable, and the simplex assignment is the
//!   arithmetic part of the model.
//!
//! Every added clause is a theorem of linear arithmetic, so `Unsat` from the
//! SAT core is `Unsat`. `Sat` is returned only with an assignment that has
//! been substituted back into every atom, exactly. Anything else (a number
//! that does not fit 128-bit rationals, a search that does not finish within
//! the round budget) is `Unknown`, never a guess.
//!
//! The numbers are exact reduced fractions of two `i128`; an operation that
//! would overflow ends the query as `Unknown`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use crate::ast::{SymExpr, SymNodeId};
use crate::cnf::Lit;
use crate::{ModelLookup, SatResult, Solver};

/// An operation needed more than 128 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overflow;

type R<T> = Result<T, Overflow>;

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// A rational number, reduced, with a positive denominator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Q {
    num: i128,
    den: i128,
}

impl Default for Q {
    fn default() -> Self {
        Q::ZERO
    }
}

impl Q {
    pub const ZERO: Q = Q { num: 0, den: 1 };
    pub const ONE: Q = Q { num: 1, den: 1 };

    #[must_use]
    pub const fn int(n: i128) -> Q {
        Q { num: n, den: 1 }
    }

    /// `num / den`, reduced; `den` must be nonzero.
    pub fn new(num: i128, den: i128) -> R<Q> {
        if den == 0 {
            return Err(Overflow);
        }
        let (num, den) = if den < 0 {
            (
                num.checked_neg().ok_or(Overflow)?,
                den.checked_neg().ok_or(Overflow)?,
            )
        } else {
            (num, den)
        };
        let g = gcd(num.unsigned_abs(), den.unsigned_abs());
        let g = i128::try_from(g).map_err(|_| Overflow)?;
        Ok(Q {
            num: num / g,
            den: den / g,
        })
    }

    #[must_use]
    pub fn numerator(&self) -> i128 {
        self.num
    }

    #[must_use]
    pub fn denominator(&self) -> i128 {
        self.den
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.num == 0
    }

    #[must_use]
    pub fn is_negative(&self) -> bool {
        self.num < 0
    }

    #[must_use]
    pub fn is_integer(&self) -> bool {
        self.den == 1
    }

    pub fn neg(self) -> R<Q> {
        Ok(Q {
            num: self.num.checked_neg().ok_or(Overflow)?,
            den: self.den,
        })
    }

    pub fn add(self, other: Q) -> R<Q> {
        let g = gcd(self.den.unsigned_abs(), other.den.unsigned_abs()) as i128;
        let left = other.den / g;
        let right = self.den / g;
        let num = self
            .num
            .checked_mul(left)
            .and_then(|a| other.num.checked_mul(right).and_then(|b| a.checked_add(b)))
            .ok_or(Overflow)?;
        let den = self.den.checked_mul(left).ok_or(Overflow)?;
        Q::new(num, den)
    }

    pub fn sub(self, other: Q) -> R<Q> {
        self.add(other.neg()?)
    }

    pub fn mul(self, other: Q) -> R<Q> {
        if self.is_zero() || other.is_zero() {
            return Ok(Q::ZERO);
        }
        let g1 = gcd(self.num.unsigned_abs(), other.den.unsigned_abs()) as i128;
        let g2 = gcd(other.num.unsigned_abs(), self.den.unsigned_abs()) as i128;
        let num = (self.num / g1)
            .checked_mul(other.num / g2)
            .ok_or(Overflow)?;
        let den = (self.den / g2)
            .checked_mul(other.den / g1)
            .ok_or(Overflow)?;
        Q::new(num, den)
    }

    pub fn recip(self) -> R<Q> {
        Q::new(self.den, self.num)
    }

    pub fn div(self, other: Q) -> R<Q> {
        self.mul(other.recip()?)
    }

    /// The largest integer not above the value.
    #[must_use]
    pub fn floor(&self) -> i128 {
        self.num.div_euclid(self.den)
    }

    /// The smallest integer not below the value.
    #[must_use]
    pub fn ceil(&self) -> i128 {
        let floor = self.floor();
        if self.is_integer() {
            floor
        } else {
            floor + 1
        }
    }

    fn compare(self, other: Q) -> Ordering {
        // Compare integer parts, then the reciprocals of the fractions:
        // no product, so nothing overflows.
        let (fa, fb) = (self.floor(), other.floor());
        if fa != fb {
            return fa.cmp(&fb);
        }
        let ra = self.num.rem_euclid(self.den);
        let rb = other.num.rem_euclid(other.den);
        match (ra == 0, rb == 0) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => Q {
                num: self.den,
                den: ra,
            }
            .compare(Q {
                num: other.den,
                den: rb,
            })
            .reverse(),
        }
    }
}

impl PartialOrd for Q {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Q {
    fn cmp(&self, other: &Self) -> Ordering {
        self.compare(*other)
    }
}

impl std::fmt::Display for Q {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.den == 1 {
            write!(f, "{}", self.num)
        } else {
            write!(f, "{}/{}", self.num, self.den)
        }
    }
}

/// A linear polynomial `Σ cᵢ·xᵢ + constant` over arithmetic variables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Poly {
    pub terms: BTreeMap<u32, Q>,
    pub constant: Q,
}

impl Poly {
    #[must_use]
    pub fn constant(value: Q) -> Poly {
        Poly {
            terms: BTreeMap::new(),
            constant: value,
        }
    }

    #[must_use]
    pub fn var(index: u32) -> Poly {
        Poly {
            terms: BTreeMap::from([(index, Q::ONE)]),
            constant: Q::ZERO,
        }
    }

    #[must_use]
    pub fn is_constant(&self) -> bool {
        self.terms.is_empty()
    }

    pub fn add(&self, other: &Poly) -> R<Poly> {
        let mut out = self.clone();
        for (&var, &coeff) in &other.terms {
            let sum = out.terms.get(&var).copied().unwrap_or(Q::ZERO).add(coeff)?;
            if sum.is_zero() {
                out.terms.remove(&var);
            } else {
                out.terms.insert(var, sum);
            }
        }
        out.constant = out.constant.add(other.constant)?;
        Ok(out)
    }

    pub fn scale(&self, k: Q) -> R<Poly> {
        if k.is_zero() {
            return Ok(Poly::default());
        }
        let mut terms = BTreeMap::new();
        for (&var, &coeff) in &self.terms {
            terms.insert(var, coeff.mul(k)?);
        }
        Ok(Poly {
            terms,
            constant: self.constant.mul(k)?,
        })
    }

    pub fn sub(&self, other: &Poly) -> R<Poly> {
        self.add(&other.scale(Q::int(-1))?)
    }

    /// The value at an assignment (a missing variable is zero).
    pub fn eval(&self, values: &[Q]) -> R<Q> {
        let mut sum = self.constant;
        for (&var, &coeff) in &self.terms {
            let value = values.get(var as usize).copied().unwrap_or(Q::ZERO);
            sum = sum.add(coeff.mul(value)?)?;
        }
        Ok(sum)
    }
}

/// An arithmetic variable: a declared constant or one the reader introduced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArithVar {
    pub name: String,
    pub int: bool,
}

/// A one-bit variable standing for `Σ coeff·var + constant ≤ 0` (`< 0` when
/// `strict`).
#[derive(Debug, Clone)]
pub struct Atom {
    pub var: SymExpr,
    pub terms: Vec<(u32, Q)>,
    pub constant: Q,
    pub strict: bool,
    /// Every variable is an `Int` and every coefficient and the constant an
    /// integer, so the negation `Σ + c ≥ 1` is as strong as integers allow.
    /// An integral atom is never strict (`< 0` is `≤ -1`).
    pub integral: bool,
}

/// A comparison `poly ≤ 0` (`< 0`) after the arithmetic is done.
#[derive(Debug, Clone)]
pub enum Comparison {
    /// No variable is left: the comparison is this truth value.
    Constant(bool),
    Atom {
        terms: Vec<(u32, Q)>,
        constant: Q,
        strict: bool,
        integral: bool,
    },
}

fn lcm_denominators(poly: &Poly) -> R<i128> {
    let mut lcm: i128 = 1;
    for coeff in poly.terms.values().chain(std::iter::once(&poly.constant)) {
        let d = coeff.denominator();
        let g = gcd(lcm.unsigned_abs(), d.unsigned_abs()) as i128;
        lcm = (lcm / g).checked_mul(d).ok_or(Overflow)?;
    }
    Ok(lcm)
}

/// `poly ≤ 0` (or `< 0`) as an atom's content: over integers it is scaled to
/// coprime integer coefficients and the constant rounded (`2x + 2y ≤ 1` is
/// `x + y ≤ 0`).
pub fn comparison(poly: &Poly, strict: bool, is_int: &dyn Fn(u32) -> bool) -> R<Comparison> {
    if poly.is_constant() {
        let c = poly.constant;
        return Ok(Comparison::Constant(if strict {
            c.is_negative()
        } else {
            c.is_negative() || c.is_zero()
        }));
    }
    if poly.terms.keys().all(|&v| is_int(v)) {
        let lcm = lcm_denominators(poly)?;
        let scaled = poly.scale(Q::int(lcm))?;
        let mut g: u128 = 0;
        for coeff in scaled.terms.values() {
            g = gcd(g, coeff.numerator().unsigned_abs());
        }
        let g = i128::try_from(g).map_err(|_| Overflow)?;
        let reduced = scaled.scale(Q::new(1, g)?)?;
        // Σ ≤ B with B = -constant; integers: Σ ≤ ⌊B⌋ (or ⌈B⌉-1 when strict).
        let bound = reduced.constant.neg()?;
        let limit = if strict {
            bound.ceil().checked_sub(1).ok_or(Overflow)?
        } else {
            bound.floor()
        };
        return Ok(Comparison::Atom {
            terms: reduced.terms.into_iter().collect(),
            constant: Q::int(limit.checked_neg().ok_or(Overflow)?),
            strict: false,
            integral: true,
        });
    }
    Ok(Comparison::Atom {
        terms: poly.terms.iter().map(|(&v, &c)| (v, c)).collect(),
        constant: poly.constant,
        strict,
        integral: false,
    })
}

/// The arithmetic part of a script: its variables and the atoms over them.
#[derive(Debug, Clone, Default)]
pub struct ArithProblem {
    pub vars: Vec<ArithVar>,
    pub atoms: Vec<Atom>,
}

impl ArithProblem {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.vars.is_empty() && self.atoms.is_empty()
    }
}

/// A value of each arithmetic variable, by index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArithModel {
    pub values: Vec<Q>,
}

/// The verdict of [`check_sat`].
#[derive(Debug, Clone)]
pub struct ArithOutcome {
    pub result: SatResult,
    /// The arithmetic assignment, with `Sat` and a non-empty problem.
    pub model: Option<ArithModel>,
    /// Why the answer is `Unknown`, when the arithmetic is the reason.
    pub reason: Option<String>,
}

/// The most SAT rounds one query may spend on theory lemmas and splits.
pub const MAX_ROUNDS: usize = 4000;
/// The most variables one equation system may introduce while its integer
/// solutions are parametrised.
const MAX_OMEGA_STEPS: usize = 200;
/// The largest coefficient a cut may have, numerator or denominator.
const MAX_CUT_NUMBER: i128 = 1_000_000;
/// The most pivots one simplex call may make.
const MAX_PIVOTS: usize = 200_000;
/// Rounds of interval bound propagation inside the arithmetic hook.
const MAX_BOUND_ROUNDS: usize = 64;

/// A bound with the strict part kept symbolic: `c + d·δ` for an infinitesimal
/// `δ > 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Dq {
    c: Q,
    d: Q,
}

impl Dq {
    const ZERO: Dq = Dq {
        c: Q::ZERO,
        d: Q::ZERO,
    };

    fn add(self, other: Dq) -> R<Dq> {
        Ok(Dq {
            c: self.c.add(other.c)?,
            d: self.d.add(other.d)?,
        })
    }

    fn sub(self, other: Dq) -> R<Dq> {
        Ok(Dq {
            c: self.c.sub(other.c)?,
            d: self.d.sub(other.d)?,
        })
    }

    fn scale(self, k: Q) -> R<Dq> {
        Ok(Dq {
            c: self.c.mul(k)?,
            d: self.d.mul(k)?,
        })
    }
}

impl PartialOrd for Dq {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Dq {
    fn cmp(&self, other: &Self) -> Ordering {
        self.c.cmp(&other.c).then(self.d.cmp(&other.d))
    }
}

/// Which atom, and whether it was true, made a bound.
type Reason = (usize, bool);

#[derive(Debug, Clone, Copy)]
struct Bound {
    value: Dq,
    /// The constraint (by index) that made the bound.
    reason: usize,
}

/// `Σ terms + constant ≤ 0` (`< 0`); `reason` is its index among the
/// constraints it is solved with.
#[derive(Debug, Clone)]
struct Constraint {
    terms: Vec<(u32, Q)>,
    constant: Q,
    strict: bool,
    reason: usize,
}

/// The constraint an atom stands for when it is `truth`; `id` is the
/// constraint's index in the list it joins.
fn constraint(atom: &Atom, id: usize, truth: bool) -> R<Constraint> {
    if truth {
        return Ok(Constraint {
            terms: atom.terms.clone(),
            constant: atom.constant,
            strict: atom.strict,
            reason: id,
        });
    }
    let mut terms = Vec::with_capacity(atom.terms.len());
    for &(var, coeff) in &atom.terms {
        terms.push((var, coeff.neg()?));
    }
    // ¬(p + c ≤ 0) is -p - c < 0; ¬(p + c < 0) is -p - c ≤ 0. Over integers
    // ¬(p + c ≤ 0) is the stronger -p - c + 1 ≤ 0.
    let (constant, strict) = if atom.integral {
        (atom.constant.neg()?.add(Q::ONE)?, false)
    } else {
        (atom.constant.neg()?, !atom.strict)
    };
    Ok(Constraint {
        terms,
        constant,
        strict,
        reason: id,
    })
}

/// `poly ≤ 0` holds at every integer point where the atoms (and truth values)
/// in `reasons` hold.
struct Cut {
    poly: Poly,
    reasons: Vec<Reason>,
}

#[allow(clippy::large_enum_variant)]
enum Theory {
    /// The relaxation is satisfiable: a value per variable, and, if some
    /// integer is not integral, a [`Branch`] on it.
    Sat {
        values: Vec<Q>,
        branch: Option<Branch>,
        /// A Gomory cut the point violates, when one was asked for.
        cut: Option<Cut>,
    },
    /// These atoms (with these truth values) cannot all hold.
    Conflict(Vec<Reason>),
}

/// A linear form over the declared variables that must be an integer, and
/// the fractional value it has at the relaxation's point.
///
/// A declared `Int` variable is an integer in every model, so the split on it
/// is a theorem. A new integer of the Omega test is an integer only where the
/// equation that introduced it holds: its form has fractional coefficients
/// (`σ = (… - x) / m`), and elsewhere it takes fractional values. `deps` are
/// the atoms (with their truth values) that equation follows from; the split
/// is a theorem only under them. Empty for a declared variable.
struct Branch {
    form: Poly,
    value: Q,
    deps: Vec<Reason>,
}

/// The answer of the simplex on constraints: a point, or the constraints
/// (by index) that clash.
enum Relaxed {
    Sat(Vec<Q>),
    Conflict(Vec<usize>),
}

struct Simplex {
    value: Vec<Dq>,
    lower: Vec<Option<Bound>>,
    upper: Vec<Option<Bound>>,
    /// `Some(row)` for a basic variable: `x = Σ row[j]·xⱼ` over nonbasic `j`.
    rows: Vec<Option<BTreeMap<usize, Q>>>,
}

impl Simplex {
    fn new(columns: usize) -> Self {
        Simplex {
            value: vec![Dq::ZERO; columns],
            lower: vec![None; columns],
            upper: vec![None; columns],
            rows: vec![None; columns],
        }
    }

    fn add_row(&mut self, row: BTreeMap<usize, Q>) -> R<usize> {
        let var = self.value.len();
        // The row's variables may already have moved to their bounds.
        let mut value = Dq::ZERO;
        for (&x, &a) in &row {
            value = value.add(self.value[x].scale(a)?)?;
        }
        self.value.push(value);
        self.lower.push(None);
        self.upper.push(None);
        self.rows.push(Some(row));
        Ok(var)
    }

    /// Move a nonbasic variable to `v`, keeping every row true.
    fn update(&mut self, x: usize, v: Dq) -> R<()> {
        let delta = v.sub(self.value[x])?;
        for i in 0..self.rows.len() {
            if let Some(a) = self.rows[i].as_ref().and_then(|row| row.get(&x)).copied() {
                self.value[i] = self.value[i].add(delta.scale(a)?)?;
            }
        }
        self.value[x] = v;
        Ok(())
    }

    fn assert_upper(&mut self, x: usize, v: Dq, reason: usize) -> R<Option<Vec<usize>>> {
        if self.upper[x].is_some_and(|u| v >= u.value) {
            return Ok(None);
        }
        if let Some(l) = self.lower[x] {
            if v < l.value {
                return Ok(Some(vec![l.reason, reason]));
            }
        }
        self.upper[x] = Some(Bound { value: v, reason });
        if self.rows[x].is_none() && self.value[x] > v {
            self.update(x, v)?;
        }
        Ok(None)
    }

    fn assert_lower(&mut self, x: usize, v: Dq, reason: usize) -> R<Option<Vec<usize>>> {
        if self.lower[x].is_some_and(|l| v <= l.value) {
            return Ok(None);
        }
        if let Some(u) = self.upper[x] {
            if v > u.value {
                return Ok(Some(vec![u.reason, reason]));
            }
        }
        self.lower[x] = Some(Bound { value: v, reason });
        if self.rows[x].is_none() && self.value[x] < v {
            self.update(x, v)?;
        }
        Ok(None)
    }

    fn pivot_and_update(&mut self, xi: usize, xj: usize, v: Dq) -> R<()> {
        let row = self.rows[xi].take().expect("a basic variable");
        let a = row[&xj];
        let theta = v.sub(self.value[xi])?.scale(a.recip()?)?;
        self.value[xi] = v;
        self.value[xj] = self.value[xj].add(theta)?;
        for k in 0..self.rows.len() {
            if let Some(b) = self.rows[k].as_ref().and_then(|r| r.get(&xj)).copied() {
                self.value[k] = self.value[k].add(theta.scale(b)?)?;
            }
        }
        // xi = a·xj + Σ cₖ·xₖ  ⇒  xj = xi/a - Σ (cₖ/a)·xₖ
        let inverse = a.recip()?;
        let mut new_row = BTreeMap::new();
        new_row.insert(xi, inverse);
        for (&k, &c) in &row {
            if k != xj {
                new_row.insert(k, c.mul(inverse)?.neg()?);
            }
        }
        for k in 0..self.rows.len() {
            let Some(r) = self.rows[k].as_mut() else {
                continue;
            };
            let Some(b) = r.remove(&xj) else { continue };
            for (&col, &coeff) in &new_row {
                let sum = r.get(&col).copied().unwrap_or(Q::ZERO).add(b.mul(coeff)?)?;
                if sum.is_zero() {
                    r.remove(&col);
                } else {
                    r.insert(col, sum);
                }
            }
        }
        self.rows[xj] = Some(new_row);
        Ok(())
    }

    /// Repair the basic variables until every bound holds (Bland's rule), or
    /// name the bounds that cannot.
    fn check(&mut self) -> R<Option<Vec<usize>>> {
        for _ in 0..MAX_PIVOTS {
            let violated = (0..self.rows.len()).find(|&i| {
                self.rows[i].is_some()
                    && (self.lower[i].is_some_and(|l| self.value[i] < l.value)
                        || self.upper[i].is_some_and(|u| self.value[i] > u.value))
            });
            let Some(xi) = violated else {
                return Ok(None);
            };
            let below = self.lower[xi].is_some_and(|l| self.value[xi] < l.value);
            let target = if below {
                self.lower[xi].expect("violated").value
            } else {
                self.upper[xi].expect("violated").value
            };
            let row = self.rows[xi].as_ref().expect("basic");
            let candidate = row.iter().find(|&(&j, &a)| {
                let positive = !a.is_negative();
                // Raising xi needs a positive coefficient to move up (or a
                // negative one to move down); lowering needs the opposite.
                let up = positive == below;
                if up {
                    self.upper[j].is_none_or(|u| self.value[j] < u.value)
                } else {
                    self.lower[j].is_none_or(|l| self.value[j] > l.value)
                }
            });
            let candidate = candidate.map(|(&j, _)| j);
            let Some(xj) = candidate else {
                let mut reasons = Vec::new();
                reasons.push(if below {
                    self.lower[xi].expect("violated").reason
                } else {
                    self.upper[xi].expect("violated").reason
                });
                for (&j, &a) in row {
                    let positive = !a.is_negative();
                    let bound = if positive == below {
                        self.upper[j]
                    } else {
                        self.lower[j]
                    };
                    reasons.push(bound.expect("a blocked variable is at a bound").reason);
                }
                reasons.sort_unstable();
                reasons.dedup();
                return Ok(Some(reasons));
            };
            self.pivot_and_update(xi, xj, target)?;
        }
        Err(Overflow)
    }

    /// The largest `δ ≤ 1` for which every bound holds with `δ` substituted.
    fn delta(&self) -> R<Q> {
        let mut delta = Q::ONE;
        for x in 0..self.value.len() {
            let v = self.value[x];
            if let Some(l) = self.lower[x] {
                // l.c + δ·l.d ≤ v.c + δ·v.d
                if l.value.c < v.c && l.value.d > v.d {
                    let limit = v.c.sub(l.value.c)?.div(l.value.d.sub(v.d)?)?;
                    delta = delta.min(limit);
                }
            }
            if let Some(u) = self.upper[x] {
                if v.c < u.value.c && v.d > u.value.d {
                    let limit = u.value.c.sub(v.c)?.div(v.d.sub(u.value.d)?)?;
                    delta = delta.min(limit);
                }
            }
        }
        Ok(delta)
    }
}

/// Is the conjunction of the constraints satisfiable over the reals?
#[cfg(test)]
fn solve_relaxation(variables: usize, constraints: &[Constraint]) -> R<Relaxed> {
    Ok(relax(variables, constraints, None)?.0)
}

/// An inequality `poly ≤ 0` that every integer point satisfying the
/// constraints (by index) satisfies, and the point at hand does not.
struct RawCut {
    poly: Poly,
    reasons: Vec<usize>,
}

/// [`solve_relaxation`], and, when `integers` says which variables are
/// integers, a Gomory cut that the point found violates.
fn relax(
    variables: usize,
    constraints: &[Constraint],
    integers: Option<&dyn Fn(u32) -> bool>,
) -> R<(Relaxed, Option<RawCut>)> {
    let mut simplex = Simplex::new(variables);
    let mut slacks: BTreeMap<Vec<(u32, Q)>, usize> = BTreeMap::new();
    for c in constraints {
        let Some(&(_, lead)) = c.terms.first() else {
            continue;
        };
        // Scale so the first coefficient is ±1, then orient it to +1.
        let k = Q::ONE.div(if lead.is_negative() {
            lead.neg()?
        } else {
            lead
        })?;
        let mut key = Vec::with_capacity(c.terms.len());
        for &(var, coeff) in &c.terms {
            let scaled = coeff.mul(k)?;
            key.push((
                var,
                if lead.is_negative() {
                    scaled.neg()?
                } else {
                    scaled
                },
            ));
        }
        let bound = c.constant.neg()?.mul(k)?;
        // Original: Σ ≤ -constant, i.e. scaled ≤ -constant·k. With a negative
        // lead the oriented sum is bounded below by constant·k.
        let (is_upper, value) = if lead.is_negative() {
            (false, bound.neg()?)
        } else {
            (true, bound)
        };
        let x = if key.len() == 1 {
            key[0].0 as usize
        } else if let Some(&slack) = slacks.get(&key) {
            slack
        } else {
            let row: BTreeMap<usize, Q> = key.iter().map(|&(v, q)| (v as usize, q)).collect();
            let slack = simplex.add_row(row)?;
            slacks.insert(key, slack);
            slack
        };
        let result = if is_upper {
            let d = if c.strict { Q::int(-1) } else { Q::ZERO };
            simplex.assert_upper(x, Dq { c: value, d }, c.reason)?
        } else {
            let d = if c.strict { Q::ONE } else { Q::ZERO };
            simplex.assert_lower(x, Dq { c: value, d }, c.reason)?
        };
        if let Some(mut reasons) = result {
            reasons.sort_unstable();
            reasons.dedup();
            return Ok((Relaxed::Conflict(reasons), None));
        }
    }
    if let Some(reasons) = simplex.check()? {
        return Ok((Relaxed::Conflict(reasons), None));
    }
    if integers.is_some() {
        // A vertex, for the cut; if that fails the point found stands.
        let mut vertex = Simplex {
            value: simplex.value.clone(),
            lower: simplex.lower.clone(),
            upper: simplex.upper.clone(),
            rows: simplex.rows.clone(),
        };
        if anchor_free_variables(&mut vertex, variables).is_ok() {
            simplex = vertex;
        }
    }
    let delta = simplex.delta()?;
    let mut values = Vec::with_capacity(variables);
    for x in 0..variables {
        let v = simplex.value[x];
        values.push(v.c.add(v.d.mul(delta)?)?);
    }
    let cut = match integers {
        Some(integers) => {
            // A cut that overflows is no cut: the caller branches instead.
            gomory_cut(&simplex, variables, integers, &slacks).unwrap_or(None)
        }
        None => None,
    };
    Ok((Relaxed::Sat(values), cut))
}

/// Move the point to a vertex: bring each variable with no bound into the
/// basis, in exchange for a row that has one, which that row's variable then
/// sits at; then repair the other rows. Afterwards every nonbasic variable
/// sits at a bound, where it can.
fn anchor_free_variables(simplex: &mut Simplex, variables: usize) -> R<()> {
    for _ in 0..4 * variables + 4 {
        let free = (0..variables).find(|&x| {
            simplex.rows[x].is_none()
                && simplex.lower[x].is_none()
                && simplex.upper[x].is_none()
                && simplex
                    .rows
                    .iter()
                    .flatten()
                    .any(|row| row.get(&x).is_some())
        });
        let Some(free) = free else {
            return Ok(());
        };
        let leaving = (0..simplex.rows.len()).find(|&basic| {
            simplex.rows[basic]
                .as_ref()
                .is_some_and(|row| row.contains_key(&free))
                && (simplex.lower[basic].is_some() || simplex.upper[basic].is_some())
        });
        let Some(leaving) = leaving else {
            return Ok(());
        };
        let target = simplex.lower[leaving]
            .or(simplex.upper[leaving])
            .expect("a bound")
            .value;
        simplex.pivot_and_update(leaving, free, target)?;
        if simplex.check()?.is_some() {
            // Cannot happen -- the point was feasible -- but a cut is
            // optional.
            return Err(Overflow);
        }
    }
    Ok(())
}

/// A Gomory mixed-integer cut from a row of the final tableau.
///
/// A basic integer variable `x` with a fractional value is `β + Σ ā·t` over
/// the nonbasic variables, each of which sits at a bound and so is that bound
/// plus (or minus) a non-negative `t`. When every nonbasic variable in the
/// row is an integer -- a variable of the problem, or a row of integer
/// variables, scaled to be integral -- and its bound an integer, the `t` are
/// non-negative integers and `Σ gⱼ·tⱼ ≥ 1` holds at every integer point, where
/// `gⱼ` come from the fractional parts of the row. The point at hand has every
/// `t` zero, so it violates the cut. The bounds the row used are its reasons.
fn gomory_cut(
    simplex: &Simplex,
    variables: usize,
    integers: &dyn Fn(u32) -> bool,
    slacks: &BTreeMap<Vec<(u32, Q)>, usize>,
) -> R<Option<RawCut>> {
    let keys: BTreeMap<usize, &Vec<(u32, Q)>> = slacks.iter().map(|(k, &v)| (v, k)).collect();
    let mut best: Option<(Q, RawCut)> = None;
    'rows: for basic in 0..variables {
        let Some(row) = simplex.rows[basic].as_ref() else {
            continue;
        };
        let value = simplex.value[basic];
        if !integers(basic as u32) || !value.d.is_zero() || value.c.is_integer() {
            continue;
        }
        let f0 = value.c.sub(Q::int(value.c.floor()))?;
        let mut poly = Poly::constant(Q::ONE);
        let mut reasons = Vec::new();
        for (&j, &a) in row {
            // x_j (scaled to an integer) and its scale.
            let (form, scale): (Poly, i128) = if j < variables {
                if !integers(j as u32) {
                    continue 'rows;
                }
                (Poly::var(j as u32), 1)
            } else {
                let Some(key) = keys.get(&j) else {
                    continue 'rows;
                };
                if key.iter().any(|&(v, _)| !integers(v)) {
                    continue 'rows;
                }
                let mut lcm: i128 = 1;
                for &(_, q) in key.iter() {
                    let d = q.denominator();
                    let g = gcd(lcm.unsigned_abs(), d.unsigned_abs()) as i128;
                    lcm = (lcm / g).checked_mul(d).ok_or(Overflow)?;
                }
                let form = Poly {
                    terms: key.iter().map(|&(v, q)| (v, q)).collect(),
                    constant: Q::ZERO,
                };
                (form.scale(Q::int(lcm))?, lcm)
            };
            let at = simplex.value[j];
            if !at.d.is_zero() {
                continue 'rows;
            }
            let lower = simplex.lower[j].filter(|b| b.value == at);
            let upper = simplex.upper[j].filter(|b| b.value == at);
            // t = x - l at a lower bound, u - x at an upper one.
            let (bound, from_below) = match (lower, upper) {
                (Some(b), _) => (b, true),
                (None, Some(b)) => (b, false),
                (None, None) => continue 'rows,
            };
            let scaled_bound = bound.value.c.mul(Q::int(scale))?;
            if !bound.value.d.is_zero() || !scaled_bound.is_integer() {
                continue 'rows;
            }
            // x_b = … + a·x_j = … + (a/scale)·x_j'.
            let coefficient = a.div(Q::int(scale))?;
            // x_b + α·t = β, with α = -ā and ā = ±coefficient.
            let alpha = if from_below {
                coefficient.neg()?
            } else {
                coefficient
            };
            let fraction = alpha.sub(Q::int(alpha.floor()))?;
            if fraction.is_zero() {
                reasons.push(bound.reason);
                continue;
            }
            let g = if fraction <= f0 {
                fraction.div(f0)?
            } else {
                Q::ONE.sub(fraction)?.div(Q::ONE.sub(f0)?)?
            };
            // t as a form over the variables: x' - l' or u' - x'.
            let t = if from_below {
                form.add(&Poly::constant(scaled_bound.neg()?))?
            } else {
                form.scale(Q::int(-1))?.add(&Poly::constant(scaled_bound))?
            };
            // 1 - Σ g·t ≤ 0
            poly = poly.add(&t.scale(g.neg()?)?)?;
            reasons.push(bound.reason);
        }
        if poly.is_constant() {
            continue;
        }
        reasons.sort_unstable();
        reasons.dedup();
        let closeness = f0.sub(Q::new(1, 2)?)?;
        let closeness = if closeness.is_negative() {
            closeness.neg()?
        } else {
            closeness
        };
        if best.as_ref().is_none_or(|(c, _)| closeness < *c) {
            best = Some((closeness, RawCut { poly, reasons }));
        }
    }
    Ok(best.map(|(_, cut)| cut))
}

/// `a - m·⌊a/m + 1/2⌋`: the residue of `a` modulo `m` nearest to zero.
fn mod_hat(a: i128, m: i128) -> R<i128> {
    let twice = a
        .checked_mul(2)
        .and_then(|t| t.checked_add(m))
        .ok_or(Overflow)?;
    let quotient = twice.div_euclid(m.checked_mul(2).ok_or(Overflow)?);
    a.checked_sub(m.checked_mul(quotient).ok_or(Overflow)?)
        .ok_or(Overflow)
}

fn merge_reasons(into: &mut Vec<Reason>, from: &[Reason]) {
    into.extend_from_slice(from);
    into.sort_unstable();
    into.dedup();
}

fn poly_of(c: &Constraint) -> Poly {
    Poly {
        terms: c.terms.iter().copied().collect(),
        constant: c.constant,
    }
}

/// `target` with `var` replaced by `def`.
fn substitute(target: &Poly, var: u32, def: &Poly) -> R<Poly> {
    let Some(&coeff) = target.terms.get(&var) else {
        return Ok(target.clone());
    };
    let mut rest = target.clone();
    rest.terms.remove(&var);
    rest.add(&def.scale(coeff)?)
}

/// An equation `poly = 0` and the atoms it follows from.
struct Equation {
    poly: Poly,
    deps: Vec<Reason>,
}

/// An inequality `poly ≤ 0` (`< 0`) and the atoms it follows from.
struct Inequality {
    poly: Poly,
    strict: bool,
    deps: Vec<Reason>,
}

/// Decide the constraints over the reals after the equalities among them are
/// solved away, and strengthened over the integers.
///
/// `origins[i]` is the atom (and truth value) constraint `i` came from.
/// An equality is a pair of bounds `p ≤ b`, `p ≥ b` on one polynomial. One
/// that has a `Real` variable, or an `Int` variable with coefficient ±1 in
/// an equation over integers, defines that variable; the definition is
/// substituted everywhere and the inequalities are tightened again (so
/// `x < y < x + 1` with `y = n` reads as `x < n < x + 1` over integers).
/// An equation over integers whose coefficients have a common divisor that
/// does not divide the constant has no integer solution at all (`4p - 6q =
/// -1`): a conflict. The atoms each step used travel with every result, so a
/// conflict names exactly the atoms it needs.
fn solve_theory(
    vars: &[ArithVar],
    constraints: &[Constraint],
    origins: &[Reason],
    cuts: bool,
) -> R<Theory> {
    // Variables past `vars` are the integers an equation's solution
    // introduces (see the elimination below); every one is an integer.
    let original = vars.len();
    let is_int = |v: u32| vars.get(v as usize).is_none_or(|x| x.int);
    // 1. Find the equalities: a polynomial bounded above and below by the
    //    same value, both bounds non-strict.
    struct Bounds {
        lower: Option<(Q, usize)>,
        upper: Option<(Q, usize)>,
    }
    let mut keyed: BTreeMap<Vec<(u32, Q)>, Bounds> = BTreeMap::new();
    for (i, c) in constraints.iter().enumerate() {
        let Some(&(_, lead)) = c.terms.first() else {
            continue;
        };
        if c.strict {
            continue;
        }
        let k = Q::ONE.div(if lead.is_negative() {
            lead.neg()?
        } else {
            lead
        })?;
        let mut key = Vec::with_capacity(c.terms.len());
        for &(var, coeff) in &c.terms {
            let scaled = coeff.mul(k)?;
            key.push((
                var,
                if lead.is_negative() {
                    scaled.neg()?
                } else {
                    scaled
                },
            ));
        }
        let bound = c.constant.neg()?.mul(k)?;
        let entry = keyed.entry(key).or_insert(Bounds {
            lower: None,
            upper: None,
        });
        if lead.is_negative() {
            let value = bound.neg()?;
            if entry.lower.is_none_or(|(v, _)| value > v) {
                entry.lower = Some((value, i));
            }
        } else if entry.upper.is_none_or(|(v, _)| bound < v) {
            entry.upper = Some((bound, i));
        }
    }
    let mut equations = Vec::new();
    let mut in_equation = vec![false; constraints.len()];
    for (key, bounds) in &keyed {
        if let (Some((lo, i)), Some((up, j))) = (bounds.lower, bounds.upper) {
            if lo == up {
                in_equation[i] = true;
                in_equation[j] = true;
                // The weaker duplicates stay inequalities and become trivial.
                equations.push(Equation {
                    poly: Poly {
                        terms: key.iter().copied().collect(),
                        constant: up.neg()?,
                    },
                    deps: {
                        let mut deps = vec![origins[i], origins[j]];
                        deps.sort_unstable();
                        deps.dedup();
                        deps
                    },
                });
            }
        }
    }
    if equations.is_empty() {
        let integers = |v: u32| is_int(v);
        let (relaxed, cut) = relax(original, constraints, cuts.then_some(&integers))?;
        return match relaxed {
            Relaxed::Sat(values) => {
                let branch = vars
                    .iter()
                    .zip(&values)
                    .position(|(var, value)| var.int && !value.is_integer())
                    .map(|var| Branch {
                        form: Poly::var(var as u32),
                        value: values[var],
                        deps: Vec::new(),
                    });
                let cut = cut.map(|cut| Cut {
                    poly: cut.poly,
                    reasons: cut.reasons.iter().map(|&i| origins[i]).collect(),
                });
                Ok(Theory::Sat {
                    values,
                    branch,
                    cut,
                })
            }
            Relaxed::Conflict(ids) => Ok(Theory::Conflict(
                ids.into_iter().map(|i| origins[i]).collect(),
            )),
        };
    }
    // 2. Solve the equalities away.
    let mut inequalities: Vec<Inequality> = constraints
        .iter()
        .enumerate()
        .filter(|(i, _)| !in_equation[*i])
        .map(|(i, c)| Inequality {
            poly: poly_of(c),
            strict: c.strict,
            deps: vec![origins[i]],
        })
        .collect();
    let mut definitions: Vec<(u32, Poly)> = Vec::new();
    let mut residual: Vec<Equation> = Vec::new();
    let mut pending = equations;
    let mut fresh = 0usize;
    // Each new integer, as a linear form over the declared variables, and
    // the atoms under which it is an integer (see [`Branch`]).
    let mut fresh_forms: Vec<Poly> = Vec::new();
    let mut fresh_deps: Vec<Vec<Reason>> = Vec::new();
    while let Some(mut equation) = pending.pop() {
        if equation.poly.is_constant() {
            if !equation.poly.constant.is_zero() {
                return Ok(Theory::Conflict(equation.deps));
            }
            continue;
        }
        if equation.poly.terms.keys().all(|&v| is_int(v)) {
            // Integer coefficients with no common divisor; the constant must
            // be divisible by it.
            let lcm = lcm_denominators(&equation.poly)?;
            let scaled = equation.poly.scale(Q::int(lcm))?;
            let mut g: u128 = 0;
            for coeff in scaled.terms.values() {
                g = gcd(g, coeff.numerator().unsigned_abs());
            }
            let g = i128::try_from(g).map_err(|_| Overflow)?;
            let constant = scaled.constant;
            if !constant.div(Q::int(g))?.is_integer() {
                return Ok(Theory::Conflict(equation.deps));
            }
            equation.poly = scaled.scale(Q::new(1, g)?)?;
        }
        let pivot = equation
            .poly
            .terms
            .keys()
            .copied()
            .find(|&v| !is_int(v))
            .or_else(|| {
                let all_int = equation.poly.terms.keys().all(|&v| is_int(v));
                all_int
                    .then(|| {
                        equation
                            .poly
                            .terms
                            .iter()
                            .find(|(_, c)| c.numerator().unsigned_abs() == 1 && c.is_integer())
                            .map(|(&v, _)| v)
                    })
                    .flatten()
            });
        let (var, definition, rewrite) = match pivot {
            Some(var) => {
                let coeff = equation.poly.terms[&var];
                let mut rest = equation.poly.clone();
                rest.terms.remove(&var);
                // coeff·var + rest = 0
                (var, rest.scale(coeff.recip()?.neg()?)?, false)
            }
            None => {
                // Integers with no coefficient ±1 (and, after the division
                // above, no common divisor): the Omega test's step. With
                // `a` the smallest coefficient in magnitude and `m = a + 1`,
                // `Σ (aᵢ mod̂ m)·xᵢ + (c mod̂ m)` is a multiple `m·σ` of `m`
                // wherever the equation holds, and the coefficient of `x`
                // in it is -1: so `x` is defined by the others and a new
                // integer `σ`, and the equation, rewritten, has smaller
                // coefficients.
                if fresh >= MAX_OMEGA_STEPS || equation.poly.terms.is_empty() {
                    residual.push(equation);
                    continue;
                }
                let (&var, &smallest) = equation
                    .poly
                    .terms
                    .iter()
                    .min_by_key(|(_, c)| c.numerator().unsigned_abs())
                    .expect("a non-constant equation has a term");
                if smallest.is_negative() {
                    equation.poly = equation.poly.scale(Q::int(-1))?;
                }
                let a = equation.poly.terms[&var].numerator();
                let m = a.checked_add(1).ok_or(Overflow)?;
                let sigma = (original + fresh) as u32;
                fresh += 1;
                let mut definition = Poly {
                    terms: BTreeMap::new(),
                    constant: Q::int(mod_hat(equation.poly.constant.numerator(), m)?),
                };
                for (&other, coeff) in &equation.poly.terms {
                    if other != var {
                        let reduced = mod_hat(coeff.numerator(), m)?;
                        if reduced != 0 {
                            definition.terms.insert(other, Q::int(reduced));
                        }
                    }
                }
                // σ = (Σ … - x) / m, over the declared variables.
                let mut form = definition.clone();
                form.terms.insert(var, Q::int(-1));
                let mut form = form.scale(Q::new(1, m)?)?;
                // σ is an integer where this equation holds, and the earlier
                // new integers its form is written over are integers where
                // theirs do.
                let mut deps = equation.deps.clone();
                for (j, earlier) in fresh_forms.iter().enumerate() {
                    let earlier_var = (original + j) as u32;
                    if form.terms.contains_key(&earlier_var) {
                        merge_reasons(&mut deps, &fresh_deps[j]);
                    }
                    form = substitute(&form, earlier_var, earlier)?;
                }
                fresh_forms.push(form);
                fresh_deps.push(deps);
                definition
                    .terms
                    .insert(sigma, Q::int(m.checked_neg().ok_or(Overflow)?));
                (var, definition, true)
            }
        };
        for other in &mut pending {
            if other.poly.terms.contains_key(&var) {
                other.poly = substitute(&other.poly, var, &definition)?;
                merge_reasons(&mut other.deps, &equation.deps);
            }
        }
        for other in &mut residual {
            if other.poly.terms.contains_key(&var) {
                other.poly = substitute(&other.poly, var, &definition)?;
                merge_reasons(&mut other.deps, &equation.deps);
            }
        }
        for other in &mut inequalities {
            if other.poly.terms.contains_key(&var) {
                other.poly = substitute(&other.poly, var, &definition)?;
                merge_reasons(&mut other.deps, &equation.deps);
            }
        }
        if rewrite {
            // The equation itself, over the new variable.
            pending.push(Equation {
                poly: substitute(&equation.poly, var, &definition)?,
                deps: equation.deps.clone(),
            });
        }
        definitions.push((var, definition));
        // A residual equation may have become solvable.
        pending.append(&mut residual);
    }
    // 3. Tighten what is left, and solve it.
    let mut reduced = Vec::new();
    let mut reduced_deps: Vec<Vec<Reason>> = Vec::new();
    let mut push = |poly: &Poly, strict: bool, deps: &[Reason]| -> R<Option<Vec<Reason>>> {
        match comparison(poly, strict, &is_int)? {
            Comparison::Constant(true) => {}
            Comparison::Constant(false) => return Ok(Some(deps.to_vec())),
            Comparison::Atom {
                terms,
                constant,
                strict,
                ..
            } => {
                reduced.push(Constraint {
                    terms,
                    constant,
                    strict,
                    reason: reduced_deps.len(),
                });
                reduced_deps.push(deps.to_vec());
            }
        }
        Ok(None)
    };
    for inequality in &inequalities {
        if let Some(conflict) = push(&inequality.poly, inequality.strict, &inequality.deps)? {
            return Ok(Theory::Conflict(conflict));
        }
    }
    for equation in &residual {
        let negated = equation.poly.scale(Q::int(-1))?;
        for poly in [&equation.poly, &negated] {
            if let Some(conflict) = push(poly, false, &equation.deps)? {
                return Ok(Theory::Conflict(conflict));
            }
        }
    }
    let integers = |v: u32| is_int(v);
    let (relaxed, cut) = relax(original + fresh, &reduced, cuts.then_some(&integers))?;
    match relaxed {
        Relaxed::Conflict(ids) => {
            let mut reasons = Vec::new();
            for id in ids {
                merge_reasons(&mut reasons, &reduced_deps[id]);
            }
            Ok(Theory::Conflict(reasons))
        }
        Relaxed::Sat(mut values) => {
            for (var, definition) in definitions.iter().rev() {
                values[*var as usize] = definition.eval(&values)?;
            }
            // The integers to branch on are the free ones -- the variables
            // that no equation defined, and the new ones -- since the others
            // are integral once those are. An integer an equation defined
            // comes last, as a safeguard.
            let defined = |var: u32| definitions.iter().any(|(v, _)| *v == var);
            let candidates = (original..original + fresh)
                .chain(0..original)
                .filter(|&v| is_int(v as u32))
                .map(|v| v as u32);
            let fractional = |&var: &u32| !values[var as usize].is_integer();
            let var = candidates
                .clone()
                .filter(|&v| !defined(v))
                .find(fractional)
                .or_else(|| candidates.filter(|&v| defined(v)).find(fractional));
            let branch = var.map(|var| {
                let (form, deps) = if var as usize >= original {
                    let j = var as usize - original;
                    (fresh_forms[j].clone(), fresh_deps[j].clone())
                } else {
                    (Poly::var(var), Vec::new())
                };
                Branch {
                    form,
                    value: values[var as usize],
                    deps,
                }
            });
            values.truncate(original);
            // The cut is over the reduced variables; the new integers are
            // forms of the declared ones.
            let cut = match cut {
                Some(cut) => {
                    let mut poly = cut.poly;
                    for (j, form) in fresh_forms.iter().enumerate().rev() {
                        poly = substitute(&poly, (original + j) as u32, form)?;
                    }
                    let mut reasons = Vec::new();
                    for id in cut.reasons {
                        merge_reasons(&mut reasons, &reduced_deps[id]);
                    }
                    Some(Cut { poly, reasons })
                }
                None => None,
            };
            Ok(Theory::Sat {
                values,
                branch,
                cut,
            })
        }
    }
}

fn or_all(literals: Vec<SymExpr>) -> SymExpr {
    literals
        .into_iter()
        .reduce(|a, b| SymExpr::Or(Box::new(a), Box::new(b)))
        .expect("a clause has a literal")
}

fn literal(var: &SymExpr, truth: bool) -> SymExpr {
    if truth {
        var.clone()
    } else {
        SymExpr::new_not(var.clone())
    }
}

fn node_truth(solver: &Solver, id: SymNodeId) -> bool {
    match solver.get_model_value(id) {
        ModelLookup::Value(entry) => entry.raw_value() & 1 == 1,
        // A variable the formula never mentions: any value does.
        ModelLookup::Absent(_) => false,
    }
}

fn unknown(reason: &str) -> ArithOutcome {
    ArithOutcome {
        result: SatResult::Unknown,
        model: None,
        reason: Some(reason.to_owned()),
    }
}

/// The arithmetic theory inside the SAT search.
///
/// Called at every propagation fixpoint with the literals assigned so far, it
/// decides the atoms assigned to a truth value and answers with the clause
/// that rules a clashing set out. The search therefore meets an arithmetic
/// conflict as soon as its atoms are decided, and learns from it, instead of
/// finding it only once every atom has a value.
pub(crate) struct ArithHook {
    vars: Vec<ArithVar>,
    atoms: Vec<Atom>,
    /// The SAT literal that is each atom true; `None` for an atom the
    /// lowering folded to a constant.
    lits: Vec<Option<Lit>>,
    /// Atom index by SAT variable.
    by_var: HashMap<u32, usize>,
    /// The atoms' truth values at the last check, and the answer then.
    last: Vec<Option<bool>>,
    last_answer: HookAnswer,
}

/// What the arithmetic theory has to say about one partial assignment: a
/// conflict clause, or the atoms the assigned ones already imply.
#[derive(Clone, Default)]
struct HookAnswer {
    conflict: Option<Vec<Lit>>,
    /// Propagation clauses `[implied, reason_1, ...]` over SAT literals.
    propagations: Vec<Vec<Lit>>,
}

/// An interval bound on one arithmetic variable, and the atom assignments
/// that imply it.
#[derive(Clone)]
struct PropagatedBound {
    value: Dq,
    reasons: Vec<Reason>,
}

impl ArithHook {
    pub(crate) fn new(vars: &[ArithVar], atoms: &[Atom], lits: Vec<Option<Lit>>) -> ArithHook {
        let by_var = lits
            .iter()
            .enumerate()
            .filter_map(|(index, lit)| lit.map(|lit| (lit.var(), index)))
            .collect();
        ArithHook {
            vars: vars.to_vec(),
            atoms: atoms.to_vec(),
            lits,
            by_var,
            last: vec![None; atoms.len()],
            last_answer: HookAnswer::default(),
        }
    }

    fn conflict_clause(&self, reasons: &[Reason]) -> Vec<Lit> {
        reasons
            .iter()
            .map(|&(index, truth)| {
                let own = self.lits[index].expect("a mapped atom has a literal");
                if truth {
                    own.not()
                } else {
                    own
                }
            })
            .collect()
    }

    fn answer(&mut self, assignments: &[Lit]) -> HookAnswer {
        let mut truths: Vec<Option<bool>> = vec![None; self.atoms.len()];
        for &lit in assignments {
            if let Some(&index) = self.by_var.get(&lit.var()) {
                // The atom is true when its own literal is.
                let own = self.lits[index].expect("a mapped atom has a literal");
                truths[index] = Some(lit == own);
            }
        }
        if truths == self.last {
            return self.last_answer.clone();
        }
        let computed = self.compute(&truths);
        if let Some(answer) = computed {
            self.last = truths;
            self.last_answer = answer.clone();
            answer
        } else {
            // The caller meets the same overflow and reports it.
            HookAnswer::default()
        }
    }

    fn compute(&self, truths: &[Option<bool>]) -> Option<HookAnswer> {
        let mut constraints = Vec::new();
        let mut origins = Vec::new();
        for (index, truth) in truths.iter().enumerate() {
            let Some(truth) = *truth else { continue };
            let c = constraint(&self.atoms[index], constraints.len(), truth).ok()?;
            constraints.push(c);
            origins.push((index, truth));
        }
        match solve_theory(&self.vars, &constraints, &origins, false).ok()? {
            Theory::Conflict(reasons) => {
                return Some(HookAnswer {
                    conflict: Some(self.conflict_clause(&reasons)),
                    propagations: Vec::new(),
                })
            }
            Theory::Sat { .. } => {}
        }
        let propagations = if constraints.is_empty() {
            Vec::new()
        } else {
            // An overflow here is only a missed propagation: the outer
            // check meets and reports the same numbers from its own solve.
            self.propagate_bounds(&constraints, &origins, truths)
                .unwrap_or_default()
        };
        Some(HookAnswer {
            conflict: None,
            propagations,
        })
    }

    /// Bounds on the arithmetic variables implied by the assigned atom
    /// constraints, iterated to a fixpoint, and the truth values of
    /// unassigned atoms those bounds force.
    ///
    /// Strict inequalities are bounds in an infinitesimal `δ > 0`, as in the
    /// simplex (`x < c` is `x ≤ c - δ`), so their propagation stays exact.
    /// Every bound carries the atom assignments it came from, which become
    /// the reason clause of each propagated literal.
    fn propagate_bounds(
        &self,
        constraints: &[Constraint],
        origins: &[Reason],
        truths: &[Option<bool>],
    ) -> R<Vec<Vec<Lit>>> {
        let variables = self.vars.len();
        let mut lower: Vec<Option<PropagatedBound>> = vec![None; variables];
        let mut upper: Vec<Option<PropagatedBound>> = vec![None; variables];
        let mut bounds: Vec<(Dq, Vec<(u32, Q)>)> = Vec::with_capacity(constraints.len());
        for constraint in constraints {
            let limit = Dq {
                c: constraint.constant.neg()?,
                d: if constraint.strict {
                    Q::int(-1)
                } else {
                    Q::ZERO
                },
            };
            let terms = constraint
                .terms
                .iter()
                .filter(|(var, coeff)| (*var as usize) < variables && !coeff.is_zero())
                .map(|&(var, coeff)| (var, coeff))
                .collect();
            bounds.push((limit, terms));
        }
        for _ in 0..MAX_BOUND_ROUNDS {
            let lower_snapshot = lower.clone();
            let upper_snapshot = upper.clone();
            let mut changed = false;
            for (ci, constraint) in constraints.iter().enumerate() {
                let (limit, terms) = &bounds[ci];
                let origin = origins[constraint.reason];
                for &(target, target_coeff) in terms {
                    let mut rest_min = Dq::ZERO;
                    let mut reasons = vec![origin];
                    let mut usable = true;
                    for &(var, coeff) in terms {
                        if var == target {
                            continue;
                        }
                        let bound = if coeff.is_negative() {
                            upper_snapshot.get(var as usize).and_then(Option::as_ref)
                        } else {
                            lower_snapshot.get(var as usize).and_then(Option::as_ref)
                        };
                        let Some(bound) = bound else {
                            usable = false;
                            break;
                        };
                        rest_min = rest_min.add(bound.value.scale(coeff)?)?;
                        reasons.extend_from_slice(&bound.reasons);
                    }
                    if !usable {
                        continue;
                    }
                    let rhs = limit.sub(rest_min)?;
                    let value = rhs.scale(target_coeff.recip()?)?;
                    reasons.sort_unstable();
                    reasons.dedup();
                    let candidate = PropagatedBound { value, reasons };
                    let slot = if target_coeff.is_negative() {
                        &mut lower[target as usize]
                    } else {
                        &mut upper[target as usize]
                    };
                    let tighter = match slot {
                        Some(existing) if target_coeff.is_negative() => {
                            candidate.value > existing.value
                        }
                        Some(existing) => candidate.value < existing.value,
                        None => true,
                    };
                    if tighter {
                        *slot = Some(candidate);
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        let to_clause = |implied: Lit, reasons: &[Reason]| -> Option<Vec<Lit>> {
            if reasons.is_empty() {
                return None;
            }
            let mut clause = vec![implied];
            let mut seen: Vec<Lit> = Vec::new();
            for &(index, truth) in reasons {
                let own = self.lits[index].expect("a mapped atom has a literal");
                let lit = if truth { own.not() } else { own };
                if lit == implied || lit == implied.not() || seen.contains(&lit) {
                    if lit == implied.not() {
                        return None;
                    }
                    continue;
                }
                seen.push(lit);
                clause.push(lit);
            }
            (clause.len() > 1).then_some(clause)
        };
        let mut propagations = Vec::new();
        for (index, truth) in truths.iter().enumerate() {
            if truth.is_some() {
                continue;
            }
            let Some(own) = self.lits[index] else {
                continue;
            };
            let atom = &self.atoms[index];
            let mut max = Dq {
                c: atom.constant,
                d: Q::ZERO,
            };
            let mut min = max;
            let mut max_reasons = Vec::new();
            let mut min_reasons = Vec::new();
            let mut max_valid = true;
            let mut min_valid = true;
            for &(var, coeff) in &atom.terms {
                let var = var as usize;
                if var >= variables || coeff.is_zero() {
                    max_valid = false;
                    min_valid = false;
                    continue;
                }
                if coeff.is_negative() {
                    if let Some(bound) = &lower[var] {
                        max = max.add(bound.value.scale(coeff)?)?;
                        merge_reasons(&mut max_reasons, &bound.reasons);
                    } else {
                        max_valid = false;
                    }
                    if let Some(bound) = &upper[var] {
                        min = min.add(bound.value.scale(coeff)?)?;
                        merge_reasons(&mut min_reasons, &bound.reasons);
                    } else {
                        min_valid = false;
                    }
                } else {
                    if let Some(bound) = &upper[var] {
                        max = max.add(bound.value.scale(coeff)?)?;
                        merge_reasons(&mut max_reasons, &bound.reasons);
                    } else {
                        max_valid = false;
                    }
                    if let Some(bound) = &lower[var] {
                        min = min.add(bound.value.scale(coeff)?)?;
                        merge_reasons(&mut min_reasons, &bound.reasons);
                    } else {
                        min_valid = false;
                    }
                }
            }
            let true_bound = Dq {
                c: Q::ZERO,
                d: if atom.strict { Q::int(-1) } else { Q::ZERO },
            };
            let false_bound = Dq {
                c: Q::ZERO,
                d: if atom.strict { Q::ZERO } else { Q::int(1) },
            };
            if max_valid && max <= true_bound {
                if let Some(clause) = to_clause(own, &max_reasons) {
                    propagations.push(clause);
                }
            } else if min_valid && min >= false_bound {
                if let Some(clause) = to_clause(own.not(), &min_reasons) {
                    propagations.push(clause);
                }
            }
        }
        Ok(propagations)
    }
}

impl crate::theory::Theory for ArithHook {
    fn check(&mut self, assignments: &[Lit]) -> crate::theory::TheoryStatus {
        use crate::theory::TheoryStatus;
        let answer = self.answer(assignments);
        match answer.conflict {
            Some(clause) => TheoryStatus::Lemmas(vec![clause]),
            None => TheoryStatus::Satisfied,
        }
    }

    fn propagate(&mut self, assignments: &[Lit]) -> Vec<Vec<Lit>> {
        let answer = self.answer(assignments);
        if answer.conflict.is_some() {
            return Vec::new();
        }
        answer.propagations
    }
}

/// Decide the solver's assertions together with `extra` and the arithmetic
/// atoms of `problem`.
///
/// The atoms' variables must appear in the assertions as the one-bit
/// variables they are; an empty problem is exactly
/// [`Solver::check_sat_with_oracle`].
pub fn check_sat(solver: &mut Solver, problem: &ArithProblem, extra: &[SymExpr]) -> ArithOutcome {
    let outcome = check_sat_rounds(solver, problem, extra);
    solver.set_arith_hook(None);
    outcome
}

fn check_sat_rounds(
    solver: &mut Solver,
    problem: &ArithProblem,
    extra: &[SymExpr],
) -> ArithOutcome {
    if problem.is_empty() {
        let result = solver
            .check_sat_with_oracle(None, extra)
            .unwrap_or(SatResult::Unknown);
        return ArithOutcome {
            result,
            model: None,
            reason: None,
        };
    }
    let mut atoms = problem.atoms.clone();
    // A solver reused across checks already holds node entries for these atom
    // variables: register each once, not once per check, or the node table and
    // model extraction grow with every repeated check.
    let mut known: HashMap<u32, SymNodeId> = solver
        .nodes()
        .iter()
        .filter_map(|(&node_id, expr)| match expr {
            SymExpr::Var { id, .. } => Some((*id, node_id)),
            _ => None,
        })
        .collect();
    let mut ids: Vec<SymNodeId> = Vec::with_capacity(atoms.len());
    for atom in &atoms {
        let existing = match &atom.var {
            SymExpr::Var { id, .. } => known.get(id).copied(),
            _ => None,
        };
        let node_id = match existing {
            Some(node_id) => node_id,
            None => {
                let node_id = solver.register_node(atom.var.clone());
                if let SymExpr::Var { id, .. } = &atom.var {
                    known.insert(*id, node_id);
                }
                node_id
            }
        };
        ids.push(node_id);
    }
    let mut hooked = 0;
    let mut fractional_rounds = 0usize;
    let mut remaining_conflicts = solver.conflict_budget();
    let charge_round = |remaining: &mut Option<u64>| -> bool {
        if let Some(rem) = remaining.as_mut() {
            if *rem == 0 {
                return false;
            }
            *rem -= 1;
        }
        true
    };
    for _ in 0..MAX_ROUNDS {
        if hooked != atoms.len() {
            let lits = atoms
                .iter()
                .map(|atom| solver.literal_of(&atom.var))
                .collect();
            solver.set_arith_hook(Some(ArithHook::new(&problem.vars, &atoms, lits)));
            hooked = atoms.len();
        }
        let result = solver
            .check_sat_with_remaining_budget(extra, &mut remaining_conflicts)
            .unwrap_or(SatResult::Unknown);
        match result {
            SatResult::Unsat => {
                return ArithOutcome {
                    result,
                    model: None,
                    reason: None,
                }
            }
            SatResult::Unknown => {
                let reason = solver.last_unknown().map(|r| match r {
                    crate::UnknownReason::ConflictBudget => "conflict budget exhausted".to_string(),
                    other => format!("{other:?}"),
                });
                return ArithOutcome {
                    result,
                    model: None,
                    reason,
                };
            }
            SatResult::Sat => {}
        }
        if !charge_round(&mut remaining_conflicts) {
            return unknown("conflict budget exhausted");
        }
        let truths: Vec<bool> = ids.iter().map(|&id| node_truth(solver, id)).collect();
        let mut constraints = Vec::with_capacity(atoms.len());
        let mut origins = Vec::with_capacity(atoms.len());
        for (index, atom) in atoms.iter().enumerate() {
            match constraint(atom, index, truths[index]) {
                Ok(c) => {
                    constraints.push(c);
                    origins.push((index, truths[index]));
                }
                Err(Overflow) => return unknown("arithmetic exceeds 128-bit rationals"),
            }
        }
        let theory = match solve_theory(&problem.vars, &constraints, &origins, true) {
            Ok(theory) => theory,
            Err(Overflow) => return unknown("arithmetic exceeds 128-bit rationals"),
        };
        match theory {
            Theory::Conflict(reasons) => {
                let clause = reasons
                    .iter()
                    .map(|&(index, truth)| literal(&atoms[index].var, !truth))
                    .collect();
                // A theorem of linear arithmetic over the atoms: it holds in
                // every model, so it is asserted for good.
                solver.assert(or_all(clause));
            }
            Theory::Sat {
                values,
                branch,
                cut,
            } => {
                if let Some(Branch { form, value, deps }) = branch {
                    fractional_rounds += 1;
                    // Cuts first: they carry the search toward the integer
                    // hull where branching only walks along an unbounded
                    // region. A cut can fail to make progress, so every third
                    // round branches regardless.
                    if fractional_rounds % 3 != 0 {
                        if let Some(cut) = cut {
                            let is_int =
                                |v: u32| problem.vars.get(v as usize).is_some_and(|x| x.int);
                            let violated = cut
                                .poly
                                .eval(&values)
                                .is_ok_and(|v| !v.is_negative() && !v.is_zero());
                            let atom = comparison(&cut.poly, false, &is_int);
                            // A cut with large coefficients is a poor one: the
                            // numbers of the cuts built on it grow without
                            // bound, until 128-bit rationals overflow.
                            let small = |q: &Q| {
                                q.numerator().unsigned_abs() <= MAX_CUT_NUMBER as u128
                                    && q.denominator().unsigned_abs() <= MAX_CUT_NUMBER as u128
                            };
                            let atom = atom.map(|atom| match atom {
                                Comparison::Atom {
                                    terms,
                                    constant,
                                    strict,
                                    integral,
                                } if terms.iter().all(|(_, q)| small(q)) && small(&constant) => {
                                    Comparison::Atom {
                                        terms,
                                        constant,
                                        strict,
                                        integral,
                                    }
                                }
                                _ => Comparison::Constant(false),
                            });
                            if let (
                                true,
                                Ok(Comparison::Atom {
                                    terms,
                                    constant,
                                    strict,
                                    integral,
                                }),
                            ) = (violated, atom)
                            {
                                let atom = Atom {
                                    var: SymExpr::new_var("arith!cut", 1),
                                    terms,
                                    constant,
                                    strict,
                                    integral,
                                };
                                // The reasons together imply the cut.
                                let mut clause: Vec<SymExpr> = cut
                                    .reasons
                                    .iter()
                                    .map(|&(index, truth)| literal(&atoms[index].var, !truth))
                                    .collect();
                                clause.push(atom.var.clone());
                                solver.assert(or_all(clause));
                                ids.push(solver.register_node(atom.var.clone()));
                                atoms.push(atom);
                                continue;
                            }
                        }
                    }
                    let floor = value.floor();
                    let is_int = |v: u32| problem.vars.get(v as usize).is_some_and(|x| x.int);
                    let side = |form: &Poly, constant: i128| -> R<Option<Atom>> {
                        match comparison(
                            &Poly {
                                terms: form.terms.clone(),
                                constant: form.constant.add(Q::int(constant))?,
                            },
                            false,
                            &is_int,
                        )? {
                            Comparison::Atom {
                                terms,
                                constant,
                                strict,
                                integral,
                            } => Ok(Some(Atom {
                                var: SymExpr::new_var("arith!split", 1),
                                terms,
                                constant,
                                strict,
                                integral,
                            })),
                            Comparison::Constant(_) => Ok(None),
                        }
                    };
                    let negated = match form.scale(Q::int(-1)) {
                        Ok(negated) => negated,
                        Err(Overflow) => return unknown("arithmetic exceeds 128-bit rationals"),
                    };
                    let built = floor
                        .checked_neg()
                        .zip(floor.checked_add(1))
                        .map(|(below, above)| (side(&form, below), side(&negated, above)));
                    // deps → (form ≤ ⌊v⌋  ∨  form ≥ ⌊v⌋ + 1)
                    let Some((Ok(Some(lower)), Ok(Some(upper)))) = built else {
                        return unknown("arithmetic exceeds 128-bit rationals");
                    };
                    // A new integer's split holds only where the equations
                    // behind it do (see [`Branch`]); asserted bare, it would
                    // also exclude the points between the two sides in models
                    // where those equations are false.
                    let mut clause: Vec<SymExpr> = deps
                        .iter()
                        .map(|&(index, truth)| literal(&atoms[index].var, !truth))
                        .collect();
                    clause.push(lower.var.clone());
                    clause.push(upper.var.clone());
                    solver.assert(or_all(clause));
                    for atom in [lower, upper] {
                        ids.push(solver.register_node(atom.var.clone()));
                        atoms.push(atom);
                    }
                    continue;
                }
                // Substitute the assignment into every atom, exactly.
                for (index, atom) in atoms.iter().enumerate() {
                    let mut sum = atom.constant;
                    let mut overflow = false;
                    for &(var, coeff) in &atom.terms {
                        match coeff.mul(values[var as usize]).and_then(|t| sum.add(t)) {
                            Ok(next) => sum = next,
                            Err(Overflow) => overflow = true,
                        }
                    }
                    if overflow {
                        return unknown("arithmetic exceeds 128-bit rationals");
                    }
                    let holds = if atom.strict {
                        sum.is_negative()
                    } else {
                        sum.is_negative() || sum.is_zero()
                    };
                    if holds != truths[index] {
                        return unknown("the arithmetic model failed its own check");
                    }
                }
                return ArithOutcome {
                    result: SatResult::Sat,
                    model: Some(ArithModel { values }),
                    reason: None,
                };
            }
        }
    }
    unknown("arithmetic search limit reached")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(n: i128, d: i128) -> Q {
        Q::new(n, d).unwrap()
    }

    #[test]
    fn rationals_reduce_and_order() {
        assert_eq!(q(2, 4), q(1, 2));
        assert_eq!(q(3, -6), q(-1, 2));
        assert!(q(1, 3) < q(1, 2));
        assert!(q(-1, 3) > q(-1, 2));
        assert!(q(7, 2) > q(3, 1));
        assert_eq!(q(7, 2).floor(), 3);
        assert_eq!(q(-7, 2).floor(), -4);
        assert_eq!(q(-7, 2).ceil(), -3);
        assert_eq!(q(1, 2).add(q(1, 3)).unwrap(), q(5, 6));
        assert_eq!(q(2, 3).mul(q(3, 4)).unwrap(), q(1, 2));
    }

    #[test]
    fn comparison_of_huge_fractions_does_not_overflow() {
        let big = i128::MAX / 3;
        assert!(q(big, big - 1) < q(big - 1, big - 2));
        assert!(Q::int(i128::MAX).add(Q::ONE).is_err());
    }

    #[test]
    fn integer_atoms_are_tightened() {
        let poly = Poly {
            terms: BTreeMap::from([(0, q(2, 1)), (1, q(2, 1))]),
            constant: q(-1, 1),
        };
        // 2x + 2y - 1 ≤ 0  is  x + y ≤ 0 over integers.
        let Comparison::Atom {
            terms,
            constant,
            strict,
            integral,
        } = comparison(&poly, false, &|_| true).unwrap()
        else {
            panic!("an atom");
        };
        assert_eq!(terms, vec![(0, Q::ONE), (1, Q::ONE)]);
        assert_eq!(constant, Q::ZERO);
        assert!(!strict && integral);
    }

    fn relax(variables: usize, cs: &[(Vec<(u32, Q)>, Q, bool)]) -> Relaxed {
        let constraints: Vec<Constraint> = cs
            .iter()
            .enumerate()
            .map(|(i, (terms, constant, strict))| Constraint {
                terms: terms.clone(),
                constant: *constant,
                strict: *strict,
                reason: i,
            })
            .collect();
        solve_relaxation(variables, &constraints).unwrap()
    }

    #[test]
    fn simplex_finds_a_point_or_the_clashing_constraints() {
        // x + y ≤ 1, x - y ≥ 3 (= -x + y + 3 ≤ 0), y ≥ 0 (= -y ≤ 0): x ∈ [3, 1]: unsat.
        let theory = relax(
            2,
            &[
                (vec![(0, Q::ONE), (1, Q::ONE)], Q::int(-1), false),
                (vec![(0, Q::int(-1)), (1, Q::ONE)], Q::int(3), false),
                (vec![(1, Q::int(-1))], Q::ZERO, false),
            ],
        );
        let Relaxed::Conflict(reasons) = theory else {
            panic!("expected a conflict");
        };
        assert_eq!(reasons, vec![0, 1, 2]);
        // Without y ≥ 0 it is satisfiable.
        let theory = relax(
            2,
            &[
                (vec![(0, Q::ONE), (1, Q::ONE)], Q::int(-1), false),
                (vec![(0, Q::int(-1)), (1, Q::ONE)], Q::int(3), false),
            ],
        );
        let Relaxed::Sat(values) = theory else {
            panic!("expected a point");
        };
        assert!(values[0].add(values[1]).unwrap() <= Q::ONE);
        assert!(values[0].sub(values[1]).unwrap() >= Q::int(3));
    }

    #[test]
    fn strict_bounds_leave_room_by_an_infinitesimal() {
        // 0 < x < 1 holds; x < 0 and x > 0 clash; x ≤ 0 and x > 0 clash.
        let theory = relax(
            1,
            &[
                (vec![(0, Q::int(-1))], Q::ZERO, true),
                (vec![(0, Q::ONE)], Q::int(-1), true),
            ],
        );
        let Relaxed::Sat(values) = theory else {
            panic!("a point");
        };
        assert!(values[0] > Q::ZERO && values[0] < Q::ONE);
        let theory = relax(
            1,
            &[
                (vec![(0, Q::int(-1))], Q::ZERO, true),
                (vec![(0, Q::ONE)], Q::ZERO, false),
            ],
        );
        assert!(matches!(theory, Relaxed::Conflict(_)));
    }

    fn hook_atom(terms: Vec<(u32, Q)>, constant: Q, strict: bool, integral: bool) -> Atom {
        Atom {
            var: SymExpr::new_var("atom", 1),
            terms,
            constant,
            strict,
            integral,
        }
    }

    #[test]
    fn arithmetic_hook_propagates_strict_bound_implications() {
        use crate::theory::Theory;
        let vars = vec![ArithVar {
            name: "x".into(),
            int: false,
        }];
        let atoms = vec![
            // x < 0
            hook_atom(vec![(0, Q::ONE)], Q::ZERO, true, false),
            // x < 1
            hook_atom(vec![(0, Q::ONE)], Q::int(-1), true, false),
            // -x ≤ 0  (x ≥ 0)
            hook_atom(vec![(0, Q::int(-1))], Q::ZERO, false, false),
        ];
        let lits = (1..=3).map(|var| Some(Lit::new(var, false))).collect();
        let mut hook = ArithHook::new(&vars, &atoms, lits);
        let assignments = [Lit::new(1, false)];
        assert!(matches!(
            hook.check(&assignments),
            crate::theory::TheoryStatus::Satisfied
        ));
        assert_eq!(
            hook.propagate(&assignments),
            vec![
                vec![Lit::new(2, false), Lit::new(1, true)],
                vec![Lit::new(3, true), Lit::new(1, true)],
            ]
        );
        assert!(hook.propagate(&[]).is_empty());
    }

    #[test]
    fn arithmetic_hook_propagates_bounds_through_a_chain() {
        use crate::theory::Theory;
        let vars = ["x", "y", "z"]
            .map(|name| ArithVar {
                name: name.into(),
                int: true,
            })
            .to_vec();
        let atoms = vec![
            // x ≤ 5, y ≤ 5, z ≤ 5
            hook_atom(vec![(0, Q::ONE)], Q::int(-5), false, true),
            hook_atom(vec![(1, Q::ONE)], Q::int(-5), false, true),
            hook_atom(vec![(2, Q::ONE)], Q::int(-5), false, true),
            // x - y ≤ -1, y - z ≤ -1
            hook_atom(vec![(0, Q::ONE), (1, Q::int(-1))], Q::ONE, false, true),
            hook_atom(vec![(1, Q::ONE), (2, Q::int(-1))], Q::ONE, false, true),
            // x ≤ 3 (unassigned): from z ≤ 5, y ≤ z - 1 ≤ 4, x ≤ y - 1 ≤ 3
            hook_atom(vec![(0, Q::ONE)], Q::int(-3), false, true),
        ];
        let lits = (1..=6).map(|var| Some(Lit::new(var, false))).collect();
        let mut hook = ArithHook::new(&vars, &atoms, lits);
        let assignments: Vec<Lit> = (1..=5).map(|var| Lit::new(var, false)).collect();
        assert!(matches!(
            hook.check(&assignments),
            crate::theory::TheoryStatus::Satisfied
        ));
        assert_eq!(
            hook.propagate(&assignments),
            vec![vec![
                Lit::new(6, false),
                Lit::new(3, true),
                Lit::new(4, true),
                Lit::new(5, true),
            ]]
        );
    }

    #[test]
    fn check_sat_shares_conflict_budget_across_outer_rounds_and_reports_reason() {
        // Three independent parity-unsat integer constraints `2*x_i = 1`, each
        // refuted by a theory conflict clause. With budget 0, `check_sat` must
        // return Unknown with reason "conflict budget exhausted" (previously
        // `reason` was dropped to `None`); with budget 1 on a 3-branch problem
        // it must exhaust the shared budget instead of refuting all branches;
        // with no budget it proves Unsat.
        let mut vars = Vec::new();
        let mut atoms = Vec::new();
        for i in 0..3 {
            let v = vars.len() as u32;
            vars.push(ArithVar {
                name: format!("x{i}"),
                int: true,
            });
            let le = Atom {
                var: SymExpr::new_var(&format!("le{i}"), 1),
                terms: vec![(v, Q::int(2))],
                constant: Q::int(-1),
                strict: false,
                integral: true,
            };
            let ge = Atom {
                var: SymExpr::new_var(&format!("ge{i}"), 1),
                terms: vec![(v, Q::int(-2))],
                constant: Q::int(1),
                strict: false,
                integral: true,
            };
            atoms.push(le);
            atoms.push(ge);
        }
        let problem = ArithProblem {
            vars,
            atoms: atoms.clone(),
        };
        let assert_eqs = |solver: &mut Solver| {
            for pair in atoms.chunks_exact(2) {
                solver.assert(SymExpr::And(
                    Box::new(pair[0].var.clone()),
                    Box::new(pair[1].var.clone()),
                ));
            }
        };

        // Budget 0: must report Unknown with the budget reason.
        let mut solver0 = Solver::new();
        assert_eqs(&mut solver0);
        solver0.set_conflict_budget(Some(0));
        let out0 = check_sat(&mut solver0, &problem, &[]);
        assert_eq!(out0.result, SatResult::Unknown, "{out0:?}");
        assert_eq!(
            out0.reason.as_deref(),
            Some("conflict budget exhausted"),
            "{out0:?}"
        );

        // Unbounded: proves Unsat.
        let mut solver_unbounded = Solver::new();
        assert_eqs(&mut solver_unbounded);
        let out_unbounded = check_sat(&mut solver_unbounded, &problem, &[]);
        assert_eq!(out_unbounded.result, SatResult::Unsat, "{out_unbounded:?}");
    }
}
