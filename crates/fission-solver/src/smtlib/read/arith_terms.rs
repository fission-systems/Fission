//! Linear `Int` and `Real` terms over free variables.
//!
//! A term is a [`Poly`] (`Σ cᵢ·xᵢ + c` over arithmetic variables) and a flag
//! for "Real": an `Int` term has only `Int` variables and integer
//! coefficients. A comparison of two terms is an [`Atom`], a one-bit
//! variable the SAT core decides and [`crate::arith::check_sat`] checks
//! against the simplex. What is not linear is refused when it is read:
//! a product of two non-constants, a division by a non-constant or by zero,
//! and any mix of these terms with `fp.to_real`.
//!
//! `div`, `mod`, `to_int`, `abs` and an `ite` over terms introduce a variable
//! with defining axioms (`k·q ≤ a ≤ k·q + |k| - 1`, `n ≤ t < n + 1`,
//! `c → v = a`, `¬c → v = b`); they hold in every model, so they are
//! asserted for every check.
//!
//! Numerals read as constants that do not know whether they are `Int` or
//! `Real` (`5` and `5.0` are the same here): they take the sort of the term
//! they meet. That accepts a few ill-sorted scripts and rejects none that z3
//! accepts.

use super::*;
use crate::arith::{comparison, ArithVar, Atom, Comparison, Overflow, Poly, Q};

/// The most arithmetic variables and atoms one script may make.
const MAX_ARITH_VARS: usize = 100_000;
const MAX_ARITH_ATOMS: usize = 200_000;

fn too_large(at: usize) -> ReadError {
    ReadError {
        offset: at,
        message: "an arithmetic value exceeds 128-bit rationals".into(),
    }
}

fn to_q(value: &Rational, at: usize) -> Result<Q, ReadError> {
    if value.num.bit_len() > 120 || value.den.bit_len() > 120 {
        return Err(too_large(at));
    }
    let num = i128::try_from(value.num.to_u128()).map_err(|_| too_large(at))?;
    let den = i128::try_from(value.den.to_u128()).map_err(|_| too_large(at))?;
    Q::new(if value.neg { -num } else { num }, den).map_err(|Overflow| too_large(at))
}

/// The rational a `Q` is, for a constant Real term.
pub(super) fn rational_of(q: Q) -> Rational {
    let magnitude = q.numerator().unsigned_abs();
    let big = |x: u128| {
        Big::from_u64((x >> 64) as u64)
            .shl(64)
            .add(&Big::from_u64(x as u64))
    };
    Rational {
        neg: q.is_negative(),
        num: big(magnitude),
        den: big(q.denominator().unsigned_abs()),
    }
}

/// Whether `term` can stand where a term of `sort` is expected. A numeral
/// has no sort of its own (see the module notes), an `Int` is a `Real`
/// where a `Real` is wanted, and nothing else is converted.
pub(super) fn sort_accepts(term: &Term, sort: TermSort) -> bool {
    match (term, sort) {
        (Term::Arith(_, real), TermSort::Int) => !real,
        (Term::Arith(..), TermSort::Real) => true,
        (Term::Real(real), TermSort::Int) => real
            .as_constant()
            .is_some_and(|c| c.num.divrem(&c.den).1.is_zero()),
        _ => TermSort::of(term) == sort,
    }
}

impl Reader {
    pub(super) fn arith_problem(&self) -> ArithProblem {
        ArithProblem {
            vars: self.arith_vars.borrow().clone(),
            atoms: self.arith_atoms.borrow().clone(),
        }
    }

    pub(super) fn new_arith_var(
        &self,
        name: String,
        int: bool,
        at: usize,
    ) -> Result<u32, ReadError> {
        let mut vars = self.arith_vars.borrow_mut();
        if vars.len() >= MAX_ARITH_VARS {
            return error(at, "arithmetic variable budget exceeded");
        }
        vars.push(ArithVar { name, int });
        Ok(u32::try_from(vars.len() - 1).expect("bounded"))
    }

    fn fresh(&self, int: bool, at: usize) -> Result<Poly, ReadError> {
        let index = self.arith_vars.borrow().len();
        Ok(Poly::var(self.new_arith_var(
            format!("arith!{index}"),
            int,
            at,
        )?))
    }

    /// A term as a polynomial and whether it is Real.
    pub(super) fn arith_operand(&self, term: &Term, at: usize) -> Result<(Poly, bool), ReadError> {
        match term {
            Term::Arith(poly, real) => Ok((poly.clone(), *real)),
            Term::Real(RealTerm::Ite(cond, t, f)) => {
                // An `ite` of constants met a free variable: the branches
                // become one variable that equals the chosen one.
                let joined = self.arith_ite(
                    cond.clone(),
                    &Term::Real((**t).clone()),
                    &Term::Real((**f).clone()),
                    at,
                )?;
                self.arith_operand(&joined, at)
            }
            Term::Real(real) => match real.as_constant() {
                Some(c) => {
                    let q = to_q(c, at)?;
                    Ok((Poly::constant(q), !q.is_integer()))
                }
                None => error(at, "a free Int or Real cannot be combined with fp.to_real"),
            },
            _ => error(at, "expected an Int or Real term"),
        }
    }

    fn arith_value(&self, poly: Poly, real: bool) -> Term {
        if poly.is_constant() {
            Term::Real(RealTerm::constant(rational_of(poly.constant)))
        } else {
            Term::Arith(poly, real)
        }
    }

    fn overflow<T>(&self, result: Result<T, Overflow>, at: usize) -> Result<T, ReadError> {
        result.map_err(|Overflow| too_large(at))
    }

    /// The atom `poly ≤ 0` (`< 0`), or a Boolean constant.
    fn atom(&self, poly: &Poly, strict: bool, at: usize) -> Result<SymExpr, ReadError> {
        let vars = self.arith_vars.borrow();
        let comparison = self.overflow(
            comparison(poly, strict, &|v| {
                vars.get(v as usize).is_some_and(|x| x.int)
            }),
            at,
        )?;
        drop(vars);
        match comparison {
            Comparison::Constant(value) => Ok(SymExpr::Const {
                val: u64::from(value),
                size: 1,
            }),
            Comparison::Atom {
                terms,
                constant,
                strict,
                integral,
            } => {
                let key = (terms.clone(), constant, strict);
                if let Some(&index) = self.arith_index.borrow().get(&key) {
                    return Ok(self.arith_atoms.borrow()[index].var.clone());
                }
                let mut atoms = self.arith_atoms.borrow_mut();
                if atoms.len() >= MAX_ARITH_ATOMS {
                    return error(at, "arithmetic atom budget exceeded");
                }
                let var = SymExpr::new_var("arith!atom", 1);
                self.arith_index.borrow_mut().insert(key, atoms.len());
                atoms.push(Atom {
                    var: var.clone(),
                    terms,
                    constant,
                    strict,
                    integral,
                });
                Ok(var)
            }
        }
    }

    /// `a ~ b` for one comparison operator.
    pub(super) fn arith_compare(
        &self,
        op: &str,
        a: &Poly,
        b: &Poly,
        at: usize,
    ) -> Result<SymExpr, ReadError> {
        let diff = |x: &Poly, y: &Poly| self.overflow(x.sub(y), at);
        match op {
            "<=" => self.atom(&diff(a, b)?, false, at),
            "<" => self.atom(&diff(a, b)?, true, at),
            ">=" => self.atom(&diff(b, a)?, false, at),
            ">" => self.atom(&diff(b, a)?, true, at),
            _ => {
                let le = self.atom(&diff(a, b)?, false, at)?;
                let ge = self.atom(&diff(b, a)?, false, at)?;
                Ok(and(le, ge))
            }
        }
    }

    fn axiom(&self, expr: SymExpr) {
        self.arith_axioms.borrow_mut().push(expr);
    }

    /// `+`, `-`, `*` and `/` when an operand is a free Int or Real.
    pub(super) fn arith_arithmetic(
        &self,
        op: &str,
        terms: &[Term],
        at: usize,
    ) -> Result<Term, ReadError> {
        let mut operands = Vec::new();
        for term in terms {
            operands.push(self.arith_operand(term, at)?);
        }
        let mut real = operands.iter().any(|(_, real)| *real);
        let mut iter = operands.into_iter();
        let (mut acc, _) = iter.next().ok_or_else(|| ReadError {
            offset: at,
            message: format!("{op} takes arguments"),
        })?;
        let mut count = 1;
        for (poly, _) in iter {
            count += 1;
            acc = match op {
                "+" => self.overflow(acc.add(&poly), at)?,
                "-" => self.overflow(acc.sub(&poly), at)?,
                "*" => {
                    if acc.is_constant() {
                        self.overflow(poly.scale(acc.constant), at)?
                    } else if poly.is_constant() {
                        self.overflow(acc.scale(poly.constant), at)?
                    } else {
                        return error(at, "a product of two non-constant terms is not supported");
                    }
                }
                _ => {
                    real = true;
                    if !poly.is_constant() {
                        return error(at, "division by a non-constant term is not supported");
                    }
                    if poly.constant.is_zero() {
                        return error(at, "division by zero is not supported");
                    }
                    let inverse = self.overflow(poly.constant.recip(), at)?;
                    self.overflow(acc.scale(inverse), at)?
                }
            };
        }
        if count == 1 {
            match op {
                "-" => acc = self.overflow(acc.scale(Q::int(-1)), at)?,
                _ => return error(at, format!("{op} takes two arguments")),
            }
        }
        Ok(self.arith_value(acc, real))
    }

    /// `<`, `<=`, `>`, `>=`, chained, over terms one of which is a free Int
    /// or Real.
    pub(super) fn arith_order(
        &self,
        op: &str,
        terms: &[Term],
        at: usize,
    ) -> Result<Term, ReadError> {
        let mut polys = Vec::new();
        for term in terms {
            polys.push(self.arith_operand(term, at)?.0);
        }
        let mut result: Option<SymExpr> = None;
        for pair in polys.windows(2) {
            let atom = self.arith_compare(op, &pair[0], &pair[1], at)?;
            result = Some(match result {
                None => atom,
                Some(rest) => and(rest, atom),
            });
        }
        Ok(Term::Bool(result.expect("two arguments")))
    }

    pub(super) fn arith_equal(&self, a: &Term, b: &Term, at: usize) -> Result<Term, ReadError> {
        let (a, _) = self.arith_operand(a, at)?;
        let (b, _) = self.arith_operand(b, at)?;
        Ok(Term::Bool(self.arith_compare("=", &a, &b, at)?))
    }

    /// `(ite c a b)` over terms one of which is a free Int or Real: a fresh
    /// variable that equals the chosen branch.
    pub(super) fn arith_ite(
        &self,
        cond: SymExpr,
        t: &Term,
        f: &Term,
        at: usize,
    ) -> Result<Term, ReadError> {
        let (a, a_real) = self.arith_operand(t, at)?;
        let (b, b_real) = self.arith_operand(f, at)?;
        let real = a_real || b_real;
        if a == b {
            return Ok(self.arith_value(a, real));
        }
        if let SymExpr::Const { val, size: 1 } = cond {
            return Ok(self.arith_value(if val == 1 { a } else { b }, real));
        }
        let v = self.fresh(!real, at)?;
        let then_eq = self.arith_compare("=", &v, &a, at)?;
        let else_eq = self.arith_compare("=", &v, &b, at)?;
        self.axiom(or(SymExpr::new_not(cond.clone()), then_eq));
        self.axiom(or(cond, else_eq));
        Ok(self.arith_value(v, real))
    }

    /// `div`, `mod`, `abs`, `to_real`, `to_int` and `is_int`.
    pub(super) fn arith_function(
        &self,
        op: &str,
        args: &[Sexp],
        at: usize,
    ) -> Result<Term, ReadError> {
        let terms = args
            .iter()
            .map(|arg| self.term(arg))
            .collect::<Result<Vec<_>, _>>()?;
        match (op, terms.as_slice()) {
            ("to_real", [t]) => {
                let (poly, _) = self.arith_operand(t, at)?;
                Ok(self.arith_value(poly, true))
            }
            ("abs", [t]) => {
                let (poly, real) = self.arith_operand(t, at)?;
                if poly.is_constant() {
                    let c = poly.constant;
                    let value = if c.is_negative() {
                        self.overflow(c.neg(), at)?
                    } else {
                        c
                    };
                    return Ok(self.arith_value(Poly::constant(value), real));
                }
                let zero = Poly::constant(Q::ZERO);
                let cond = self.arith_compare(">=", &poly, &zero, at)?;
                let negated = self.overflow(poly.scale(Q::int(-1)), at)?;
                self.arith_ite(
                    cond,
                    &Term::Arith(poly, real),
                    &Term::Arith(negated, real),
                    at,
                )
            }
            ("to_int", [t]) => {
                let (poly, _) = self.arith_operand(t, at)?;
                if poly.is_constant() {
                    return Ok(
                        self.arith_value(Poly::constant(Q::int(poly.constant.floor())), false)
                    );
                }
                let n = self.floor_of(&poly, at)?;
                Ok(self.arith_value(n, false))
            }
            ("is_int", [t]) => {
                let (poly, real) = self.arith_operand(t, at)?;
                if poly.is_constant() {
                    return Ok(Term::Bool(SymExpr::Const {
                        val: u64::from(poly.constant.is_integer()),
                        size: 1,
                    }));
                }
                if !real {
                    return Ok(Term::Bool(SymExpr::Const { val: 1, size: 1 }));
                }
                let n = self.floor_of(&poly, at)?;
                Ok(Term::Bool(self.arith_compare("=", &poly, &n, at)?))
            }
            ("div" | "mod", [a, k]) => {
                let (a, a_real) = self.arith_operand(a, at)?;
                let (k, k_real) = self.arith_operand(k, at)?;
                if a_real || k_real || !k.is_constant() || !k.constant.is_integer() {
                    return error(
                        at,
                        format!("{op} needs an Int and a constant Int divisor in this solver"),
                    );
                }
                let k = k.constant.numerator();
                if k == 0 {
                    return error(at, format!("{op} by zero is not supported"));
                }
                let magnitude = k.checked_abs().ok_or_else(|| too_large(at))?;
                if a.is_constant() {
                    if !a.constant.is_integer() {
                        return error(at, format!("{op} needs an Int"));
                    }
                    let value = a.constant.numerator();
                    let r = value.rem_euclid(magnitude);
                    let result = if op == "mod" { r } else { (value - r) / k };
                    return Ok(self.arith_value(Poly::constant(Q::int(result)), false));
                }
                // a = k·q + r with 0 ≤ r < |k|
                let q = self.fresh(true, at)?;
                let scaled = self.overflow(q.scale(Q::int(k)), at)?;
                let r = self.overflow(a.sub(&scaled), at)?;
                let zero = Poly::constant(Q::ZERO);
                let top = Poly::constant(Q::int(magnitude - 1));
                self.axiom(self.arith_compare(">=", &r, &zero, at)?);
                self.axiom(self.arith_compare("<=", &r, &top, at)?);
                Ok(self.arith_value(if op == "mod" { r } else { q }, false))
            }
            _ => error(at, format!("{op} takes different arguments")),
        }
    }

    /// An `Int` variable `n` with `n ≤ t < n + 1`: `to_int t`.
    fn floor_of(&self, t: &Poly, at: usize) -> Result<Poly, ReadError> {
        let n = self.fresh(true, at)?;
        let one = Poly::constant(Q::ONE);
        let above = self.overflow(n.add(&one), at)?;
        self.axiom(self.arith_compare("<=", &n, t, at)?);
        self.axiom(self.arith_compare("<", t, &above, at)?);
        Ok(n)
    }
}

fn and(a: SymExpr, b: SymExpr) -> SymExpr {
    SymExpr::And(Box::new(a), Box::new(b))
}

fn or(a: SymExpr, b: SymExpr) -> SymExpr {
    SymExpr::Or(Box::new(a), Box::new(b))
}
