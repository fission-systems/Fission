//! Real-valued terms: constants, `fp.to_real`, and the linear arithmetic
//! over them that a comparison can decide exactly.
//!
//! A [`RealTerm`] is `coeff * fp.to_real(x) + offset` with rational
//! coefficients (at most one distinct float inside), or an `ite` of two such
//! terms. Everything else a Real could be -- a free Real variable, a product
//! of two non-constant Reals, a sum of two different `fp.to_real` terms --
//! is refused when it is read, never approximated.
//!
//! A comparison `coeff * to_real(x) + offset ~ 0` is `to_real(x) ~' b` with
//! `b = -offset / coeff`, and for a finite `x` that is a float comparison
//! against `b` rounded toward the side the relation needs: `x < b` is
//! `x < RTP(b)`, `x <= b` is `x <= RTN(b)`, `x > b` is `x > RTN(b)`,
//! `x >= b` is `x >= RTP(b)`, and `x = b` is `x = RTN(b)` when `b` is
//! representable and false otherwise. (A `b` past the largest finite float
//! rounds to an infinity or to the largest finite one in the direction that
//! keeps each of these true for every finite `x` it should hold for.)
//!
//! `fp.to_real` of an infinity or a NaN is unspecified: SMT-LIB lets it be
//! any Real, a function of the argument. So `+oo`, `-oo` and NaN of each
//! format get a value of their own, a free Real, which a comparison against
//! constants only ever asks about as `u < b` and `u <= b`. Those two are
//! Boolean variables per constant `b`, tied by the order the constants have
//! ([`Unspecified::axioms`]): exactly the constraints a real number has
//! against a finite set of constants, so every ordering of the constants a
//! real could have is available and no other. That is exact in both
//! directions, which a value picked from a bounded grid would not be.

use super::*;
use std::cmp::Ordering;

/// The most `ite` leaves a Real term may have.
const MAX_LEAVES: usize = 1024;
/// The most distinct constants one unspecified value is compared with.
const MAX_CONSTANTS: usize = 256;

/// `fp.to_real(fp)` for a float of `width` stored bits.
#[derive(Clone, Debug)]
pub(super) struct RealSymbol {
    fp: SymExpr,
    width: u32,
}

#[derive(Clone, Debug)]
pub(super) enum RealTerm {
    /// `coeff * to_real(symbol) + offset`; no symbol means `coeff` is zero.
    Linear {
        symbol: Option<RealSymbol>,
        coeff: Rational,
        offset: Rational,
    },
    Ite(SymExpr, Box<RealTerm>, Box<RealTerm>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Rel {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
}

impl Rel {
    fn flipped(self) -> Self {
        match self {
            Rel::Lt => Rel::Gt,
            Rel::Le => Rel::Ge,
            Rel::Gt => Rel::Lt,
            Rel::Ge => Rel::Le,
            Rel::Eq => Rel::Eq,
        }
    }

    /// Whether the relation holds for a value that compares `order` to zero.
    fn holds(self, order: Ordering) -> bool {
        match self {
            Rel::Lt => order == Ordering::Less,
            Rel::Le => order != Ordering::Greater,
            Rel::Gt => order == Ordering::Greater,
            Rel::Ge => order != Ordering::Less,
            Rel::Eq => order == Ordering::Equal,
        }
    }
}

impl RealTerm {
    pub(super) fn constant(value: Rational) -> Self {
        RealTerm::Linear {
            symbol: None,
            coeff: Rational::zero(),
            offset: value,
        }
    }

    pub(super) fn of_float(fp: SymExpr, width: u32) -> Self {
        RealTerm::Linear {
            symbol: Some(RealSymbol { fp, width }),
            coeff: Rational::one(),
            offset: Rational::zero(),
        }
    }

    /// The value, when this is a plain constant.
    pub(super) fn as_constant(&self) -> Option<&Rational> {
        match self {
            RealTerm::Linear {
                symbol: None,
                offset,
                ..
            } => Some(offset),
            _ => None,
        }
    }

    fn leaves(&self) -> usize {
        match self {
            RealTerm::Linear { .. } => 1,
            RealTerm::Ite(_, t, f) => t.leaves() + f.leaves(),
        }
    }

    pub(super) fn checked(self) -> Result<Self, String> {
        if self.leaves() > MAX_LEAVES {
            return Err("a Real term has too many branches".into());
        }
        Ok(self)
    }

    pub(super) fn scale(&self, k: &Rational) -> Result<RealTerm, String> {
        match self {
            RealTerm::Linear {
                symbol,
                coeff,
                offset,
            } => {
                let coeff = coeff.times(k)?;
                let offset = offset.times(k)?;
                let symbol = if coeff.is_zero() {
                    None
                } else {
                    symbol.clone()
                };
                Ok(RealTerm::Linear {
                    symbol,
                    coeff,
                    offset,
                })
            }
            RealTerm::Ite(c, t, f) => Ok(RealTerm::Ite(
                c.clone(),
                Box::new(t.scale(k)?),
                Box::new(f.scale(k)?),
            )),
        }
    }

    pub(super) fn plus(&self, other: &RealTerm) -> Result<RealTerm, String> {
        match (self, other) {
            (RealTerm::Ite(c, t, f), z) => {
                RealTerm::Ite(c.clone(), Box::new(t.plus(z)?), Box::new(f.plus(z)?)).checked()
            }
            (z, RealTerm::Ite(c, t, f)) => {
                RealTerm::Ite(c.clone(), Box::new(z.plus(t)?), Box::new(z.plus(f)?)).checked()
            }
            (
                RealTerm::Linear {
                    symbol: a,
                    coeff: ca,
                    offset: oa,
                },
                RealTerm::Linear {
                    symbol: b,
                    coeff: cb,
                    offset: ob,
                },
            ) => {
                let symbol = match (a, b) {
                    (None, s) | (s, None) => s.clone(),
                    (Some(p), Some(q)) if p.fp == q.fp && p.width == q.width => Some(p.clone()),
                    _ => {
                        return Err("a Real term over two different fp.to_real terms is not \
                                    supported"
                            .into())
                    }
                };
                let coeff = ca.plus(cb)?;
                let symbol = if coeff.is_zero() { None } else { symbol };
                Ok(RealTerm::Linear {
                    symbol,
                    coeff,
                    offset: oa.plus(ob)?,
                })
            }
        }
    }

    pub(super) fn minus(&self, other: &RealTerm) -> Result<RealTerm, String> {
        self.plus(&other.scale(&Rational::one().negated())?)
    }

    pub(super) fn times(&self, other: &RealTerm) -> Result<RealTerm, String> {
        if let Some(k) = other.as_constant() {
            return self.scale(k);
        }
        if let Some(k) = self.as_constant() {
            return other.scale(k);
        }
        match (self, other) {
            (RealTerm::Ite(c, t, f), z) => {
                RealTerm::Ite(c.clone(), Box::new(t.times(z)?), Box::new(f.times(z)?)).checked()
            }
            (z, RealTerm::Ite(c, t, f)) => {
                RealTerm::Ite(c.clone(), Box::new(z.times(t)?), Box::new(z.times(f)?)).checked()
            }
            _ => Err("a product of two non-constant Reals is not supported".into()),
        }
    }

    pub(super) fn divided_by(&self, other: &RealTerm) -> Result<RealTerm, String> {
        let Some(k) = other.as_constant() else {
            return Err("division by a non-constant Real is not supported".into());
        };
        if k.is_zero() {
            // `(/ x 0)` is an uninterpreted function in SMT-LIB.
            return Err("division by zero is unspecified".into());
        }
        self.scale(&Rational::one().divided_by(k)?)
    }
}

/// What `fp.to_real` of a non-finite float is, per format and class
/// (`0` NaN, `1` `+oo`, `2` `-oo`): the constants it is compared with and,
/// for each `b`, the Booleans `u < b` and `u <= b`.
#[derive(Default)]
pub(super) struct Unspecified {
    classes: BTreeMap<(u32, u8), Vec<(Rational, SymExpr, SymExpr)>>,
}

impl Unspecified {
    /// The Booleans `u < b` and `u <= b` for this class.
    fn atoms(
        &mut self,
        width: u32,
        class: u8,
        b: &Rational,
        at: usize,
    ) -> Result<(SymExpr, SymExpr), ReadError> {
        let entries = self.classes.entry((width, class)).or_default();
        if let Some((_, lt, le)) = entries
            .iter()
            .find(|(known, ..)| known.compare(b) == Ordering::Equal)
        {
            return Ok((lt.clone(), le.clone()));
        }
        if entries.len() >= MAX_CONSTANTS {
            return error(at, "too many constants compared with an fp.to_real value");
        }
        let name = |what: &str| format!("fp.to_real!{width}!{class}!{}!{what}", entries.len());
        let (lt, le) = (
            SymExpr::new_var(&name("lt"), 1),
            SymExpr::new_var(&name("le"), 1),
        );
        entries.push((b.clone(), lt.clone(), le.clone()));
        Ok((lt, le))
    }

    /// The order a real has against the constants it was compared with:
    /// `u < b` implies `u <= b`, and `u <= b` implies `u < b'` for the next
    /// larger constant `b'`.
    pub(super) fn axioms(&self, assertions: &mut Vec<SymExpr>) {
        for entries in self.classes.values() {
            let mut sorted: Vec<_> = entries.iter().collect();
            sorted.sort_by(|a, b| a.0.compare(&b.0));
            for (i, (_, lt, le)) in sorted.iter().enumerate() {
                assertions.push(SymExpr::Or(
                    Box::new(SymExpr::new_not(lt.clone())),
                    Box::new(le.clone()),
                ));
                if let Some((_, next_lt, _)) = sorted.get(i + 1) {
                    assertions.push(SymExpr::Or(
                        Box::new(SymExpr::new_not(le.clone())),
                        Box::new(next_lt.clone()),
                    ));
                }
            }
        }
    }
}

/// `(eb, sb)` of a stored float width.
fn format_of(width: u32) -> (u32, u32) {
    match width {
        16 => (5, 11),
        32 => (8, 24),
        64 => (11, 53),
        80 => (15, 64),
        _ => (15, 113),
    }
}

fn boolean(value: bool) -> SymExpr {
    SymExpr::Const {
        val: u64::from(value),
        size: 1,
    }
}

impl Reader {
    /// `a ~ b` for two Real terms.
    pub(super) fn real_relation(
        &self,
        rel: Rel,
        a: &RealTerm,
        b: &RealTerm,
        at: usize,
    ) -> Result<SymExpr, ReadError> {
        let difference = a.minus(b).map_err(|message| ReadError {
            offset: at,
            message,
        })?;
        self.real_atom_tree(&difference, rel, at)
    }

    fn real_atom_tree(&self, term: &RealTerm, rel: Rel, at: usize) -> Result<SymExpr, ReadError> {
        match term {
            RealTerm::Ite(cond, t, f) => Ok(SymExpr::Ite {
                cond: Box::new(cond.clone()),
                t: Box::new(self.real_atom_tree(t, rel, at)?),
                f: Box::new(self.real_atom_tree(f, rel, at)?),
            }),
            RealTerm::Linear {
                symbol: None,
                offset,
                ..
            } => Ok(boolean(rel.holds(offset.compare(&Rational::zero())))),
            RealTerm::Linear {
                symbol: Some(symbol),
                coeff,
                offset,
            } => {
                // coeff * t + offset ~ 0, that is t ~' -offset / coeff.
                let bound = offset
                    .clone()
                    .negated()
                    .divided_by(coeff)
                    .map_err(|message| ReadError {
                        offset: at,
                        message,
                    })?;
                let rel = if coeff.neg { rel.flipped() } else { rel };
                self.float_against(symbol, &bound, rel, at)
            }
        }
    }

    /// `to_real(x) ~ b`, for a finite `x` by a float comparison and for an
    /// infinity or a NaN by the value that class stands for.
    fn float_against(
        &self,
        symbol: &RealSymbol,
        bound: &Rational,
        rel: Rel,
        at: usize,
    ) -> Result<SymExpr, ReadError> {
        let (x, width) = (&symbol.fp, symbol.width);
        let (eb, sb) = format_of(width);
        let unsupported = || ReadError {
            offset: at,
            message: format!("unsupported float width {width}"),
        };
        let is_nan = SymExpr::FIsNan(Box::new(x.clone()));
        let is_inf = SymExpr::new_fisinf(x.clone()).ok_or_else(unsupported)?;
        let finite = SymExpr::And(
            Box::new(SymExpr::new_not(is_nan.clone())),
            Box::new(SymExpr::new_not(is_inf.clone())),
        );

        let rounded = |mode: FpRounding| real_to_fp(bound, eb, sb, width, mode.expr(), at);
        let (down, up) = (rounded(FpRounding::Rtn)?, rounded(FpRounding::Rtp)?);
        let exact = bound.round_to_ieee(eb, sb, 3) == bound.round_to_ieee(eb, sb, 2);
        let lt = |a: &SymExpr, b: &SymExpr| SymExpr::FLt(Box::new(a.clone()), Box::new(b.clone()));
        let le = |a: &SymExpr, b: &SymExpr| SymExpr::FLe(Box::new(a.clone()), Box::new(b.clone()));
        let in_range = match rel {
            Rel::Lt => lt(x, &up),
            Rel::Le => le(x, &down),
            Rel::Gt => lt(&down, x),
            Rel::Ge => le(&up, x),
            Rel::Eq if exact => SymExpr::FEq(Box::new(x.clone()), Box::new(down)),
            Rel::Eq => boolean(false),
        };

        let sign = SymExpr::Extract {
            expr: Box::new(bitcast(x.clone(), false)),
            lsb: width - 1,
            size: 1,
        };
        let positive_infinity = SymExpr::And(Box::new(is_inf), Box::new(SymExpr::new_not(sign)));
        let mut classes = Vec::new();
        for class in 0..3u8 {
            let (below, at_most) = self
                .unspecified
                .borrow_mut()
                .atoms(width, class, bound, at)?;
            classes.push(match rel {
                Rel::Lt => below,
                Rel::Le => at_most,
                Rel::Gt => SymExpr::new_not(at_most),
                Rel::Ge => SymExpr::new_not(below),
                Rel::Eq => SymExpr::And(Box::new(at_most), Box::new(SymExpr::new_not(below))),
            });
        }
        let [nan, pos, neg]: [SymExpr; 3] = classes.try_into().expect("three classes");
        let unspecified = SymExpr::Ite {
            cond: Box::new(is_nan),
            t: Box::new(nan),
            f: Box::new(SymExpr::Ite {
                cond: Box::new(positive_infinity),
                t: Box::new(pos),
                f: Box::new(neg),
            }),
        };
        Ok(SymExpr::Ite {
            cond: Box::new(finite),
            t: Box::new(in_range),
            f: Box::new(unspecified),
        })
    }

    /// `+`, `-`, `*` and `/` over Reals.
    pub(super) fn real_arithmetic(
        &self,
        op: &str,
        args: &[Sexp],
        at: usize,
    ) -> Result<Term, ReadError> {
        let fail = |message: String| ReadError {
            offset: at,
            message,
        };
        let read = args
            .iter()
            .map(|arg| self.term(arg))
            .collect::<Result<Vec<_>, _>>()?;
        if read.iter().any(|term| matches!(term, Term::Arith(..))) {
            return self.arith_arithmetic(op, &read, at);
        }
        let mut terms = read.into_iter().zip(args).map(|(term, arg)| match term {
            Term::Real(real) => Ok(real),
            _ => error(arg.offset(), "expected a Real term"),
        });
        let Some(first) = terms.next() else {
            return error(at, format!("{op} takes arguments"));
        };
        let mut result = first?;
        let mut count = 1;
        for term in terms {
            let term = term?;
            count += 1;
            result = match op {
                "+" => result.plus(&term),
                "-" => result.minus(&term),
                "*" => result.times(&term),
                _ => result.divided_by(&term),
            }
            .map_err(fail)?;
        }
        if count == 1 {
            match op {
                "-" => result = result.scale(&Rational::one().negated()).map_err(fail)?,
                "+" | "*" | "/" => return error(at, format!("{op} takes two arguments")),
                _ => unreachable!(),
            }
        }
        Ok(Term::Real(result))
    }

    /// `<`, `<=`, `>`, `>=`, chained as SMT-LIB allows.
    pub(super) fn real_order(&self, op: &str, args: &[Sexp], at: usize) -> Result<Term, ReadError> {
        if args.len() < 2 || args.len() > 64 {
            return error(at, "relation arity outside 2..=64");
        }
        let rel = match op {
            "<" => Rel::Lt,
            "<=" => Rel::Le,
            ">" => Rel::Gt,
            _ => Rel::Ge,
        };
        let read = args
            .iter()
            .map(|arg| self.term(arg))
            .collect::<Result<Vec<_>, _>>()?;
        if read.iter().any(|term| matches!(term, Term::Arith(..))) {
            return self.arith_order(op, &read, at);
        }
        let terms = read
            .into_iter()
            .zip(args)
            .map(|(term, arg)| match term {
                Term::Real(real) => Ok(real),
                _ => error(arg.offset(), "expected a Real term"),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut result: Option<SymExpr> = None;
        for pair in terms.windows(2) {
            let atom = self.real_relation(rel, &pair[0], &pair[1], at)?;
            result = Some(match result {
                None => atom,
                Some(rest) => SymExpr::And(Box::new(rest), Box::new(atom)),
            });
        }
        Ok(Term::Bool(result.expect("two arguments")))
    }

    /// `((_ to_fp eb sb) rm r)` for a Real that is constant (or an `ite` of
    /// constants).
    pub(super) fn real_to_float(
        &self,
        real: &RealTerm,
        eb: u32,
        sb: u32,
        width: u32,
        rm: &SymExpr,
        at: usize,
    ) -> Result<SymExpr, ReadError> {
        match real {
            RealTerm::Linear {
                symbol: None,
                offset,
                ..
            } => real_to_fp(offset, eb, sb, width, rm.clone(), at),
            RealTerm::Ite(cond, t, f) => Ok(SymExpr::Ite {
                cond: Box::new(cond.clone()),
                t: Box::new(self.real_to_float(t, eb, sb, width, rm, at)?),
                f: Box::new(self.real_to_float(f, eb, sb, width, rm, at)?),
            }),
            RealTerm::Linear { .. } => error(
                at,
                "to_fp of a Real that depends on fp.to_real is not supported",
            ),
        }
    }
}
