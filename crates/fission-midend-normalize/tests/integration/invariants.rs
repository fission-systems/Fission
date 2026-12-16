//! Issue #1685: normalize's pure bit-vector rewrite rules, proved with
//! `fission-solver` (Alive2-style), with the DRAT/RUP certificate check on.
//!
//! # What a case proves
//!
//! A case builds a PreHIR expression that a rule's pattern matches, runs the
//! *real* public rule function on it (not a transcription of the rule), and
//! lowers both the input and the rewritten output to `SymExpr`. It then asks
//! `solve_pure_bv_certified` (`require_certificate: true`) whether
//! `pre ∧ lhs ≠ rhs` is satisfiable. `UnsatCertified` means the solver's
//! refutation was replayed by the independent RUP/DRAT checker: the rewrite is
//! sound at that width for those constants, for every value of the free
//! variables. `Sat` is a counterexample, which the case records (width and
//! inputs) instead of patching the rule (AGENTS.md: reproduce on a real row
//! first). Every case runs at every width the rule's guard admits, 1 to 64;
//! where a rule also reads constants out of the pattern (a shift amount, a
//! mask, a divisor) the constants are enumerated exhaustively up to 16 bits
//! and over a boundary set above that (see `params`).
//!
//! The certificate covers the CNF only (`TCB_SCOPE_STATEMENT`): the PreHIR to
//! `SymExpr` lowering below and the solver's bit-blasting are trusted. The
//! lowering is therefore written against one stated semantics, the one
//! normalize's own constant evaluator uses (`analysis/defuse.rs`,
//! `eval_binary`, `eval_unary`, `eval_cast_const`):
//!
//! - a constant `Const(v, ty)` is `v` modulo `2^bits(ty)`; `Bool` is 1 bit;
//! - `+ - * & | ^ <<`, unary `-` and `~` compute at the result width; an
//!   operand narrower than the result extends by its own signedness, a wider
//!   one is truncated (the modular operators only read low bits);
//! - `>>`, `>>s` read their left operand at its own width and narrow the
//!   result to the node's width ("C promotes, then narrows the result"); a
//!   shift by the width or more gives 0 (`>>s`: the sign fill), as p-code's
//!   `INT_RIGHT` / `INT_SRIGHT` do;
//! - `/` and `%` take their signedness from the node's type (`eval_binary`
//!   matches on `ty`) and need both operands at the result width;
//! - comparisons need equal operand widths; `!`, `&&`, `||` test against 0;
//! - a widening cast sign-extends only when both the source and the
//!   destination are signed, and zero-extends otherwise; narrowing truncates.
//!
//! A division or remainder by a nonzero constant is lowered *definitionally*
//! instead of through the solver's divider circuit, whose CNF made a single
//! 30-bit query take 15 s: fresh `q`, `r` with the division theorem
//! `a = q*d + r ∧ r <u d` in exact (2w+2)-bit arithmetic, the signed forms
//! reduced to an unsigned division of magnitudes (C truncation: the quotient
//! is negated when the signs differ, the remainder takes the dividend's sign,
//! `MIN / -1` wraps). Since `q` and `r` are then functions of `a`, this is the
//! same query; `definitional_division_matches_the_divider_circuit` checks the
//! encoding against the circuits exhaustively at small widths, and it is part
//! of the trusted lowering.
//!
//! The rewritten output may have a different width than the input (a rule
//! that returns a narrower operand, for instance); the two values are
//! compared at the wider width, each extended by its own signedness, which is
//! how a consumer reading the node's value sees it.
//!
//! The inventory of rules these cases come from, with their guards, and the
//! results of the first measurement are in
//! `docs/reports/2026-12-16-normalize-rewrite-rule-proofs.md`.

use fission_midend_core::ir::NirType;
use fission_midend_normalize::arith;
use fission_midend_normalize::{PreHirFunction, PreHirStmt, apply_rule_normalization};
use fission_midend_prehir::ir::{
    PreHirBinaryOp as B, PreHirBinding, PreHirExpr as E, PreHirLValue, PreHirUnaryOp as U,
};
use fission_midend_prehir::util::expr_type;
use fission_solver::ast::SymExpr;
use fission_solver::sat::{
    CertifiedQueryConfig, CertifiedVerdict, ProofCheckerLimits, solve_pure_bv_certified,
};
use fission_solver::{ModelValue, SatResult, Solver};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

// ── PreHIR builders ──────────────────────────────────────────────────────────

fn ity(bits: u32, signed: bool) -> NirType {
    NirType::Int { bits, signed }
}

fn ut(bits: u32) -> NirType {
    ity(bits, false)
}

fn st(bits: u32) -> NirType {
    ity(bits, true)
}

fn c(v: i64, ty: NirType) -> E {
    E::Const(v, ty)
}

fn bin(op: B, lhs: E, rhs: E, ty: NirType) -> E {
    E::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty,
    }
}

fn un(op: U, expr: E, ty: NirType) -> E {
    E::Unary {
        op,
        expr: Box::new(expr),
        ty,
    }
}

fn cast(ty: NirType, expr: E) -> E {
    E::Cast {
        ty,
        expr: Box::new(expr),
    }
}

/// A shift amount. Typed `u8` so that every amount these cases use (and the
/// sum `merge_consecutive_shifts` forms) fits its own type: a constant read
/// modulo its type's width would otherwise be a different amount.
fn amt(v: u32) -> E {
    c(i64::from(v), ut(8))
}

/// `2^bits - 1` as the `i64` a lifter stores (zero-extended at its width).
fn low_mask(bits: u32) -> i64 {
    if bits >= 64 {
        -1
    } else {
        ((1u64 << bits) - 1) as i64
    }
}

// ── PreHIR -> SymExpr lowering ───────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ty {
    bits: u32,
    signed: bool,
}

fn ty_of(ty: &NirType) -> Result<Ty, String> {
    match ty {
        NirType::Bool => Ok(Ty {
            bits: 1,
            signed: false,
        }),
        NirType::Int { bits, signed } if (1..=64).contains(bits) => Ok(Ty {
            bits: *bits,
            signed: *signed,
        }),
        other => Err(format!("type outside the stated semantics: {other:?}")),
    }
}

fn mask_u64(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

fn k(v: u64, bits: u32) -> SymExpr {
    SymExpr::Const {
        val: v & mask_u64(bits),
        size: bits,
    }
}

fn bx(e: SymExpr) -> Box<SymExpr> {
    Box::new(e)
}

fn extract(e: SymExpr, lsb: u32, size: u32) -> SymExpr {
    SymExpr::Extract {
        expr: bx(e),
        lsb,
        size,
    }
}

fn eq(a: SymExpr, b: SymExpr) -> SymExpr {
    SymExpr::Eq(bx(a), bx(b))
}

fn ite(cond: SymExpr, t: SymExpr, f: SymExpr) -> SymExpr {
    SymExpr::Ite {
        cond: bx(cond),
        t: bx(t),
        f: bx(f),
    }
}

/// `e` (of width `from`) at width `to`: truncate, or extend by `signed`.
fn resize(e: SymExpr, from: u32, to: u32, signed: bool) -> SymExpr {
    use std::cmp::Ordering::*;
    match to.cmp(&from) {
        Equal => e,
        Less => extract(e, 0, to),
        Greater => {
            let extra = to - from;
            let high = if signed {
                let sign = eq(extract(e.clone(), from - 1, 1), k(1, 1));
                ite(sign, k(u64::MAX, extra), k(0, extra))
            } else {
                k(0, extra)
            };
            SymExpr::Concat(bx(high), bx(e))
        }
    }
}

/// A 1-bit truth value at `bits` (zero-extended).
fn bool_at(b1: SymExpr, bits: u32) -> SymExpr {
    resize(b1, 1, bits, false)
}

/// The division theorem for the unsigned `a / d` at width `w` (see
/// `Vars::divide_by_constant`): `a = q*d + r` and `r < d`, in exact integer
/// arithmetic at `2w + 2` bits (no product or sum of these ranges wraps
/// there), with `q < 2^w` held in `w + 1` bits and `r` in `w` bits. For every
/// `a` exactly one `(q, r)` satisfies it.
fn division_definition(a: &SymExpr, q: &SymExpr, r: &SymExpr, d: u64, w: u32) -> Vec<SymExpr> {
    let wide = 2 * w + 2;
    let ext = |e: SymExpr, from: u32| resize(e, from, wide, false);
    let sum = SymExpr::Add(
        bx(SymExpr::Mul(bx(ext(q.clone(), w + 1)), bx(ext(k(d, w), w)))),
        bx(ext(r.clone(), w)),
    );
    vec![
        eq(extract(q.clone(), w, 1), k(0, 1)),
        eq(ext(a.clone(), w), sum),
        SymExpr::Ult(bx(r.clone()), bx(k(d, w))),
    ]
}

/// The free variables of one instance: name -> (declared type, solver var).
struct Vars {
    map: BTreeMap<String, (Ty, SymExpr)>,
    /// Definitions of the quotients and remainders a constant division
    /// introduced (see `divide_by_constant`); conjoined with every query.
    defs: RefCell<Vec<SymExpr>>,
    /// The divisions already introduced, so that `x / d` and `x % d` of the
    /// same `x` share one quotient and remainder, as they do in `eval_binary`.
    divisions: RefCell<HashMap<(SymExpr, u64, u32, bool), (SymExpr, SymExpr)>>,
    fresh: Cell<u32>,
    /// Lower a division by a nonzero constant through its definition instead
    /// of the solver's divider circuit (on unless a test turns it off).
    definitional_division: Cell<bool>,
}

impl Default for Vars {
    fn default() -> Self {
        Self {
            map: BTreeMap::new(),
            defs: RefCell::new(Vec::new()),
            divisions: RefCell::new(HashMap::new()),
            fresh: Cell::new(0),
            definitional_division: Cell::new(true),
        }
    }
}

impl Vars {
    /// Declare `name` with type `ty` and return the PreHIR reference to it.
    fn var(&mut self, name: &str, ty: NirType) -> E {
        let t = ty_of(&ty).expect("integer variable");
        self.map
            .entry(name.to_string())
            .or_insert_with(|| (t, SymExpr::new_var(name, t.bits)));
        E::Var(name.to_string())
    }

    fn sym(&self, name: &str) -> SymExpr {
        self.map[name].1.clone()
    }

    /// `a / d` and `a % d` at width `w` for a nonzero constant `d`, without
    /// the solver's divider circuit. Unsigned, the quotient and remainder are
    /// fresh variables pinned by the division theorem (`division_definition`):
    /// for every `a` exactly one pair satisfies it, so the definition
    /// constrains nothing but them and a proof under it is a proof for every
    /// `a`. Signed (truncating, as C and p-code's `INT_SDIV` divide), the
    /// division is that of the magnitudes, `|a|` held in `w + 1` bits, with
    /// the quotient negated when the signs differ and the remainder taking the
    /// dividend's sign; the low `w` bits of `MIN / -1` are then `MIN`, SMT-LIB's
    /// wrapped `bvsdiv`. `definitional_division_matches_the_divider_circuit`
    /// checks both against the solver's own circuits.
    ///
    /// The circuits are exact too, but a SAT proof through one grows
    /// exponentially with the width (an unsigned `x % 2^16` at 30 bits took
    /// 15 s); the definition makes a division by a constant linear.
    fn divide_by_constant(&self, a: SymExpr, d: u64, w: u32, signed: bool) -> (SymExpr, SymExpr) {
        let key = (a.clone(), d, w, signed);
        if let Some(found) = self.divisions.borrow().get(&key) {
            return found.clone();
        }
        let result = self.divide_by_constant_fresh(a, d, w, signed);
        self.divisions.borrow_mut().insert(key, result.clone());
        result
    }

    /// When a lowered product is `q * d` for a quotient `q = a / d` this
    /// lowering introduced, add `a - q*d ≡ r (mod 2^w)`: the division
    /// theorem truncated to the width, so a consequence of the definition
    /// (it holds for C's truncating signed division too, `MIN / -1`
    /// included; `definitional_division_matches_the_divider_circuit` checks
    /// it against the circuits). Stated over the very terms a lowered
    /// `a - (a / d) * d` builds, it lets the solver's structural hashing
    /// share them, instead of proving a narrow and a wide constant multiplier
    /// (or two adders) equal, which CDCL finds hard. Only added where such a
    /// product exists: everywhere else it is dead weight in the CNF.
    fn note_quotient_product(&self, x: &SymExpr, y: &SymExpr, product: &SymExpr, w: u32) {
        let congruences: Vec<SymExpr> = self
            .divisions
            .borrow()
            .iter()
            .filter(|((_, d, dw, _), (q, _))| {
                *dw == w && ((q == x && k(*d, w) == *y) || (q == y && k(*d, w) == *x))
            })
            .map(|((a, ..), (_, r))| {
                eq(SymExpr::Sub(bx(a.clone()), bx(product.clone())), r.clone())
            })
            .collect();
        self.defs.borrow_mut().extend(congruences);
    }

    fn divide_by_constant_fresh(
        &self,
        a: SymExpr,
        d: u64,
        w: u32,
        signed: bool,
    ) -> (SymExpr, SymExpr) {
        let unsigned_div = |a: SymExpr, d: u64, w: u32| {
            let id = self.fresh.get();
            self.fresh.set(id + 1);
            let q = SymExpr::new_var(&format!("q{id}"), w + 1);
            let r = SymExpr::new_var(&format!("r{id}"), w);
            self.defs
                .borrow_mut()
                .extend(division_definition(&a, &q, &r, d, w));
            (extract(q, 0, w), r)
        };
        if !signed {
            return unsigned_div(a, d, w);
        }
        let negative = |e: &SymExpr, bits: u32| eq(extract(e.clone(), bits - 1, 1), k(1, 1));
        let neg = |e: SymExpr, bits: u32| SymExpr::Sub(bx(k(0, bits)), bx(e));
        let (d_negative, d_magnitude) = {
            // The constant read as a signed `w`-bit value.
            let v = if w < 64 && d & (1u64 << (w - 1)) != 0 {
                d | !mask_u64(w)
            } else {
                d
            };
            let v = v as i64;
            (v < 0, v.unsigned_abs())
        };
        let wide = w + 1;
        let a_negative = negative(&a, w);
        let a_wide = resize(a, w, wide, true);
        let a_magnitude = ite(a_negative.clone(), neg(a_wide.clone(), wide), a_wide);
        let (uq, ur) = unsigned_div(a_magnitude, d_magnitude, wide);
        let q_negative = if d_negative {
            SymExpr::Xor(bx(a_negative.clone()), bx(k(1, 1)))
        } else {
            a_negative.clone()
        };
        let q = ite(eq(q_negative, k(1, 1)), neg(uq.clone(), wide), uq);
        let r = ite(a_negative, neg(ur.clone(), wide), ur);
        (extract(q, 0, w), extract(r, 0, w))
    }

    fn lower(&self, e: &E) -> Result<(SymExpr, Ty), String> {
        match e {
            E::Var(name) => self
                .map
                .get(name)
                .map(|(t, s)| (s.clone(), *t))
                .ok_or_else(|| format!("undeclared variable {name}")),
            E::Const(v, ty) => {
                let t = ty_of(ty)?;
                Ok((k(*v as u64, t.bits), t))
            }
            E::Cast { ty, expr } => {
                let t = ty_of(ty)?;
                let (s, from) = self.lower(expr)?;
                let signed = from.signed && t.signed;
                Ok((resize(s, from.bits, t.bits, signed), t))
            }
            E::Unary { op, expr, ty } => {
                let t = ty_of(ty)?;
                let (s, from) = self.lower(expr)?;
                let out = match op {
                    U::Neg => {
                        let a = resize(s, from.bits, t.bits, from.signed);
                        SymExpr::Sub(bx(k(0, t.bits)), bx(a))
                    }
                    U::BitNot => {
                        let a = resize(s, from.bits, t.bits, from.signed);
                        SymExpr::Xor(bx(a), bx(k(u64::MAX, t.bits)))
                    }
                    U::Not => bool_at(eq(s, k(0, from.bits)), t.bits),
                };
                Ok((out, t))
            }
            E::Binary { op, lhs, rhs, ty } => self.lower_binary(*op, lhs, rhs, ty),
            E::Select {
                cond,
                then_expr,
                else_expr,
                ty,
            } => {
                let t = ty_of(ty)?;
                let (cs, ct) = self.lower(cond)?;
                let (a, at) = self.lower(then_expr)?;
                let (b, bt) = self.lower(else_expr)?;
                let test = SymExpr::Neq(bx(cs), bx(k(0, ct.bits)));
                Ok((
                    ite(
                        test,
                        resize(a, at.bits, t.bits, at.signed),
                        resize(b, bt.bits, t.bits, bt.signed),
                    ),
                    t,
                ))
            }
            other => Err(format!(
                "expression outside the stated semantics: {other:?}"
            )),
        }
    }

    fn lower_binary(&self, op: B, lhs: &E, rhs: &E, ty: &NirType) -> Result<(SymExpr, Ty), String> {
        let t = ty_of(ty)?;
        let w = t.bits;
        let (a, at) = self.lower(lhs)?;
        let (b, bt) = self.lower(rhs)?;
        let at_w = |s: SymExpr, st: Ty| resize(s, st.bits, w, st.signed);
        let same_width = |what: &str| -> Result<(), String> {
            if at.bits == bt.bits {
                Ok(())
            } else {
                Err(format!(
                    "{what} of mixed operand widths {} and {}",
                    at.bits, bt.bits
                ))
            }
        };
        // A shift amount read at `width` bits, saturated so that an amount
        // wider than the shifted value still shifts everything out.
        let amount = |width: u32| -> SymExpr {
            if bt.bits <= width {
                resize(b.clone(), bt.bits, width, false)
            } else {
                let high = extract(b.clone(), width, bt.bits - width);
                ite(
                    eq(high, k(0, bt.bits - width)),
                    extract(b.clone(), 0, width),
                    k(u64::MAX, width),
                )
            }
        };
        let out = match op {
            B::Add => SymExpr::Add(bx(at_w(a, at)), bx(at_w(b, bt))),
            B::Sub => SymExpr::Sub(bx(at_w(a, at)), bx(at_w(b, bt))),
            B::Mul => {
                let (x, y) = (at_w(a, at), at_w(b, bt));
                let product = SymExpr::Mul(bx(x.clone()), bx(y.clone()));
                self.note_quotient_product(&x, &y, &product, w);
                product
            }
            B::And => SymExpr::And(bx(at_w(a, at)), bx(at_w(b, bt))),
            B::Or => SymExpr::Or(bx(at_w(a, at)), bx(at_w(b, bt))),
            B::Xor => SymExpr::Xor(bx(at_w(a, at)), bx(at_w(b, bt))),
            B::Shl => SymExpr::Shl(bx(at_w(a, at)), bx(amount(w))),
            B::Shr | B::Sar => {
                // Read the left operand at its own width when it is wider than
                // the node (then narrow); extend it first when it is narrower.
                let width = at.bits.max(w);
                let value = resize(a, at.bits, width, at.signed);
                let shifted = if op == B::Shr {
                    SymExpr::Lshr(bx(value), bx(amount(width)))
                } else {
                    SymExpr::Ashr(bx(value), bx(amount(width)))
                };
                resize(shifted, width, w, false)
            }
            B::Div | B::Mod => {
                if at.bits != w || bt.bits != w {
                    return Err(format!(
                        "{op:?} with operands of width {}/{} under a {w}-bit node",
                        at.bits, bt.bits
                    ));
                }
                if let SymExpr::Const { val, .. } = b
                    && val != 0
                    && self.definitional_division.get()
                {
                    let (q, r) = self.divide_by_constant(a, val, w, t.signed);
                    if op == B::Div { q } else { r }
                } else {
                    match (op, t.signed) {
                        (B::Div, false) => SymExpr::Udiv(bx(a), bx(b)),
                        (B::Div, true) => SymExpr::Sdiv(bx(a), bx(b)),
                        (_, false) => SymExpr::Urem(bx(a), bx(b)),
                        (_, true) => SymExpr::Srem(bx(a), bx(b)),
                    }
                }
            }
            B::Eq | B::Ne | B::Lt | B::Le | B::Gt | B::Ge | B::SLt | B::SLe | B::SGt | B::SGe => {
                same_width("comparison")?;
                let r = match op {
                    B::Eq => eq(a, b),
                    B::Ne => SymExpr::Neq(bx(a), bx(b)),
                    B::Lt => SymExpr::Ult(bx(a), bx(b)),
                    B::Le => SymExpr::Ule(bx(a), bx(b)),
                    B::Gt => SymExpr::Ult(bx(b), bx(a)),
                    B::Ge => SymExpr::Ule(bx(b), bx(a)),
                    B::SLt => SymExpr::Slt(bx(a), bx(b)),
                    B::SLe => SymExpr::Sle(bx(a), bx(b)),
                    B::SGt => SymExpr::Slt(bx(b), bx(a)),
                    _ => SymExpr::Sle(bx(b), bx(a)),
                };
                bool_at(r, w)
            }
            B::LogicalAnd | B::LogicalOr => {
                let na = SymExpr::Neq(bx(a), bx(k(0, at.bits)));
                let nb = SymExpr::Neq(bx(b), bx(k(0, bt.bits)));
                let r = if op == B::LogicalAnd {
                    SymExpr::And(bx(na), bx(nb))
                } else {
                    SymExpr::Or(bx(na), bx(nb))
                };
                bool_at(r, w)
            }
        };
        Ok((out, t))
    }
}

// ── Deciding one instance ────────────────────────────────────────────────────

/// How the input and the output of a rewrite are compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Compare {
    /// The values are equal (the default: an expression in value position).
    Value,
    /// Only truthiness is equal (an expression in condition position).
    Truth,
}

#[derive(Debug)]
enum Verdict {
    Proved,
    Counterexample(Vec<(String, u64)>),
    /// The solver could not decide, or the lowering refused an expression.
    Undecided(String),
}

fn decide(vars: &Vars, pre: &[SymExpr], lhs: &E, rhs: &E, compare: Compare) -> Verdict {
    let (l, lt) = match vars.lower(lhs) {
        Ok(v) => v,
        Err(e) => return Verdict::Undecided(format!("lhs: {e}")),
    };
    let (r, rt) = match vars.lower(rhs) {
        Ok(v) => v,
        Err(e) => return Verdict::Undecided(format!("rhs: {e}")),
    };
    let (lv, rv) = match compare {
        Compare::Value => {
            let width = lt.bits.max(rt.bits);
            (
                resize(l, lt.bits, width, lt.signed),
                resize(r, rt.bits, width, rt.signed),
            )
        }
        Compare::Truth => (
            SymExpr::Neq(bx(l), bx(k(0, lt.bits))),
            SymExpr::Neq(bx(r), bx(k(0, rt.bits))),
        ),
    };
    let differ = SymExpr::Neq(bx(lv.clone()), bx(rv.clone()));
    let mut assertions = pre.to_vec();
    assertions.extend(vars.defs.borrow().iter().cloned());
    assertions.push(differ);
    // The checker's default resource bound (20M propagations) is sized for
    // interactive queries; the 16-bit magic-division proofs replay past it.
    // Raising the bound changes no verdict: the same independent checker
    // still has to replay the whole refutation.
    let config = CertifiedQueryConfig {
        checker_limits: ProofCheckerLimits {
            max_steps: 20_000_000,
            max_propagations: 2_000_000_000,
        },
        ..CertifiedQueryConfig::default()
    };
    match solve_pure_bv_certified(&assertions, &[], &config) {
        CertifiedVerdict::UnsatCertified(cert) => {
            // The certificate was replayed inside `solve_pure_bv_certified`;
            // a report without a verified step would be a vacuous proof.
            assert!(
                cert.check_report.verified_add_steps > 0 || cert.drat_proof.is_empty(),
                "certificate without checked steps"
            );
            Verdict::Proved
        }
        CertifiedVerdict::Sat => Verdict::Counterexample(model(vars, &assertions, [&lv, &rv])),
        other => Verdict::Undecided(format!("{other:?}")),
    }
}

/// The values of the instance's variables in a model of `assertions`, and of
/// the two sides at the compared width: a counterexample must show the two
/// sides differing, or it is the harness that is wrong.
fn model(vars: &Vars, assertions: &[SymExpr], sides: [&SymExpr; 2]) -> Vec<(String, u64)> {
    let mut solver = Solver::new();
    for a in assertions {
        solver.assert(a.clone());
    }
    assert_eq!(
        solver.check_sat().expect("re-solve"),
        SatResult::Sat,
        "the certified path said Sat, the model path disagrees"
    );
    let mut read = |e: &SymExpr| {
        solver
            .eval_in_model(e)
            .map(ModelValue::raw_value)
            .expect("model value")
    };
    let mut out: Vec<(String, u64)> = vars
        .map
        .iter()
        .map(|(name, (_, s))| (name.clone(), read(s)))
        .collect();
    let (l, r) = (read(sides[0]), read(sides[1]));
    assert_ne!(l, r, "a counterexample whose sides agree: {out:?}");
    out.push(("lhs".to_string(), l));
    out.push(("rhs".to_string(), r));
    out
}

// ── The table ────────────────────────────────────────────────────────────────

/// One application of a rule: the pattern, its precondition and how the
/// rule is invoked.
struct Instance {
    vars: Vars,
    lhs: E,
    pre: Vec<SymExpr>,
    compare: Compare,
    /// A short label for reports (`k=3`, `mixed 32/64`, ...).
    label: String,
    /// The rule's own guard may decline this instance (its constants are a
    /// sweep that crosses the guard); declining is then not a failure.
    optional: bool,
}

impl Instance {
    fn new(vars: Vars, lhs: E, label: impl Into<String>) -> Self {
        Self {
            vars,
            lhs,
            pre: Vec::new(),
            compare: Compare::Value,
            label: label.into(),
            optional: false,
        }
    }

    fn with_pre(mut self, pre: SymExpr) -> Self {
        self.pre.push(pre);
        self
    }

    fn truth(mut self) -> Self {
        self.compare = Compare::Truth;
        self
    }

    fn optional(mut self) -> Self {
        self.optional = true;
        self
    }
}

/// What the measurement is expected to find for one instance. A case whose
/// rule has a known counterexample records it here, so that a change to the
/// rule (a fix, or a new defect) shows up as a failing test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    Proved,
    Counterexample,
}

struct Case {
    /// The rule function (or `Rule` impl) and its file.
    rule: &'static str,
    /// `lhs -> rhs` with the guard, as the inventory states it.
    statement: &'static str,
    /// Widths the rule's guard admits.
    widths: std::ops::RangeInclusive<u32>,
    instances: fn(u32) -> Vec<Instance>,
    apply: fn(&Instance) -> Option<E>,
    expect: fn(u32, &str) -> Expect,
}

fn always_proved(_: u32, _: &str) -> Expect {
    Expect::Proved
}

/// The constants a rule reads out of its pattern: every value in `range`
/// while the width is at most 16 bits. Above that, the two ends by default,
/// and with `FISSION_RULE_PROOF_SWEEP=full` (the sweep the
/// report cites) also their neighbours and the byte boundaries.
fn params(w: u32, range: std::ops::RangeInclusive<u32>) -> Vec<u32> {
    let (lo, hi) = (*range.start(), *range.end());
    if lo > hi {
        return Vec::new();
    }
    if w <= 16 {
        return (lo..=hi).collect();
    }
    let full = std::env::var("FISSION_RULE_PROOF_SWEEP").is_ok_and(|v| v == "full");
    let mut picks = vec![lo, hi];
    if full {
        picks.extend([
            lo + 1,
            lo + 2,
            w / 2 - 1,
            w / 2,
            w / 2 + 1,
            8,
            16,
            24,
            31,
            32,
            33,
            48,
            hi - 2,
            hi - 1,
        ]);
    }
    let mut out: Vec<u32> = picks
        .into_iter()
        .filter(|v| (lo..=hi).contains(v))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Run `apply_rule_normalization` (the `rule_normalizer.rs` rules, to their
/// fixpoint) on `out = lhs`, with every variable declared at its type so the
/// bool-domain guard (`is_bool_expr`) can read it.
fn via_rule_normalizer(inst: &Instance) -> Option<E> {
    let locals = inst
        .vars
        .map
        .iter()
        .map(|(name, (t, _))| PreHirBinding {
            name: name.clone(),
            ty: if t.bits == 1 && !t.signed {
                NirType::Bool
            } else {
                ity(t.bits, t.signed)
            },
            surface_type_name: None,
            origin: None,
            initializer: None,
        })
        .collect();
    let mut func = PreHirFunction {
        name: "rule_proof".to_string(),
        locals,
        body: vec![PreHirStmt::Assign {
            lhs: PreHirLValue::Var("out".to_string()),
            rhs: inst.lhs.clone(),
            origin: Default::default(),
        }],
        ..Default::default()
    };
    if !apply_rule_normalization(&mut func) {
        return None;
    }
    match func.body.into_iter().next() {
        Some(PreHirStmt::Assign { rhs, .. }) => Some(rhs),
        _ => None,
    }
}

fn one_var(w: u32, signed: bool) -> (Vars, E) {
    let mut v = Vars::default();
    let x = v.var("x", ity(w, signed));
    (v, x)
}

/// `instances` that build the same one-variable pattern from a list of
/// `(label, builder)` pairs at width `w`.
fn each(w: u32, signed: bool, builders: &[(&str, fn(u32, E) -> E)]) -> Vec<Instance> {
    builders
        .iter()
        .map(|(label, build)| {
            let (v, x) = one_var(w, signed);
            Instance::new(v, build(w, x), *label)
        })
        .collect()
}

fn via_magic_division(inst: &Instance) -> Option<E> {
    let locals = inst
        .vars
        .map
        .iter()
        .map(|(name, (t, _))| PreHirBinding {
            name: name.clone(),
            ty: ity(t.bits, t.signed),
            surface_type_name: None,
            origin: None,
            initializer: None,
        })
        .chain(std::iter::once(PreHirBinding {
            name: "q".to_string(),
            ty: expr_type(&inst.lhs),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }))
        .collect();
    let mut func = PreHirFunction {
        name: "magic_proof".to_string(),
        locals,
        body: vec![PreHirStmt::Assign {
            lhs: PreHirLValue::Var("q".to_string()),
            rhs: inst.lhs.clone(),
            origin: Default::default(),
        }],
        ..Default::default()
    };
    if !arith::magic_div::recognize_magic_division_in_function(&mut func) {
        return None;
    }
    match func.body.into_iter().next() {
        Some(PreHirStmt::Assign { rhs, .. }) => Some(rhs),
        _ => None,
    }
}

/// `ceil(2^n / d)`.
fn magic_multiplier(n: u32, d: u64) -> u128 {
    (1u128 << n).div_ceil(u128::from(d))
}

fn cases() -> Vec<Case> {
    vec![
        // ── rule_normalizer.rs (through `apply_rule_normalization`) ─────
        Case {
            rule: "RuleSimplifyDoubleNegation (BitNot)",
            statement: "~~x -> x",
            widths: 1..=64,
            instances: |w| {
                each(
                    w,
                    false,
                    &[("", |w, x| un(U::BitNot, un(U::BitNot, x, ut(w)), ut(w)))],
                )
            },
            apply: via_rule_normalizer,
            expect: always_proved,
        },
        Case {
            rule: "RuleSimplifyDoubleNegation (Not), value",
            statement: "!!x -> x  (no bool-domain guard)",
            widths: 1..=64,
            instances: |w| {
                let mut out = each(
                    w,
                    false,
                    &[("", |_, x| {
                        un(U::Not, un(U::Not, x, NirType::Bool), NirType::Bool)
                    })],
                );
                // Under the guard the rule lacks, the rewrite holds.
                let (v, x) = one_var(w, false);
                let pre = SymExpr::Ule(bx(v.sym("x")), bx(k(1, w)));
                let lhs = un(U::Not, un(U::Not, x, NirType::Bool), NirType::Bool);
                out.push(Instance::new(v, lhs, "pre x <= 1").with_pre(pre));
                out
            },
            apply: via_rule_normalizer,
            // `!!x` is 0 or 1; it is `x` only when `x` is.
            expect: |w, label| {
                if w == 1 || label == "pre x <= 1" {
                    Expect::Proved
                } else {
                    Expect::Counterexample
                }
            },
        },
        Case {
            rule: "RuleSimplifyDoubleNegation (Not), truth",
            statement: "!!x -> x  read as a condition",
            widths: 1..=64,
            instances: |w| {
                each(
                    w,
                    false,
                    &[("", |_, x| {
                        un(U::Not, un(U::Not, x, NirType::Bool), NirType::Bool)
                    })],
                )
                .into_iter()
                .map(Instance::truth)
                .collect()
            },
            apply: via_rule_normalizer,
            expect: always_proved,
        },
        Case {
            rule: "RuleLogicalIdentities (bool guard)",
            statement: "b && c -> b (c != 0), b || 0 -> b; b: Bool",
            widths: 1..=1,
            instances: |_| {
                let pats: [(&str, fn(E) -> E); 5] = [
                    ("b && 1", |b| {
                        bin(B::LogicalAnd, b, c(1, NirType::Bool), NirType::Bool)
                    }),
                    ("1 && b", |b| {
                        bin(B::LogicalAnd, c(1, NirType::Bool), b, NirType::Bool)
                    }),
                    ("b && 7", |b| {
                        bin(B::LogicalAnd, b, c(7, ut(8)), NirType::Bool)
                    }),
                    ("b || 0", |b| {
                        bin(B::LogicalOr, b, c(0, NirType::Bool), NirType::Bool)
                    }),
                    ("0 || b", |b| {
                        bin(B::LogicalOr, c(0, NirType::Bool), b, NirType::Bool)
                    }),
                ];
                pats.iter()
                    .map(|(label, build)| {
                        let mut v = Vars::default();
                        let b = v.var("b", ut(1));
                        Instance::new(v, build(b), *label)
                    })
                    .collect()
            },
            apply: via_rule_normalizer,
            expect: always_proved,
        },
        Case {
            rule: "RuleLogicalIdentities (absorbing constants)",
            statement: "x && 0 -> 0, x || c -> 1 (c != 0)",
            widths: 1..=64,
            instances: |w| {
                each(
                    w,
                    false,
                    &[
                        ("x && 0", |_, x| {
                            bin(B::LogicalAnd, x, c(0, NirType::Bool), NirType::Bool)
                        }),
                        ("x || 3", |_, x| {
                            bin(B::LogicalOr, x, c(3, ut(8)), NirType::Bool)
                        }),
                    ],
                )
            },
            apply: via_rule_normalizer,
            expect: always_proved,
        },
        Case {
            rule: "RuleSimplifyMulToShl",
            statement: "x * 2 -> x << 1",
            widths: 1..=64,
            instances: |w| {
                each(
                    w,
                    false,
                    &[
                        ("x*2", |w, x| bin(B::Mul, x, c(2, ut(w)), ut(w))),
                        ("2*x", |w, x| bin(B::Mul, c(2, ut(w)), x, ut(w))),
                    ],
                )
            },
            apply: via_rule_normalizer,
            expect: always_proved,
        },
        Case {
            rule: "RuleBitwiseIdentities",
            statement: "x & 0 -> 0, x & -1 -> x, x | 0 -> x, x ^ 0 -> x",
            widths: 1..=64,
            instances: |w| {
                each(
                    w,
                    false,
                    &[
                        ("x & 0", |w, x| bin(B::And, x, c(0, ut(w)), ut(w))),
                        ("0 & x", |w, x| bin(B::And, c(0, ut(w)), x, ut(w))),
                        ("x & -1", |w, x| bin(B::And, x, c(-1, ut(w)), ut(w))),
                        ("-1 & x", |w, x| bin(B::And, c(-1, ut(w)), x, ut(w))),
                        ("x | 0", |w, x| bin(B::Or, x, c(0, ut(w)), ut(w))),
                        ("x ^ 0", |w, x| bin(B::Xor, c(0, ut(w)), x, ut(w))),
                    ],
                )
            },
            apply: via_rule_normalizer,
            expect: always_proved,
        },
        Case {
            rule: "RuleFoldConstants (identities)",
            statement: "x + 0 -> x, x - 0 -> x, x * 1 -> x, x * 0 -> 0",
            widths: 1..=64,
            instances: |w| {
                let mut out = each(
                    w,
                    false,
                    &[
                        ("x + 0", |w, x| bin(B::Add, x, c(0, ut(w)), ut(w))),
                        ("0 + x", |w, x| bin(B::Add, c(0, ut(w)), x, ut(w))),
                        ("x - 0", |w, x| bin(B::Sub, x, c(0, ut(w)), ut(w))),
                        ("x * 1", |w, x| bin(B::Mul, x, c(1, ut(w)), ut(w))),
                        ("x * 0", |w, x| bin(B::Mul, c(0, ut(w)), x, ut(w))),
                    ],
                );
                // `identity_operand` keeps a re-signing cast.
                out.extend(each(
                    w,
                    true,
                    &[("(uint)x - 0 : int", |w, x| {
                        bin(B::Sub, cast(ut(w), x), c(0, ut(w)), st(w))
                    })],
                ));
                out
            },
            apply: via_rule_normalizer,
            expect: always_proved,
        },
        Case {
            rule: "RuleFoldConstants (C1 op C2)",
            statement: "C1 op C2 -> fold in i64 (no width/sign reading)",
            widths: 2..=64,
            instances: |w| {
                let v = Vars::default;
                let mut out = Vec::new();
                // Canonical operands: an unsigned constant zero-extended, a
                // signed one sign-extended (`-7`), below 2^63.
                if (3..64).contains(&w) {
                    out.push(Instance::new(
                        v(),
                        bin(B::Div, c(low_mask(w) - 6, ut(w)), c(2, ut(w)), ut(w)),
                        "canonical u / 2",
                    ));
                }
                if w >= 4 {
                    out.push(Instance::new(
                        v(),
                        bin(B::Div, c(-7, st(w)), c(2, st(w)), st(w)),
                        "canonical s / 2",
                    ));
                    out.push(Instance::new(
                        v(),
                        bin(B::Mod, c(-7, st(w)), c(2, st(w)), st(w)),
                        "canonical s % 2",
                    ));
                }
                // `Add` folds without narrowing to the width, so its result
                // is not a canonical operand for the `Div` fold above it:
                // `(2^w - 1 + 1) / 2` folds to `2^(w-1)`, but is `0 / 2`.
                if w < 64 {
                    out.push(Instance::new(
                        v(),
                        bin(
                            B::Div,
                            bin(B::Add, c(low_mask(w), ut(w)), c(1, ut(w)), ut(w)),
                            c(2, ut(w)),
                            ut(w),
                        ),
                        "chained (2^w-1 + 1) / 2",
                    ));
                }
                // A u64 constant at or above 2^63 is a negative `i64`, and the
                // fold divides it as one.
                if w == 64 {
                    out.push(Instance::new(
                        v(),
                        bin(B::Div, c(-6, ut(64)), c(2, ut(64)), ut(64)),
                        "u64 (2^64-6) / 2",
                    ));
                }
                // A signed constant stored zero-extended (the lifter's form)
                // divides as a positive number.
                if (4..64).contains(&w) {
                    out.push(Instance::new(
                        v(),
                        bin(B::Div, c(low_mask(w) - 6, st(w)), c(2, st(w)), st(w)),
                        "zero-extended s / 2",
                    ));
                }
                out
            },
            apply: via_rule_normalizer,
            expect: |_, label| {
                if label.starts_with("canonical") {
                    Expect::Proved
                } else {
                    Expect::Counterexample
                }
            },
        },
        // ── arith/simplify_algebraic.rs ─────────────────────────────────
        Case {
            rule: "simplify_negated_const",
            statement: "x + c -> x - (2^w - c), x - c -> x + (2^w - c); c negative at width w",
            widths: 1..=64,
            instances: |w| {
                let mut consts: Vec<i64> = vec![-1];
                if w >= 2 {
                    consts.push(-(low_mask(w - 1)));
                }
                if (2..64).contains(&w) {
                    let half = 1i64 << (w - 1);
                    consts.extend([half + 1, low_mask(w), half + half / 2 + 1]);
                }
                // Negative (the lifter's sign-extended form) or within the width.
                consts.retain(|cv| *cv < 0 || w == 64 || *cv <= low_mask(w));
                consts.sort_unstable();
                consts.dedup();
                let mut out = Vec::new();
                for cv in consts {
                    for form in 0..3 {
                        let (v, x) = one_var(w, false);
                        let lhs = match form {
                            0 => bin(B::Add, x, c(cv, ut(w)), ut(w)),
                            1 => bin(B::Add, c(cv, ut(w)), x, ut(w)),
                            _ => bin(B::Sub, x, c(cv, ut(w)), ut(w)),
                        };
                        out.push(Instance::new(v, lhs, format!("form {form}, c={cv:#x}")));
                    }
                }
                out
            },
            apply: |i| arith::simplify_negated_const(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "simplify_double_add",
            statement: "x + x -> x * 2 (integer type)",
            widths: 1..=64,
            instances: |w| {
                let mut out = each(w, false, &[("u", |w, x| bin(B::Add, x.clone(), x, ut(w)))]);
                out.extend(each(
                    w,
                    true,
                    &[("s", |w, x| bin(B::Add, x.clone(), x, st(w)))],
                ));
                out
            },
            apply: |i| arith::simplify_double_add(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "simplify_factor_common_mul",
            statement: "x + x*c -> x*(c+1) (same width)",
            widths: 1..=64,
            instances: |w| {
                let mut out = Vec::new();
                // `c + 1` must fit `i64`: the rule declines (checked add) otherwise.
                for cv in [3, low_mask(w), -1, i64::MAX - 1]
                    .into_iter()
                    .filter(|cv| *cv < i64::MAX)
                {
                    for form in 0..2 {
                        let (v, x) = one_var(w, false);
                        let lhs = if form == 0 {
                            bin(
                                B::Add,
                                x.clone(),
                                bin(B::Mul, x, c(cv, ut(w)), ut(w)),
                                ut(w),
                            )
                        } else {
                            bin(
                                B::Add,
                                bin(B::Mul, c(cv, ut(w)), x.clone(), ut(w)),
                                x,
                                ut(w),
                            )
                        };
                        out.push(Instance::new(v, lhs, format!("form {form}, c={cv:#x}")));
                    }
                }
                out
            },
            apply: |i| arith::simplify_factor_common_mul(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "simplify_distribute_common_factor",
            statement: "a*c1 + a*c2 -> a*(c1+c2), products at the Add's width",
            widths: 1..=64,
            instances: |w| {
                [(2, 3), (low_mask(w), 1), (i64::MAX / 2, i64::MAX / 2)]
                    .into_iter()
                    // `c1 + c2` must fit `i64`: the rule declines otherwise.
                    .filter(|(c1, c2): &(i64, i64)| c1.checked_add(*c2).is_some())
                    .map(|(c1, c2)| {
                        let (v, a) = one_var(w, false);
                        let lhs = bin(
                            B::Add,
                            bin(B::Mul, a.clone(), c(c1, ut(w)), ut(w)),
                            bin(B::Mul, c(c2, ut(w)), a, ut(w)),
                            ut(w),
                        );
                        Instance::new(v, lhs, format!("c1={c1:#x} c2={c2:#x}"))
                    })
                    .collect()
            },
            apply: |i| arith::simplify_distribute_common_factor(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "simplify_distribute_common_factor (mixed width)",
            statement: "(uN)(a*c1) + (uN)(a*c2) : uM -> a*(c1+c2) : uM, N < M (no width guard)",
            widths: 1..=63,
            instances: |w| {
                let mut wides = vec![64u32];
                if 2 * w < 64 {
                    wides.push(2 * w);
                }
                wides
                    .into_iter()
                    .map(|wide| {
                        let (v, a) = one_var(w, false);
                        let lhs = bin(
                            B::Add,
                            bin(B::Mul, a.clone(), c(2, ut(w)), ut(w)),
                            bin(B::Mul, a, c(3, ut(w)), ut(w)),
                            ut(wide),
                        );
                        Instance::new(v, lhs, format!("products u{w}, sum u{wide}"))
                    })
                    .collect()
            },
            apply: |i| arith::simplify_distribute_common_factor(&i.lhs),
            // At one bit `2 + 3 = 5` is `1 = 0 + 1` again: no counterexample.
            expect: |w, _| {
                if w == 1 {
                    Expect::Proved
                } else {
                    Expect::Counterexample
                }
            },
        },
        Case {
            rule: "simplify_nested_adds_subs",
            statement: "(a ± c1) ± c2 -> a ± (c1 ∘ c2) (same width)",
            widths: 1..=64,
            instances: |w| {
                let mut out = Vec::new();
                let half = if w >= 2 { 1i64 << ((w - 1).min(62)) } else { 1 };
                for (c1, c2) in [(low_mask(w), 1), (1, low_mask(w)), (half, half), (5, 9)] {
                    for (inner, outer) in [
                        (B::Add, B::Add),
                        (B::Sub, B::Add),
                        (B::Add, B::Sub),
                        (B::Sub, B::Sub),
                    ] {
                        let (v, a) = one_var(w, false);
                        let lhs = bin(
                            outer,
                            bin(inner, a, c(c1, ut(w)), ut(w)),
                            c(c2, ut(w)),
                            ut(w),
                        );
                        out.push(
                            Instance::new(
                                v,
                                lhs,
                                format!("(a {inner:?} {c1:#x}) {outer:?} {c2:#x}"),
                            )
                            .optional(),
                        );
                    }
                }
                out
            },
            apply: |i| arith::simplify_nested_adds_subs(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "simplify_collect_mul_terms",
            statement: "a*c1 ± a*c2 -> a*(c1 ± c2), a*c1 ± a -> a*(c1 ± 1)",
            widths: 1..=64,
            instances: |w| {
                let mut out = Vec::new();
                for (c1, c2) in [(7, 3), (3, 7), (low_mask(w), 2)] {
                    for op in [B::Add, B::Sub] {
                        // The rule declines (checked arithmetic) when the
                        // combined coefficient overflows `i64`.
                        let fits = |c2: i64| {
                            if op == B::Add {
                                c1.checked_add(c2)
                            } else {
                                c1.checked_sub(c2)
                            }
                            .is_some()
                        };
                        let (v, a) = one_var(w, false);
                        let lhs = bin(
                            op,
                            bin(B::Mul, a.clone(), c(c1, ut(w)), ut(w)),
                            bin(B::Mul, a, c(c2, ut(w)), ut(w)),
                            ut(w),
                        );
                        let inst = Instance::new(v, lhs, format!("a*{c1:#x} {op:?} a*{c2:#x}"));
                        out.push(if fits(c2) { inst } else { inst.optional() });
                        let (v, a) = one_var(w, false);
                        let lhs = bin(op, bin(B::Mul, a.clone(), c(c1, ut(w)), ut(w)), a, ut(w));
                        let inst = Instance::new(v, lhs, format!("a*{c1:#x} {op:?} a"));
                        out.push(if fits(1) { inst } else { inst.optional() });
                    }
                }
                out
            },
            apply: |i| arith::simplify_collect_mul_terms(&i.lhs),
            expect: always_proved,
        },
        // ── arith/cleanup_shifts.rs ─────────────────────────────────────
        Case {
            rule: "cleanup_arithmetic_wrappers (identities)",
            statement: "x/1, x%1 -> 0, x<<0, x>>0, x>>s0, x|0, x^0, x&x, x|x, x^x -> 0, (int)x == 0",
            widths: 1..=64,
            instances: |w| {
                let mut out = each(
                    w,
                    false,
                    &[
                        ("x / 1 (u)", |w, x| bin(B::Div, x, c(1, ut(w)), ut(w))),
                        ("x % 1 (u)", |w, x| {
                            bin(B::Mod, cast(ut(w), x), c(1, ut(w)), ut(w))
                        }),
                        ("x << 0", |w, x| bin(B::Shl, x, c(0, ut(w)), ut(w))),
                        ("x >> 0", |w, x| bin(B::Shr, x, c(0, ut(w)), ut(w))),
                        ("x | 0", |w, x| bin(B::Or, x, c(0, ut(w)), ut(w))),
                        ("0 ^ x", |w, x| bin(B::Xor, c(0, ut(w)), x, ut(w))),
                        ("x & x", |w, x| bin(B::And, x.clone(), x, ut(w))),
                        ("x | x", |w, x| bin(B::Or, x.clone(), x, ut(w))),
                        ("x ^ x", |w, x| {
                            bin(B::Xor, cast(ut(w), x.clone()), cast(ut(w), x), ut(w))
                        }),
                        ("(int)x == 0", |w, x| {
                            bin(
                                B::Eq,
                                cast(st(w), cast(ut(w), x)),
                                c(0, st(w)),
                                NirType::Bool,
                            )
                        }),
                    ],
                );
                out.extend(each(
                    w,
                    true,
                    &[
                        ("x / 1 (s)", |w, x| bin(B::Div, x, c(1, st(w)), st(w))),
                        ("x % 1 (s)", |w, x| {
                            bin(B::Mod, cast(st(w), x), c(1, st(w)), st(w))
                        }),
                        ("x >>s 0", |w, x| bin(B::Sar, x, c(0, st(w)), st(w))),
                    ],
                ));
                out
            },
            apply: |i| arith::cleanup_arithmetic_wrappers(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "cleanup_arithmetic_wrappers (bool test)",
            statement: "((bool)b & 1) != 0 -> (bool)b",
            widths: 1..=1,
            instances: |_| {
                let mut v = Vars::default();
                let b = v.var("b", ut(1));
                let lhs = bin(
                    B::Ne,
                    bin(
                        B::And,
                        cast(NirType::Bool, b),
                        c(1, NirType::Bool),
                        NirType::Bool,
                    ),
                    c(0, NirType::Bool),
                    NirType::Bool,
                );
                vec![Instance::new(v, lhs, "")]
            },
            apply: |i| arith::cleanup_arithmetic_wrappers(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "cleanup_arithmetic_wrappers (full mask)",
            statement: "(uN)x & (2^N - 1) : uM -> (uN)x, M >= N, unsigned operand only",
            widths: 1..=63,
            instances: |w| {
                let mut out = Vec::new();
                for wide in [w, 64] {
                    for swap in [false, true] {
                        let (v, x) = one_var(w, false);
                        let (a, m) = (cast(ut(w), x), c(low_mask(w), ut(wide)));
                        let lhs = if swap {
                            bin(B::And, m, a, ut(wide))
                        } else {
                            bin(B::And, a, m, ut(wide))
                        };
                        out.push(Instance::new(
                            v,
                            lhs,
                            format!("u{w} in u{wide}, swap={swap}"),
                        ));
                    }
                }
                out
            },
            apply: |i| arith::cleanup_arithmetic_wrappers(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "simplify_subpiece_chain",
            statement: "(uN)((uM)x >> K) -> 0 if K >= bits(x), else (uN)(x >> K); x unsigned, M >= bits(x)",
            widths: 1..=63,
            instances: |w| {
                let mut out = Vec::new();
                for mid in [w, 64] {
                    for kk in params(w, 0..=(w + 2).min(63)) {
                        let (v, x) = one_var(w, false);
                        // The source must carry its type: a bare `Var` reads as `Unknown`.
                        let lhs = cast(
                            ut(w),
                            bin(B::Shr, cast(ut(mid), cast(ut(w), x)), amt(kk), ut(mid)),
                        );
                        out.push(Instance::new(v, lhs, format!("mid=u{mid} K={kk}")));
                    }
                }
                out
            },
            apply: |i| arith::simplify_subpiece_chain(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "merge_consecutive_shifts",
            statement: "(x >> k1) >> k2 -> x >> (k1+k2), or 0 when k1+k2 >= 64",
            widths: 1..=64,
            instances: |w| {
                let ks: Vec<u32> = [0, 1, w / 2, w.saturating_sub(1), w, w + 3, 40, 63]
                    .into_iter()
                    .filter(|k| *k <= 63)
                    .collect();
                let mut out = Vec::new();
                for &k1 in &ks {
                    for &k2 in &ks {
                        let (v, x) = one_var(w, false);
                        let lhs = bin(B::Shr, bin(B::Shr, x, amt(k1), ut(w)), amt(k2), ut(w));
                        out.push(Instance::new(v, lhs, format!("k1={k1} k2={k2}")));
                    }
                }
                out
            },
            apply: |i| arith::merge_consecutive_shifts(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "merge_consecutive_shifts (narrower inner shift)",
            statement: "((x >> 1) : uN) >> 1 : uM -> x >> 2 : uM, N < M (inner type unread)",
            widths: 2..=64,
            instances: |w| {
                let narrow = w / 2;
                let (v, x) = one_var(w, false);
                let lhs = bin(B::Shr, bin(B::Shr, x, amt(1), ut(narrow)), amt(1), ut(w));
                vec![Instance::new(
                    v,
                    lhs,
                    format!("inner u{narrow}, outer u{w}"),
                )]
            },
            apply: |i| arith::merge_consecutive_shifts(&i.lhs),
            // The low `narrow - 1` result bits agree; `x >> 2` has more.
            expect: |w, _| {
                if w >= 3 {
                    Expect::Counterexample
                } else {
                    Expect::Proved
                }
            },
        },
        // ── arith/concat_subpiece.rs ────────────────────────────────────
        Case {
            rule: "recognize_humpty_dumpty_or",
            statement: "((x >> n) << n) | (x & (2^n - 1)) -> x, >> logical or arithmetic, 1 <= n < 64",
            widths: 1..=64,
            instances: |w| {
                let mut out = Vec::new();
                for n in params(w, 1..=(w + 1).min(63)) {
                    for (signed, shr) in [(false, B::Shr), (true, B::Sar)] {
                        let (v, x) = one_var(w, signed);
                        let t = ity(w, signed);
                        let n_c = amt(n);
                        let high = bin(
                            B::Shl,
                            bin(shr, x.clone(), n_c.clone(), t.clone()),
                            n_c,
                            t.clone(),
                        );
                        let low = bin(B::And, x, c(low_mask(n), t.clone()), t.clone());
                        out.push(Instance::new(
                            v,
                            bin(B::Or, high, low, t),
                            format!("n={n} {shr:?}"),
                        ));
                    }
                }
                out
            },
            apply: |i| arith::recognize_humpty_dumpty_or(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "recognize_dumpty_hump_late",
            statement: "(x & m) << n -> ((uW)x) << n when m keeps the low W-n bits",
            widths: 2..=64,
            instances: |w| {
                let mut out = Vec::new();
                for n in params(w, 1..=w - 1) {
                    let keep = low_mask(w - n);
                    let top = if w == 64 { i64::MIN } else { 1i64 << (w - 1) };
                    for m in [keep, low_mask(w), keep | top] {
                        let (v, x) = one_var(w, false);
                        let lhs = bin(
                            B::Shl,
                            bin(B::And, x, c(m, ut(w)), ut(w)),
                            c(i64::from(n), ut(w)),
                            ut(w),
                        );
                        out.push(Instance::new(v, lhs, format!("n={n} m={m:#x}")));
                    }
                    // A field mask below 2^n that misses surviving bits (a
                    // byte swap's `(x & 0xff0000) << 24`): the rule must keep
                    // the mask, so declining is the expected outcome. The rule
                    // before #850 dropped it (verify's mask-drop divergences).
                    if n >= 2 {
                        let (v, x) = one_var(w, false);
                        let m = 1i64 << (n - 1);
                        let lhs = bin(
                            B::Shl,
                            bin(B::And, x, c(m, ut(w)), ut(w)),
                            c(i64::from(n), ut(w)),
                            ut(w),
                        );
                        out.push(Instance::new(v, lhs, format!("n={n} field m={m:#x}")).optional());
                    }
                    // A narrower And whose whole width survives the shift.
                    let (v, x) = one_var(w - n, false);
                    let lhs = bin(
                        B::Shl,
                        bin(B::And, x, c(low_mask(w - n), ut(w - n)), ut(w - n)),
                        c(i64::from(n), ut(w)),
                        ut(w),
                    );
                    out.push(Instance::new(v, lhs, format!("n={n} and u{}", w - n)));
                }
                out
            },
            apply: |i| arith::recognize_dumpty_hump_late(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "recognize_concat_zext_or",
            statement: "((uW)(x >> n) << n) | (uW)x -> x (or (ty)x)",
            widths: 1..=63,
            instances: |w| {
                let mut out = Vec::new();
                let mut wides = vec![64u32];
                if w + 1 < 64 {
                    wides.push(w + 1);
                }
                for wide in wides {
                    for n in params(w, 1..=w) {
                        let (v, x) = one_var(w, false);
                        let hi = bin(
                            B::Shl,
                            cast(
                                ut(wide),
                                bin(B::Shr, x.clone(), c(i64::from(n), ut(w)), ut(w)),
                            ),
                            c(i64::from(n), ut(wide)),
                            ut(wide),
                        );
                        let lhs = bin(B::Or, hi, cast(ut(wide), x), ut(wide));
                        out.push(Instance::new(v, lhs, format!("u{w} in u{wide} n={n}")));
                    }
                }
                // The Or's own type narrower than `x`: the rule returns `x`
                // whole, where the node held only its low bits.
                if w >= 2 {
                    let narrow = w / 2;
                    let (v, x) = one_var(w, false);
                    let hi = bin(
                        B::Shl,
                        cast(ut(64), bin(B::Shr, x.clone(), c(1, ut(w)), ut(w))),
                        c(1, ut(64)),
                        ut(64),
                    );
                    let lhs = bin(B::Or, hi, cast(ut(64), x), ut(narrow));
                    out.push(Instance::new(v, lhs, format!("narrow-or u{narrow}")));
                }
                out
            },
            apply: |i| arith::recognize_concat_zext_or(&i.lhs),
            expect: |_, label| {
                if label.starts_with("narrow-or") {
                    Expect::Counterexample
                } else {
                    Expect::Proved
                }
            },
        },
        // ── arith/flags_cond.rs ─────────────────────────────────────────
        Case {
            rule: "normalize_boolean_logic",
            statement: "!(a op b) -> a op' b, De Morgan, x == x -> 1, (x == 0 || x <s 0) -> x <=s 0, ...",
            widths: 1..=64,
            instances: |w| {
                let two = |build: fn(u32, E, E) -> E, label: &str| {
                    let mut v = Vars::default();
                    // Typed operands: a bare `Var` reads as `Unknown`.
                    let a = cast(ut(w), v.var("a", ut(w)));
                    let b = cast(ut(w), v.var("b", ut(w)));
                    Instance::new(v, build(w, a, b), label)
                };
                let not = |e: E| un(U::Not, e, NirType::Bool);
                let cmp = |op: B, a: E, b: E| bin(op, a, b, NirType::Bool);
                let mut out = Vec::new();
                for op in [
                    B::Eq,
                    B::Ne,
                    B::Lt,
                    B::Le,
                    B::Gt,
                    B::Ge,
                    B::SLt,
                    B::SLe,
                    B::SGt,
                    B::SGe,
                ] {
                    let mut v = Vars::default();
                    let a = cast(ut(w), v.var("a", ut(w)));
                    let b = cast(ut(w), v.var("b", ut(w)));
                    out.push(
                        Instance::new(v, not(cmp(op, a, b)), format!("!(a {op:?} b)")).optional(),
                    );
                }
                out.push(two(
                    |_, a, b| {
                        let n = |e: E| un(U::Not, e, NirType::Bool);
                        n(bin(B::LogicalAnd, a, b, NirType::Bool))
                    },
                    "!(a && b)",
                ));
                out.push(two(
                    |_, a, b| {
                        let n = |e: E| un(U::Not, e, NirType::Bool);
                        n(bin(B::LogicalOr, a, b, NirType::Bool))
                    },
                    "!(a || b)",
                ));
                out.push(two(
                    |_, a, _| bin(B::Eq, a.clone(), a, NirType::Bool),
                    "a == a",
                ));
                out.push(two(
                    |_, a, _| bin(B::Ne, a.clone(), a, NirType::Bool),
                    "a != a",
                ));
                for (label, op) in [
                    ("(a == 0 || a <s 0)", B::SLt),
                    ("(a == 0 || a >s 0)", B::SGt),
                ] {
                    let mut v = Vars::default();
                    let a = cast(st(w), v.var("a", st(w)));
                    let zero = c(0, st(w));
                    let lhs = bin(
                        B::LogicalOr,
                        bin(B::Eq, a.clone(), zero.clone(), NirType::Bool),
                        bin(op, a, zero, NirType::Bool),
                        NirType::Bool,
                    );
                    out.push(Instance::new(v, lhs, label));
                }
                // The second home of `!!x -> x`, again without a bool guard.
                let mut v = Vars::default();
                let x = v.var("x", ut(w));
                out.push(Instance::new(v, not(not(x)), "!!x"));
                out
            },
            apply: |i| arith::normalize_boolean_logic(&i.lhs),
            expect: |w, label| {
                if label == "!!x" && w > 1 {
                    Expect::Counterexample
                } else {
                    Expect::Proved
                }
            },
        },
        Case {
            rule: "canonicalize_sub_xor_zero_compare",
            statement: "(a - b) == 0 -> a == b, (a ^ b) != 0 -> a != b (Sub/Xor width unread)",
            widths: 1..=64,
            instances: |w| {
                let mut out = Vec::new();
                // The Sub/Xor at the operands' width, and (mixed) narrower.
                let mut inner_widths = vec![w];
                if w >= 2 {
                    inner_widths.push(w / 2);
                }
                for inner in inner_widths {
                    for (op, cmp) in [(B::Sub, B::Eq), (B::Xor, B::Ne)] {
                        let mut v = Vars::default();
                        let a = cast(ut(w), v.var("a", ut(w)));
                        let b = cast(ut(w), v.var("b", ut(w)));
                        let lhs = bin(
                            cmp,
                            bin(op, a, b, ut(inner)),
                            c(0, ut(inner)),
                            NirType::Bool,
                        );
                        let label = if inner == w {
                            format!("{op:?} at u{w}")
                        } else {
                            format!("mixed {op:?} at u{inner} of u{w}")
                        };
                        out.push(Instance::new(v, lhs, label));
                    }
                }
                out
            },
            apply: |i| arith::canonicalize_sub_xor_zero_compare(&i.lhs),
            expect: |_, label| {
                if label.starts_with("mixed") {
                    Expect::Counterexample
                } else {
                    Expect::Proved
                }
            },
        },
        // ── arith/div_mod.rs (through `recognize_mod_div_power_of_two`) ──
        Case {
            rule: "recognize_mod_div_power_of_two (unsigned %)",
            statement: "x & (2^k - 1) : uW -> (uW)x % 2^k, 2 <= k < W, k <= 62 (2^k fits i64)",
            widths: 3..=64,
            instances: |w| {
                params(w, 2..=(w - 1).min(62))
                    .into_iter()
                    .map(|kk| {
                        let (v, x) = one_var(w, false);
                        Instance::new(
                            v,
                            bin(B::And, x, c(low_mask(kk), ut(w)), ut(w)),
                            format!("k={kk}"),
                        )
                    })
                    .collect()
            },
            apply: |i| arith::recognize_mod_div_power_of_two(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "recognize_mod_div_power_of_two (unsigned /)",
            statement: "x >> k : uW -> (uW)x / 2^k, 2 <= k < W-1 (minus byte-lane shifts)",
            widths: 4..=64,
            instances: |w| {
                params(w, 2..=w - 2)
                    .into_iter()
                    .map(|kk| {
                        let (v, x) = one_var(w, false);
                        Instance::new(
                            v,
                            bin(B::Shr, x, c(i64::from(kk), ut(w)), ut(w)),
                            format!("k={kk}"),
                        )
                        .optional()
                    })
                    .collect()
            },
            apply: |i| arith::recognize_mod_div_power_of_two(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "recognize_mod_div_power_of_two (signed /)",
            statement: "(x + ((x >>s W-1) & (2^k-1))) >>s k -> x / 2^k : sW, 1 <= k < W-1",
            widths: 3..=64,
            instances: |w| {
                let mut out = Vec::new();
                for kk in params(w, 1..=w - 2) {
                    let (v, x) = one_var(w, true);
                    let t = st(w);
                    let sign = bin(B::Sar, x.clone(), c(i64::from(w - 1), t.clone()), t.clone());
                    let bias = bin(B::And, sign, c(low_mask(kk), t.clone()), t.clone());
                    let lhs = bin(
                        B::Sar,
                        bin(B::Add, x, bias, t.clone()),
                        c(i64::from(kk), t.clone()),
                        t,
                    );
                    out.push(Instance::new(v, lhs, format!("k={kk}")));
                }
                // k = 1 with a logical sign shift: `(x + (x >> W-1 & 1)) >>s 1`.
                let (v, x) = one_var(w, true);
                let t = st(w);
                let sign = bin(B::Shr, x.clone(), c(i64::from(w - 1), t.clone()), ut(w));
                let bias = bin(B::And, sign, c(1, t.clone()), t.clone());
                let lhs = bin(B::Sar, bin(B::Add, x, bias, t.clone()), c(1, t.clone()), t);
                out.push(Instance::new(v, lhs, "k=1 logical sign"));
                out
            },
            apply: |i| arith::recognize_mod_div_power_of_two(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "recognize_mod_div_power_of_two (signed %)",
            statement: "x - ((x / 2^k) << k) and x - (((x + bias) >>s k) << k) -> x % 2^k : sW",
            widths: 3..=64,
            instances: |w| {
                let mut out = Vec::new();
                for kk in params(w, 1..=w - 2) {
                    let t = st(w);
                    let k_c = c(i64::from(kk), t.clone());
                    let (v, x) = one_var(w, true);
                    let q = bin(B::Div, x.clone(), c(1i64 << kk, t.clone()), t.clone());
                    let lhs = bin(B::Sub, x, bin(B::Shl, q, k_c.clone(), t.clone()), t.clone());
                    out.push(Instance::new(v, lhs, format!("k={kk} from /")));
                    let (v, x) = one_var(w, true);
                    let sign = bin(B::Sar, x.clone(), c(i64::from(w - 1), t.clone()), t.clone());
                    let bias = bin(B::And, sign, c(low_mask(kk), t.clone()), t.clone());
                    let q = bin(
                        B::Sar,
                        bin(B::Add, x.clone(), bias, t.clone()),
                        k_c.clone(),
                        t.clone(),
                    );
                    let lhs = bin(B::Sub, x, bin(B::Shl, q, k_c, t.clone()), t);
                    // The rule's second branch, for this shape, is unreachable:
                    // the first branch's `let .. Div .. else { return None }`
                    // returns from the function. In the pipeline the inner
                    // `>>s` is rewritten to `/` first (children are normalized
                    // first), which the first branch then matches.
                    out.push(Instance::new(v, lhs, format!("k={kk} from bias")).optional());
                }
                out
            },
            apply: |i| arith::recognize_mod_div_power_of_two(&i.lhs),
            expect: always_proved,
        },
        Case {
            rule: "recombine_remainder",
            statement: "x - (x / d) * d -> x % d (one width; signed or unsigned)",
            widths: 2..=64,
            instances: |w| {
                let mut ds: Vec<i64> = [3, 5, 7, 10, 641, low_mask(w)]
                    .into_iter()
                    .filter(|d| *d > 1 && (w == 64 || *d <= low_mask(w)))
                    .collect();
                ds.dedup();
                let mut out = Vec::new();
                for d in ds {
                    for signed in [false, true] {
                        let (v, x) = one_var(w, signed);
                        let t = ity(w, signed);
                        let q = bin(B::Div, x.clone(), c(d, t.clone()), t.clone());
                        let lhs = bin(B::Sub, x, bin(B::Mul, q, c(d, t.clone()), t.clone()), t);
                        out.push(Instance::new(v, lhs, format!("d={d:#x} signed={signed}")));
                    }
                }
                out
            },
            apply: |i| arith::recombine_remainder(&i.lhs),
            expect: always_proved,
        },
        // ── arith/magic_div.rs ──────────────────────────────────────────
        Case {
            rule: "recognize_magic_division_in_function (unsigned)",
            statement: "(uW)(((uB)x * M) >> n) -> x / d, d = ceil(2^n/M), (2^W-1)*e < 2^n, (2^W-1)*M < 2^B",
            widths: 8..=16,
            instances: |w| {
                // Measured: 10 queries in 0.2 s in all at W = 8; 1.4 to 48 s
                // each at W = 16 (64-bit multiply, certificate replayed), so
                // W = 16 runs in the full sweep only; at W = 32 one query did not finish in 5
                // minutes, so it is not stated.
                let full = std::env::var("FISSION_RULE_PROOF_SWEEP").is_ok_and(|v| v == "full");
                if !(w == 8 || (w == 16 && full)) {
                    return Vec::new();
                }
                let mut out = Vec::new();
                for d in [3u64, 5, 6, 7, 10, 12, 25, 100, 641] {
                    let log = 64 - (d - 1).leading_zeros();
                    for n in w..=w + log {
                        let m = magic_multiplier(n, d);
                        for (tag, mm) in [("M", m), ("M+1", m + 1), ("M-1", m - 1)] {
                            let Ok(mm) = i64::try_from(mm) else { continue };
                            let mut v = Vars::default();
                            let x = v.var("x", ut(w));
                            // C's promotion: a `u8` multiplies as a 32-bit
                            // `int`. At 2W bits `(2^W - 1) * M` would not fit
                            // for any `M >= 256` the rule accepts.
                            let mb = if w == 8 { 32 } else { 64 };
                            let product = bin(B::Mul, cast(ut(mb), x), c(mm, ut(mb)), ut(mb));
                            let lhs = cast(ut(w), bin(B::Shr, product, amt(n), ut(mb)));
                            out.push(
                                Instance::new(v, lhs, format!("d={d} n={n} {tag}")).optional(),
                            );
                        }
                    }
                }
                out
            },
            apply: via_magic_division,
            expect: always_proved,
        },
    ]
}

// ── Running the table ────────────────────────────────────────────────────────

#[derive(Default)]
struct Tally {
    proved: usize,
    refuted: usize,
    not_fired: usize,
    undecided: usize,
}

/// The source file a case's rule lives in, for grouping the cases into
/// tests that run in parallel.
fn file_of(rule: &str) -> &'static str {
    if rule.starts_with("Rule") {
        "rule_normalizer.rs"
    } else if rule.contains("power_of_two") || rule.starts_with("recombine_remainder") {
        "arith/div_mod.rs"
    } else if rule.contains("magic") {
        "arith/magic_div.rs"
    } else if rule.starts_with("simplify_subpiece")
        || rule.starts_with("merge_")
        || rule.starts_with("cleanup_")
    {
        "arith/cleanup_shifts.rs"
    } else if rule.starts_with("simplify_") {
        "arith/simplify_algebraic.rs"
    } else if rule.starts_with("recognize_") {
        "arith/concat_subpiece.rs"
    } else {
        "arith/flags_cond.rs"
    }
}

#[test]
fn rule_normalizer_rules_hold() {
    run_cases("rule_normalizer.rs");
}

#[test]
fn simplify_algebraic_rules_hold() {
    run_cases("arith/simplify_algebraic.rs");
}

#[test]
fn cleanup_shifts_rules_hold() {
    run_cases("arith/cleanup_shifts.rs");
}

#[test]
fn concat_subpiece_rules_hold() {
    run_cases("arith/concat_subpiece.rs");
}

#[test]
fn flags_cond_rules_hold() {
    run_cases("arith/flags_cond.rs");
}

#[test]
fn div_mod_unsigned_rules_hold() {
    run_some("arith/div_mod.rs", "(unsigned");
}

// The signed division and remainder queries grow with the width (a few
// seconds each past w=48), so the widths are split across three tests each
// to keep every test well under the nextest timeout on a loaded runner
// (`.config/nextest.toml` also starts them first).
#[test]
fn div_mod_signed_division_holds_up_to_w40() {
    run_widths("arith/div_mod.rs", "(signed /)", 1..=40);
}

#[test]
fn div_mod_signed_division_holds_w41_to_w56() {
    run_widths("arith/div_mod.rs", "(signed /)", 41..=56);
}

#[test]
fn div_mod_signed_division_holds_w57_to_w64() {
    run_widths("arith/div_mod.rs", "(signed /)", 57..=64);
}

#[test]
fn div_mod_signed_remainder_holds_up_to_w40() {
    run_widths("arith/div_mod.rs", "(signed %)", 1..=40);
}

#[test]
fn div_mod_signed_remainder_holds_w41_to_w56() {
    run_widths("arith/div_mod.rs", "(signed %)", 41..=56);
}

#[test]
fn div_mod_signed_remainder_holds_w57_to_w64() {
    run_widths("arith/div_mod.rs", "(signed %)", 57..=64);
}

#[test]
fn recombine_remainder_holds() {
    run_some("arith/div_mod.rs", "recombine_remainder");
}

#[test]
fn magic_div_rules_hold() {
    run_cases("arith/magic_div.rs");
}

fn run_cases(file: &str) {
    run_some(file, "");
}

/// The cases of `file` whose rule name contains `only`.
fn run_some(file: &str, only: &str) {
    run_widths(file, only, 1..=u32::MAX);
}

/// The cases of `file` whose rule name contains `only`, at the widths in
/// `limit` only.
fn run_widths(file: &str, only: &str, limit: std::ops::RangeInclusive<u32>) {
    let started = Instant::now();
    let mut failures = Vec::new();
    let mut total = Tally::default();
    // `FISSION_RULE_PROOF_FILTER=<substring>` runs only the matching rules.
    let filter = std::env::var("FISSION_RULE_PROOF_FILTER").ok();
    for case in cases() {
        if file_of(case.rule) != file
            || !case.rule.contains(only)
            || filter.as_deref().is_some_and(|f| !case.rule.contains(f))
        {
            continue;
        }
        let mut tally = Tally::default();
        let mut first_cex: Option<String> = None;
        let case_started = Instant::now();
        for w in case.widths.clone().filter(|w| limit.contains(w)) {
            for inst in (case.instances)(w) {
                let Some(rhs) = (case.apply)(&inst) else {
                    tally.not_fired += 1;
                    if inst.optional {
                        continue;
                    }
                    failures.push(format!(
                        "{} at w={w} [{}]: the rule did not fire on its own pattern",
                        case.rule, inst.label
                    ));
                    continue;
                };
                let query_started = Instant::now();
                let verdict = decide(&inst.vars, &inst.pre, &inst.lhs, &rhs, inst.compare);
                let spent = query_started.elapsed();
                if spent.as_millis() >= 250 {
                    eprintln!(
                        "[rule-proof]   slow: {} w={w} [{}] {spent:.2?}",
                        case.rule, inst.label
                    );
                }
                let expected = (case.expect)(w, &inst.label);
                match (&verdict, expected) {
                    (Verdict::Proved, Expect::Proved) => tally.proved += 1,
                    (Verdict::Counterexample(m), Expect::Counterexample) => {
                        tally.refuted += 1;
                        first_cex
                            .get_or_insert_with(|| format!("w={w} [{}] inputs {m:?}", inst.label));
                    }
                    (Verdict::Undecided(why), _) => {
                        tally.undecided += 1;
                        failures.push(format!(
                            "{} at w={w} [{}]: undecided: {why}",
                            case.rule, inst.label
                        ));
                    }
                    (got, want) => {
                        if matches!(got, Verdict::Counterexample(_)) {
                            tally.refuted += 1;
                        } else {
                            tally.proved += 1;
                        }
                        failures.push(format!(
                            "{} at w={w} [{}]: expected {want:?}, got {got:?}\n    lhs = {:?}\n    rhs = {rhs:?}",
                            case.rule, inst.label, inst.lhs
                        ));
                    }
                }
            }
        }
        eprintln!(
            "[rule-proof] {:<60} {:<44} proved={:>5} counterexamples={:>4} not_fired={} undecided={} ({:.2?}){}",
            case.rule,
            case.statement,
            tally.proved,
            tally.refuted,
            tally.not_fired,
            tally.undecided,
            case_started.elapsed(),
            first_cex
                .map(|c| format!("\n    first counterexample: {c}"))
                .unwrap_or_default()
        );
        total.proved += tally.proved;
        total.refuted += tally.refuted;
        total.not_fired += tally.not_fired;
        total.undecided += tally.undecided;
    }
    eprintln!(
        "[rule-proof] {file} total: proved={} counterexamples={} not_fired={} undecided={} in {:.2?}",
        total.proved,
        total.refuted,
        total.not_fired,
        total.undecided,
        started.elapsed()
    );
    assert!(
        filter.is_some() || total.proved + total.refuted > 0,
        "no case ran for {file}"
    );
    assert!(
        failures.is_empty(),
        "{} unexpected results:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The lowering's `Concat` puts its first operand in the high bits and its
/// extension helpers keep the value: if either were wrong every proof above
/// would be about a different function.
#[test]
fn lowering_helpers_mean_what_they_say() {
    for w in [1u32, 7, 8, 31, 63] {
        let mut v = Vars::default();
        let _ = v.var("x", ut(w));
        let x = v.sym("x");
        let wide = w + 1;
        // zext keeps the low bits and clears the new one.
        let z = resize(x.clone(), w, wide, false);
        let lo_kept = SymExpr::Neq(bx(extract(z.clone(), 0, w)), bx(x.clone()));
        let hi_zero = SymExpr::Neq(bx(extract(z, w, 1)), bx(k(0, 1)));
        // sext copies the sign bit.
        let s = resize(x.clone(), w, wide, true);
        let sign_copied = SymExpr::Neq(bx(extract(s, w, 1)), bx(extract(x, w - 1, 1)));
        for q in [lo_kept, hi_zero, sign_copied] {
            assert!(
                matches!(
                    solve_pure_bv_certified(
                        std::slice::from_ref(&q),
                        &[],
                        &CertifiedQueryConfig::default()
                    ),
                    CertifiedVerdict::UnsatCertified(_)
                ),
                "helper identity failed at w={w}: {q:?}"
            );
        }
    }
    // And a wrong identity is caught: x != x + 1 is satisfiable.
    let mut v = Vars::default();
    let x = v.var("x", ut(8));
    let wrong = bin(B::Add, x.clone(), c(1, ut(8)), ut(8));
    assert!(matches!(
        decide(&v, &[], &x, &wrong, Compare::Value),
        Verdict::Counterexample(_)
    ));
    let _ = expr_type(&x);
}

/// The definition `divide_by_constant` lowers a constant division through is
/// the division the solver's circuits compute: the circuit's quotient and
/// remainder satisfy it for every dividend (so it is total and never makes a
/// proof vacuous), and under it the fresh quotient and remainder equal the
/// circuit's (so it is the same function). Every divisor at 1-6 bits, a
/// sample up to 9 bits, both signednesses, `MIN / -1` included.
#[test]
fn definitional_division_matches_the_divider_circuit() {
    let unsat = |assertions: Vec<SymExpr>, what: &str| {
        let verdict = solve_pure_bv_certified(&assertions, &[], &CertifiedQueryConfig::default());
        assert!(
            matches!(verdict, CertifiedVerdict::UnsatCertified(_)),
            "{what}: {verdict:?}"
        );
    };
    let divisors = |w: u32, exhaustive_to: u32| -> Vec<u64> {
        if w <= exhaustive_to {
            (1..=mask_u64(w)).collect()
        } else {
            vec![
                1,
                2,
                3,
                7,
                10,
                mask_u64(w - 1),
                mask_u64(w - 1) + 1,
                mask_u64(w),
            ]
        }
    };
    // Totality: the unsigned circuit's own answer satisfies the division
    // theorem, so the definition excludes no dividend. Up to 10 bits, one
    // past the signed cases below, whose magnitudes divide at `w + 1`.
    for w in 1..=10u32 {
        for d in divisors(w, 7) {
            let x = SymExpr::new_var("x", w);
            let q = resize(SymExpr::Udiv(bx(x.clone()), bx(k(d, w))), w, w + 1, false);
            let r = SymExpr::Urem(bx(x.clone()), bx(k(d, w)));
            let all = division_definition(&x, &q, &r, d, w)
                .into_iter()
                .reduce(|a, b| SymExpr::And(bx(a), bx(b)))
                .expect("definition");
            unsat(vec![eq(all, k(0, 1))], &format!("totality w={w} d={d:#x}"));
        }
    }
    for w in 1..=9u32 {
        for d in divisors(w, 6) {
            for signed in [false, true] {
                let x = SymExpr::new_var("x", w);
                let (circuit_q, circuit_r) = if signed {
                    (
                        SymExpr::Sdiv(bx(x.clone()), bx(k(d, w))),
                        SymExpr::Srem(bx(x.clone()), bx(k(d, w))),
                    )
                } else {
                    (
                        SymExpr::Udiv(bx(x.clone()), bx(k(d, w))),
                        SymExpr::Urem(bx(x.clone()), bx(k(d, w))),
                    )
                };
                let what = format!("w={w} d={d:#x} signed={signed}");
                // Agreement: under the division theorem alone, q and r are
                // the circuit's.
                let v = Vars::default();
                let (q, r) = v.divide_by_constant(x.clone(), d, w, signed);
                let theorem = v.defs.borrow().clone();
                let mut assertions = theorem.clone();
                assertions.push(SymExpr::Or(
                    bx(SymExpr::Neq(bx(q.clone()), bx(circuit_q))),
                    bx(SymExpr::Neq(bx(r), bx(circuit_r))),
                ));
                unsat(assertions, &format!("agreement {what}"));
                // The congruence `note_quotient_product` adds for a lowered
                // `q * d` follows from the theorem, so with totality the full
                // set of definitions still excludes no dividend.
                let product = SymExpr::Mul(bx(q.clone()), bx(k(d, w)));
                v.note_quotient_product(&q, &k(d, w), &product, w);
                let defs = v.defs.borrow().clone();
                assert_eq!(defs.len(), theorem.len() + 1, "one congruence for {what}");
                let mut assertions = theorem;
                assertions.push(eq(defs[defs.len() - 1].clone(), k(0, 1)));
                unsat(assertions, &format!("congruence {what}"));
            }
        }
    }
}
