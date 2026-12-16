//! SMT-LIB 2 output for the bitvector fragment.
//!
//! This exists so the solver can be checked against another one. A formula
//! built here is solved natively and also printed for an external solver --
//! z3, run offline by a test harness, never linked -- and the two answers are
//! compared. A SAT answer checks itself (evaluate the model); an UNSAT answer
//! cannot, which is what the second opinion is for.
//!
//! The printout has to mean what the AIG lowering means, not merely what the
//! node names suggest, or the comparison measures the printer:
//!
//! * Comparisons here produce a one-bit bitvector, where SMT-LIB separates
//!   `Bool` from `(_ BitVec 1)`. A comparison prints as `(ite (bvult a b) #b1
//!   #b0)`, a condition as `(= c #b1)`, and an assertion as `(= e #b1)`.
//! * Lowering pads the narrower operand with zeros; the printer
//!   zero-extends to the same width.
//! * Arrays print as `(Array (_ BitVec d) (_ BitVec r))` with `select`,
//!   `store` and an array-sorted `ite`, and switch the logic to `QF_ABV`. An
//!   index or stored value whose width differs from the array's sort is
//!   refused: SMT-LIB has no such term, so there is nothing to compare with.
//! * Shift amounts of a different width than the value and unsupported
//!   FP arithmetic are refused rather than approximated. Supported IEEE/x87 value
//!   predicates and raw sign operations print as exact bitvector terms.
//!
//! [`parse_script`] reads this fragment back, so a printed query can be
//! solved again from its file.

use std::collections::BTreeMap;
use std::fmt::Write as _;

mod read;
mod real;
mod run;
pub use read::{
    parse_incremental_script, parse_script, Check, IncrementalScript, ReadError, Script, Step,
    ValueSort, ValueTerm,
};

pub use run::run_script;

use crate::ast::{Sort, SymExpr};
use crate::validate::{validate_assertions, ValidationError};

/// A construct this printer does not translate, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsupported(pub String);

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "not expressible in QF_BV here: {}", self.0)
    }
}

impl std::error::Error for Unsupported {}

/// Structured SMT-LIB generation failure separating malformed terms/sorts from
/// unsupported solver theories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtLibError {
    Invalid(ValidationError),
    Unsupported(String),
}

impl std::fmt::Display for SmtLibError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(err) => write!(f, "invalid formula for SMT-LIB export: {err}"),
            Self::Unsupported(msg) => write!(f, "not expressible in QF_BV here: {msg}"),
        }
    }
}

impl std::error::Error for SmtLibError {}

/// Export the exact lowered scalar circuit, including symbolic FP arithmetic,
/// conversions, rounding modes, and exception bits, as standard SMT-LIB.
/// Arrays are refused: their extensional theory is not encoded by the AIG.
/// Gate variables are query-local; raw input variables are retained as v<ID>.
pub fn circuit_script(assertions: &[SymExpr]) -> Result<String, SmtLibError> {
    use crate::aig::{AigLit, AigManager, AigNode};
    let checked = validate_assertions(assertions).map_err(SmtLibError::Invalid)?;
    if checked.has_arrays {
        return Err(SmtLibError::Unsupported(
            "array axioms are not a scalar circuit".into(),
        ));
    }
    let mut aig = AigManager::new();
    let mut roots = Vec::new();
    let mut vars = BTreeMap::new();
    for assertion in assertions {
        assertion.visit_preorder(&mut |e| {
            if let SymExpr::Var { id, sort, .. } = e {
                if let Sort::BitVector(w) | Sort::Float(w) = sort {
                    vars.insert(*id, *w);
                }
            }
        });
        let bits = aig.lower_expr(assertion);
        if !aig.unsupported().is_empty() || bits.len() != 1 {
            return Err(SmtLibError::Unsupported(format!(
                "incomplete circuit: {:?}",
                aig.unsupported()
            )));
        }
        roots.push(bits[0]);
    }
    let lit = |x: AigLit| {
        if x.index() == 0 {
            return if x.is_inverted() {
                "true".into()
            } else {
                "false".into()
            };
        }
        let symbol = format!("g{}", x.index());
        if x.is_inverted() {
            format!("(not {symbol})")
        } else {
            symbol
        }
    };
    let mut out = String::from("(set-logic QF_BV)\n");
    for (i, node) in aig.smt_nodes().iter().enumerate() {
        let id = i + 1;
        let _ = writeln!(out, "(declare-const g{id} Bool)");
        if let AigNode::And(a, b) = node {
            let _ = writeln!(out, "(assert (= g{id} (and {} {})))", lit(*a), lit(*b));
        }
    }
    for (id, w) in vars {
        let _ = writeln!(out, "(declare-const v{id} (_ BitVec {w}))");
        if let Some(bits) = aig.get_var_bits(id) {
            for (i, bit) in bits.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "(assert (= {} (= ((_ extract {i} {i}) v{id}) #b1)))",
                    lit(*bit)
                );
            }
        }
    }
    for root in roots {
        let _ = writeln!(out, "(assert {})", lit(root));
    }
    out.push_str("(check-sat)\n");
    Ok(out)
}

/// Elaborate `assertions` via the shared sort/identity validator, then emit an
/// SMT-LIB 2 script (`QF_BV`, or `QF_ABV` when arrays appear).
pub fn script_checked(assertions: &[SymExpr]) -> Result<String, SmtLibError> {
    let validated = validate_assertions(assertions).map_err(SmtLibError::Invalid)?;
    let mut printer = Printer::default();
    let mut body = String::new();
    for assertion in assertions {
        let (text, width) = printer
            .bitvector(assertion)
            .map_err(|Unsupported(msg)| SmtLibError::Unsupported(msg))?;
        if width != 1 {
            return Err(SmtLibError::Invalid(
                ValidationError::InvalidAssertionSort {
                    sort: Sort::BitVector(width),
                },
            ));
        }
        let _ = writeln!(body, "(assert (= {text} #b1))");
    }

    let mut out = String::from(
        if !validated.has_arrays && printer.declared_arrays.is_empty() {
            "(set-logic QF_BV)\n"
        } else {
            "(set-logic QF_ABV)\n"
        },
    );
    for (symbol, width) in &printer.declared {
        let _ = writeln!(out, "(declare-const {symbol} (_ BitVec {width}))");
    }
    for (symbol, (domain, range)) in &printer.declared_arrays {
        let _ = writeln!(
            out,
            "(declare-const {symbol} (Array (_ BitVec {domain}) (_ BitVec {range})))"
        );
    }
    out.push_str(&body);
    out.push_str("(check-sat)\n");
    Ok(out)
}

/// A complete script: declarations, one `assert` per assertion, `check-sat`.
/// The logic is `QF_BV`, or `QF_ABV` when the assertions read an array.
pub fn script(assertions: &[SymExpr]) -> Result<String, Unsupported> {
    script_checked(assertions).map_err(|err| Unsupported(err.to_string()))
}

/// The SMT-LIB symbol a variable is declared under. Stable, so a model
/// printed by the external solver can be matched back to the variable.
pub fn symbol_for(expr: &SymExpr) -> Option<String> {
    match expr {
        SymExpr::Var { id, .. } => Some(format!("v{id}")),
        _ => None,
    }
}

#[derive(Default)]
struct Printer {
    declared: BTreeMap<String, u32>,
    /// Array symbols with their index and element widths.
    declared_arrays: BTreeMap<String, (u32, u32)>,
}

impl Printer {
    /// The term and its width in bits.
    fn bitvector(&mut self, expr: &SymExpr) -> Result<(String, u32), Unsupported> {
        use SymExpr::*;
        Ok(match expr {
            Const { val, size } => {
                let width = (*size).max(1);
                let masked = if width >= 64 {
                    *val
                } else {
                    val & ((1u64 << width) - 1)
                };
                (format!("(_ bv{masked} {width})"), width)
            }
            Var { sort, .. } => {
                let width = match sort {
                    Sort::BitVector(width) => width,
                    Sort::Float(width) if crate::ast::FloatLayout::from_width(*width).is_some() => {
                        width
                    }
                    _ => return Err(Unsupported(format!("a variable of sort {sort:?}"))),
                };
                if *width == 0 {
                    return Err(Unsupported("zero-width variable".to_string()));
                }
                let symbol = symbol_for(expr).expect("a variable has a symbol");
                if self.declared_arrays.contains_key(&symbol) {
                    return Err(Unsupported(format!(
                        "symbol {symbol} collides between bitvector and array declarations"
                    )));
                }
                if let Some(&prev) = self.declared.get(&symbol) {
                    if prev != *width {
                        return Err(Unsupported(format!(
                            "symbol {symbol} declared with conflicting widths: {prev} vs {width}"
                        )));
                    }
                }
                self.declared.insert(symbol.clone(), *width);
                (symbol, *width)
            }

            Add(a, b) => self.binary("bvadd", a, b)?,
            Sub(a, b) => self.binary("bvsub", a, b)?,
            Mul(a, b) => self.binary("bvmul", a, b)?,
            Udiv(a, b) => self.binary("bvudiv", a, b)?,
            Urem(a, b) => self.binary("bvurem", a, b)?,
            Sdiv(a, b) => self.signed_binary("bvsdiv", a, b)?,
            Srem(a, b) => self.signed_binary("bvsrem", a, b)?,
            Smod(a, b) => self.signed_binary("bvsmod", a, b)?,
            And(a, b) => self.binary("bvand", a, b)?,
            Or(a, b) => self.binary("bvor", a, b)?,
            Xor(a, b) => self.binary("bvxor", a, b)?,

            Shl(a, b) => self.shift("bvshl", a, b)?,
            Lshr(a, b) => self.shift("bvlshr", a, b)?,
            Ashr(a, b) => self.shift("bvashr", a, b)?,

            Eq(a, b) => self.comparison("=", a, b, false)?,
            Neq(a, b) => {
                let (inner, _) = self.comparison("=", a, b, false)?;
                (format!("(bvnot {inner})"), 1)
            }
            Ult(a, b) => self.comparison("bvult", a, b, false)?,
            Ule(a, b) => self.comparison("bvule", a, b, false)?,
            Slt(a, b) => self.comparison("bvslt", a, b, true)?,
            Sle(a, b) => self.comparison("bvsle", a, b, true)?,
            Sgt(a, b) => self.comparison("bvsgt", a, b, true)?,

            FpBitcast { expr, .. } => self.bitvector(expr)?,
            FIsNan(a) => {
                let (a, w) = self.bitvector(a)?;
                (float_nan_term(&a, w)?, 1)
            }
            FNeg(a) | FAbs(a) => {
                let (a, w) = self.bitvector(a)?;
                let sign = float_sign_mask(w)?;
                let t = if matches!(expr, FNeg(..)) {
                    format!("(bvxor {a} (_ bv{sign} {w}))")
                } else {
                    format!("(bvand {a} (_ bv{} {w}))", sign - 1)
                };
                (t, w)
            }
            FEq(a, b) | FNeq(a, b) | FLt(a, b) | FLe(a, b) => {
                let (a, w) = self.bitvector(a)?;
                let (b, bw) = self.bitvector(b)?;
                if w != bw {
                    return Err(Unsupported("mismatched FP widths".into()));
                }
                // Predicate encodings repeat operands. Refuse excessive
                // expansion before building intermediate strings.
                if a.len().saturating_add(b.len()) > MAX_FP_EXPORT_OPERAND_BYTES {
                    return Err(Unsupported("FP predicate export operand budget".into()));
                }
                let nan_a = float_nan_term(&a, w)?;
                let nan_b = float_nan_term(&b, w)?;
                let mut unordered = format!("(bvor {nan_a} {nan_b})");
                if w == 80 {
                    unordered = format!(
                        "(bvor {unordered} (bvor {} {}))",
                        float_invalid_term(&a),
                        float_invalid_term(&b)
                    );
                }
                let ordered = format!("(bvnot {unordered})");
                let (a, b, w) = if w == 80 {
                    (float80_numeric_term(&a), float80_numeric_term(&b), 79)
                } else {
                    (a, b, w)
                };
                let sign = 1u128 << (w - 1);
                let zero = |v: &str| {
                    format!(
                        "(ite (= (bvand {v} (_ bv{} {w})) (_ bv0 {w})) #b1 #b0)",
                        sign - 1
                    )
                };
                let both_zero = format!("(bvand {} {})", zero(&a), zero(&b));
                let eq = format!("(bvand {ordered} (bvor (ite (= {a} {b}) #b1 #b0) {both_zero}))");
                let term = match expr {
                    FEq(..) => eq,
                    FNeq(..) => format!("(bvnot {eq})"),
                    _ => {
                        let key = |v: &str| {
                            format!("(ite (= ((_ extract {} {}) {v}) #b1) (bvnot {v}) (bvxor {v} (_ bv{sign} {w})))", w-1, w-1)
                        };
                        let lt = format!("(bvand {ordered} (bvand (bvnot {both_zero}) (ite (bvult {} {}) #b1 #b0)))", key(&a), key(&b));
                        if matches!(expr, FLe(..)) {
                            format!("(bvor {eq} {lt})")
                        } else {
                            lt
                        }
                    }
                };
                (term, 1)
            }
            Ite { cond, t, f } => {
                let (c, c_width) = self.bitvector(cond)?;
                if c_width != 1 {
                    return Err(Unsupported(format!("a {c_width}-bit condition")));
                }
                let ((t, f), width) = self.aligned(t, f)?;
                (format!("(ite (= {c} #b1) {t} {f})"), width)
            }
            Extract {
                expr: inner,
                lsb,
                size,
            } => {
                let (text, width) = self.bitvector(inner)?;
                if *size == 0 {
                    return Err(Unsupported("zero-width extract".to_string()));
                }
                let Some(high) = lsb.checked_add(*size - 1) else {
                    return Err(Unsupported(format!(
                        "extract index overflow for lsb {lsb} and size {size}"
                    )));
                };
                if high >= width {
                    return Err(Unsupported(format!(
                        "extract [{high}:{lsb}] from {width} bits"
                    )));
                }
                (format!("((_ extract {high} {lsb}) {text})"), *size)
            }
            Concat(a, b) => {
                let (a, a_width) = self.bitvector(a)?;
                let (b, b_width) = self.bitvector(b)?;
                let Some(total) = a_width.checked_add(b_width) else {
                    return Err(Unsupported(format!(
                        "concat width overflow ({a_width} + {b_width})"
                    )));
                };
                (format!("(concat {a} {b})"), total)
            }
            ArraySelect { array, index } => {
                let (array, domain, range) = self.array(array)?;
                let (index, index_width) = self.bitvector(index)?;
                if index_width != domain {
                    return Err(Unsupported(format!(
                        "a {index_width}-bit index into an array indexed by {domain} bits"
                    )));
                }
                (format!("(select {array} {index})"), range)
            }

            other => {
                let debug = format!("{other:?}");
                let name = debug
                    .split(|c: char| !c.is_alphanumeric())
                    .next()
                    .unwrap_or("?");
                return Err(Unsupported(name.to_string()));
            }
        })
    }

    /// An array-sorted term, with its index and element widths.
    fn array(&mut self, expr: &SymExpr) -> Result<(String, u32, u32), Unsupported> {
        use SymExpr::*;
        Ok(match expr {
            Var { sort, .. } => {
                let Sort::Array { domain, range } = sort else {
                    return Err(Unsupported(format!("a {sort:?} used as an array")));
                };
                let (Sort::BitVector(domain), Sort::BitVector(range)) =
                    (domain.as_ref(), range.as_ref())
                else {
                    return Err(Unsupported(format!("an array of sort {sort:?}")));
                };
                let symbol = symbol_for(expr).expect("a variable has a symbol");
                if self.declared.contains_key(&symbol) {
                    return Err(Unsupported(format!(
                        "symbol {symbol} collides between bitvector and array declarations"
                    )));
                }
                if let Some(&prev) = self.declared_arrays.get(&symbol) {
                    if prev != (*domain, *range) {
                        return Err(Unsupported(format!(
                            "array symbol {symbol} declared with conflicting sorts: {prev:?} vs ({domain}, {range})"
                        )));
                    }
                }
                self.declared_arrays
                    .insert(symbol.clone(), (*domain, *range));
                (symbol, *domain, *range)
            }
            ArrayStore {
                array,
                index,
                value,
            } => {
                let (array, domain, range) = self.array(array)?;
                let (index, index_width) = self.bitvector(index)?;
                let (value, value_width) = self.bitvector(value)?;
                if index_width != domain || value_width != range {
                    return Err(Unsupported(format!(
                        "a store of {value_width} bits at a {index_width}-bit index into \
                         an array from {domain} to {range} bits"
                    )));
                }
                (format!("(store {array} {index} {value})"), domain, range)
            }
            Ite { cond, t, f } => {
                let (c, c_width) = self.bitvector(cond)?;
                if c_width != 1 {
                    return Err(Unsupported(format!("a {c_width}-bit condition")));
                }
                let (t, t_domain, t_range) = self.array(t)?;
                let (f, f_domain, f_range) = self.array(f)?;
                if (t_domain, t_range) != (f_domain, f_range) {
                    return Err(Unsupported("an ite of two array sorts".to_string()));
                }
                (format!("(ite (= {c} #b1) {t} {f})"), t_domain, t_range)
            }
            other => {
                let debug = format!("{other:?}");
                let name = debug
                    .split(|c: char| !c.is_alphanumeric())
                    .next()
                    .unwrap_or("?");
                return Err(Unsupported(format!("{name} used as an array")));
            }
        })
    }

    /// Both operands at the same width, zero-extending the narrower one --
    /// which is what lowering does when it pads with `FALSE`.
    fn aligned(
        &mut self,
        a: &SymExpr,
        b: &SymExpr,
    ) -> Result<((String, String), u32), Unsupported> {
        let (a, a_width) = self.bitvector(a)?;
        let (b, b_width) = self.bitvector(b)?;
        let width = a_width.max(b_width);
        let extend = |text: String, from: u32| {
            if from == width {
                text
            } else {
                format!("((_ zero_extend {}) {text})", width - from)
            }
        };
        Ok(((extend(a, a_width), extend(b, b_width)), width))
    }

    fn binary(&mut self, op: &str, a: &SymExpr, b: &SymExpr) -> Result<(String, u32), Unsupported> {
        let ((a, b), width) = self.aligned(a, b)?;
        Ok((format!("({op} {a} {b})"), width))
    }

    /// Signed operations read the top bit as the sign, so zero-extending a
    /// narrower operand would change its value. Refused rather than guessed.
    fn signed_binary(
        &mut self,
        op: &str,
        a: &SymExpr,
        b: &SymExpr,
    ) -> Result<(String, u32), Unsupported> {
        let (a, a_width) = self.bitvector(a)?;
        let (b, b_width) = self.bitvector(b)?;
        if a_width != b_width {
            return Err(Unsupported(format!("{op} of {a_width} and {b_width} bits")));
        }
        Ok((format!("({op} {a} {b})"), a_width))
    }

    fn shift(&mut self, op: &str, a: &SymExpr, b: &SymExpr) -> Result<(String, u32), Unsupported> {
        let (a, a_width) = self.bitvector(a)?;
        let (b, b_width) = self.bitvector(b)?;
        if a_width != b_width {
            return Err(Unsupported(format!(
                "{op} of a {a_width}-bit value by a {b_width}-bit amount"
            )));
        }
        Ok((format!("({op} {a} {b})"), a_width))
    }

    fn comparison(
        &mut self,
        op: &str,
        a: &SymExpr,
        b: &SymExpr,
        signed: bool,
    ) -> Result<(String, u32), Unsupported> {
        let (a, b) = if signed {
            let (a, a_width) = self.bitvector(a)?;
            let (b, b_width) = self.bitvector(b)?;
            if a_width != b_width {
                return Err(Unsupported(format!("{op} of {a_width} and {b_width} bits")));
            }
            (a, b)
        } else {
            self.aligned(a, b)?.0
        };
        Ok((format!("(ite ({op} {a} {b}) #b1 #b0)"), 1))
    }
}

const MAX_FP_EXPORT_OPERAND_BYTES: usize = 64 * 1024;

/// Raw sign mask, without reducing binary128 to a u64 payload.
fn float_sign_mask(width: u32) -> Result<u128, Unsupported> {
    crate::ast::FloatLayout::from_width(width)
        .map(|_| 1u128 << (width - 1))
        .ok_or_else(|| Unsupported(format!("unsupported FP width {width}")))
}

fn float_nan_term(value: &str, width: u32) -> Result<String, Unsupported> {
    let layout = crate::ast::FloatLayout::from_width(width)
        .ok_or_else(|| Unsupported(format!("unsupported FP width {width}")))?;
    if value.len() > MAX_FP_EXPORT_OPERAND_BYTES {
        return Err(Unsupported("FP predicate export operand budget".into()));
    }
    let exp = ((1u128 << layout.exponent_bits) - 1) << layout.exponent_lsb();
    let fraction = (1u128 << layout.fraction_bits) - 1;
    let nan = format!("(bvand (ite (= (bvand {value} (_ bv{exp} {width})) (_ bv{exp} {width})) #b1 #b0) (bvnot (ite (= (bvand {value} (_ bv{fraction} {width})) (_ bv0 {width})) #b1 #b0)))");
    Ok(if layout.explicit_integer_bit {
        format!("(bvand {nan} ((_ extract 63 63) {value}))")
    } else {
        nan
    })
}

fn float_invalid_term(value: &str) -> String {
    format!("(bvand (bvnot ((_ extract 63 63) {value})) (bvnot (ite (= ((_ extract 78 64) {value}) (_ bv0 15)) #b1 #b0)))")
}

/// Map a raw x87 encoding to a 79-bit implicit-integer value. Unsupported
/// encodings are excluded by the unordered predicate above.
fn float80_numeric_term(value: &str) -> String {
    let exp = format!("((_ extract 78 64) {value})");
    let pseudo = format!("(bvand (ite (= {exp} (_ bv0 15)) #b1 #b0) ((_ extract 63 63) {value}))");
    format!("(concat ((_ extract 79 79) {value}) (concat (ite (= {pseudo} #b1) (_ bv1 15) {exp}) ((_ extract 62 0) {value})))")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One comparison, printed the way lowering means it: a one-bit result
    /// asserted equal to `#b1`, the constant masked to its width.
    #[test]
    fn a_comparison_prints_as_a_one_bit_bitvector() {
        let x = SymExpr::new_var("x", 4);
        let symbol = symbol_for(&x).expect("symbol");
        let lt = SymExpr::Ult(Box::new(x), Box::new(SymExpr::new_const(0x1F, 4)));
        let script = script(&[lt]).expect("printable");
        assert_eq!(
            script,
            format!(
                "(set-logic QF_BV)\n\
                 (declare-const {symbol} (_ BitVec 4))\n\
                 (assert (= (ite (bvult {symbol} (_ bv15 4)) #b1 #b0) #b1))\n\
                 (check-sat)\n"
            )
        );
    }

    /// Lowering pads a narrower operand with zeros, so the printer does too.
    #[test]
    fn a_narrower_unsigned_operand_is_zero_extended() {
        let a = SymExpr::new_var("a", 8);
        let b = SymExpr::new_var("b", 4);
        let (a_sym, b_sym) = (symbol_for(&a).unwrap(), symbol_for(&b).unwrap());
        let eq = SymExpr::Eq(
            Box::new(SymExpr::Add(Box::new(a), Box::new(b))),
            Box::new(SymExpr::new_const(3, 8)),
        );
        let script = script(&[eq]).expect("printable");
        assert!(
            script.contains(&format!("(bvadd {a_sym} ((_ zero_extend 4) {b_sym}))")),
            "{script}"
        );
    }

    #[test]
    fn invalid_extract_bounds_are_refused_without_arithmetic_panics() {
        let inner = SymExpr::new_var("x", 8);

        let zero_width = SymExpr::Extract {
            expr: Box::new(inner.clone()),
            lsb: 0,
            size: 0,
        };
        assert_eq!(
            Printer::default().bitvector(&zero_width),
            Err(Unsupported("zero-width extract".to_string()))
        );

        let overflowing = SymExpr::Extract {
            expr: Box::new(inner),
            lsb: u32::MAX,
            size: 2,
        };
        assert_eq!(
            Printer::default().bitvector(&overflowing),
            Err(Unsupported(format!(
                "extract index overflow for lsb {} and size 2",
                u32::MAX
            )))
        );
    }

    /// A read through a store chain prints as `QF_ABV`, with the array
    /// declared at its own sort.
    #[test]
    fn a_read_over_a_write_prints_as_an_array_term() {
        let memory = SymExpr::new_array_var("m", 4, 8);
        let (i, j) = (SymExpr::new_var("i", 4), SymExpr::new_var("j", 4));
        let (m_sym, i_sym, j_sym) = (
            symbol_for(&memory).unwrap(),
            symbol_for(&i).unwrap(),
            symbol_for(&j).unwrap(),
        );
        let written = SymExpr::ArrayStore {
            array: Box::new(memory),
            index: Box::new(i),
            value: Box::new(SymExpr::new_const(7, 8)),
        };
        let read = SymExpr::ArraySelect {
            array: Box::new(written),
            index: Box::new(j),
        };
        let eq = SymExpr::Eq(Box::new(read), Box::new(SymExpr::new_const(7, 8)));
        let script = script(&[eq]).expect("printable");
        assert!(script.starts_with("(set-logic QF_ABV)\n"), "{script}");
        assert!(
            script.contains(&format!(
                "(declare-const {m_sym} (Array (_ BitVec 4) (_ BitVec 8)))"
            )),
            "{script}"
        );
        assert!(
            script.contains(&format!(
                "(select (store {m_sym} {i_sym} (_ bv7 8)) {j_sym})"
            )),
            "{script}"
        );
    }

    /// SMT-LIB has no select whose index is not the array's index sort, so
    /// there is no script that means the same thing.
    #[test]
    fn an_index_of_the_wrong_width_is_refused() {
        let memory = SymExpr::new_array_var("m", 4, 8);
        let read = SymExpr::ArraySelect {
            array: Box::new(memory.clone()),
            index: Box::new(SymExpr::new_var("wide", 8)),
        };
        let eq = SymExpr::Eq(Box::new(read), Box::new(SymExpr::new_const(0, 8)));
        assert!(script(&[eq]).is_err(), "8-bit index into a 4-bit domain");

        let stored = SymExpr::ArrayStore {
            array: Box::new(memory),
            index: Box::new(SymExpr::new_var("i", 4)),
            value: Box::new(SymExpr::new_var("wide_value", 16)),
        };
        let read = SymExpr::ArraySelect {
            array: Box::new(stored),
            index: Box::new(SymExpr::new_var("j", 4)),
        };
        let eq = SymExpr::Eq(Box::new(read), Box::new(SymExpr::new_const(0, 8)));
        assert!(script(&[eq]).is_err(), "16-bit value into 8-bit elements");
    }

    /// Zero-extending a signed operand would change its value, so it is
    /// refused -- as are an assertion that is not one bit and a float.
    #[test]
    fn what_cannot_be_printed_faithfully_is_refused() {
        let wide = SymExpr::new_var("w", 8);
        let narrow = SymExpr::new_var("n", 4);
        let signed = SymExpr::Slt(Box::new(wide.clone()), Box::new(narrow));
        assert!(script(&[signed]).is_err(), "mixed-width signed comparison");

        assert!(
            script(std::slice::from_ref(&wide)).is_err(),
            "an 8-bit assertion"
        );

        let float = SymExpr::FAdd(Box::new(wide.clone()), Box::new(wide));
        let eq = SymExpr::Eq(Box::new(float), Box::new(SymExpr::new_const(0, 8)));
        assert!(script(&[eq]).is_err(), "float arithmetic");
    }

    fn var(id: u32, sort: Sort) -> SymExpr {
        SymExpr::Var {
            id,
            name: format!("v{id}"),
            sort,
        }
    }

    fn arr(domain: u32, range: u32) -> Sort {
        Sort::Array {
            domain: Box::new(Sort::BitVector(domain)),
            range: Box::new(Sort::BitVector(range)),
        }
    }

    fn bx(e: SymExpr) -> Box<SymExpr> {
        Box::new(e)
    }

    /// Every operator under its SMT-LIB 2 name (the QF_BV logic's), with the
    /// width the printer reports for it.
    #[test]
    fn every_operator_prints_under_its_smtlib_name() {
        let (x, y, n) = (
            var(1, Sort::BitVector(8)),
            var(2, Sort::BitVector(8)),
            var(3, Sort::BitVector(4)),
        );
        let two = |f: fn(Box<SymExpr>, Box<SymExpr>) -> SymExpr| f(bx(x.clone()), bx(y.clone()));
        let cases: Vec<(SymExpr, &str, u32)> = vec![
            (two(SymExpr::Sub), "(bvsub v1 v2)", 8),
            (two(SymExpr::Mul), "(bvmul v1 v2)", 8),
            (two(SymExpr::Udiv), "(bvudiv v1 v2)", 8),
            (two(SymExpr::Urem), "(bvurem v1 v2)", 8),
            (two(SymExpr::Sdiv), "(bvsdiv v1 v2)", 8),
            (two(SymExpr::Srem), "(bvsrem v1 v2)", 8),
            (two(SymExpr::Smod), "(bvsmod v1 v2)", 8),
            (two(SymExpr::And), "(bvand v1 v2)", 8),
            (two(SymExpr::Or), "(bvor v1 v2)", 8),
            (two(SymExpr::Xor), "(bvxor v1 v2)", 8),
            (two(SymExpr::Shl), "(bvshl v1 v2)", 8),
            (two(SymExpr::Lshr), "(bvlshr v1 v2)", 8),
            (two(SymExpr::Ashr), "(bvashr v1 v2)", 8),
            (two(SymExpr::Eq), "(ite (= v1 v2) #b1 #b0)", 1),
            (two(SymExpr::Neq), "(bvnot (ite (= v1 v2) #b1 #b0))", 1),
            (two(SymExpr::Ule), "(ite (bvule v1 v2) #b1 #b0)", 1),
            (two(SymExpr::Slt), "(ite (bvslt v1 v2) #b1 #b0)", 1),
            (two(SymExpr::Sle), "(ite (bvsle v1 v2) #b1 #b0)", 1),
            (two(SymExpr::Sgt), "(ite (bvsgt v1 v2) #b1 #b0)", 1),
            (
                SymExpr::Extract {
                    expr: bx(x.clone()),
                    lsb: 4,
                    size: 4,
                },
                "((_ extract 7 4) v1)",
                4,
            ),
            (
                SymExpr::Extract {
                    expr: bx(x.clone()),
                    lsb: 0,
                    size: 8,
                },
                "((_ extract 7 0) v1)",
                8,
            ),
            (
                SymExpr::Concat(bx(x.clone()), bx(n.clone())),
                "(concat v1 v3)",
                12,
            ),
            (
                SymExpr::Const {
                    val: 0x1ff,
                    size: 8,
                },
                "(_ bv255 8)",
                8,
            ),
            (
                SymExpr::Const {
                    val: u64::MAX,
                    size: 64,
                },
                "(_ bv18446744073709551615 64)",
                64,
            ),
            (
                SymExpr::Ite {
                    cond: bx(var(4, Sort::BitVector(1))),
                    t: bx(x.clone()),
                    f: bx(n.clone()),
                },
                "(ite (= v4 #b1) v1 ((_ zero_extend 4) v3))",
                8,
            ),
        ];
        for (expr, text, width) in cases {
            assert_eq!(
                Printer::default().bitvector(&expr),
                Ok((text.to_string(), width)),
                "{expr:?}"
            );
        }
    }

    /// A signed operation reads the top bit as the sign, so operands of two
    /// widths are refused instead of zero-extended.
    #[test]
    fn signed_operations_and_shifts_refuse_mixed_widths() {
        let (x, n) = (var(1, Sort::BitVector(8)), var(3, Sort::BitVector(4)));
        let err = |e: SymExpr| Printer::default().bitvector(&e).unwrap_err().0;
        assert_eq!(
            err(SymExpr::Sdiv(bx(x.clone()), bx(n.clone()))),
            "bvsdiv of 8 and 4 bits"
        );
        assert_eq!(
            err(SymExpr::Shl(bx(x.clone()), bx(n.clone()))),
            "bvshl of a 8-bit value by a 4-bit amount"
        );
        assert_eq!(
            err(SymExpr::Slt(bx(x.clone()), bx(n.clone()))),
            "bvslt of 8 and 4 bits"
        );
        assert_eq!(
            err(SymExpr::Extract {
                expr: bx(x.clone()),
                lsb: 5,
                size: 4
            }),
            "extract [8:5] from 8 bits"
        );
        let f = SymExpr::new_float_var("f", 32);
        assert_eq!(err(SymExpr::FAdd(bx(f.clone()), bx(f))), "FAdd");
    }

    #[test]
    fn arrays_print_as_select_store_and_ite() {
        let (x, y, n) = (
            var(1, Sort::BitVector(8)),
            var(2, Sort::BitVector(8)),
            var(3, Sort::BitVector(4)),
        );
        let (mem, other) = (var(10, arr(8, 8)), var(11, arr(8, 8)));
        let mut p = Printer::default();
        let store = SymExpr::ArrayStore {
            array: bx(mem.clone()),
            index: bx(x.clone()),
            value: bx(y.clone()),
        };
        let read = SymExpr::ArraySelect {
            array: bx(store),
            index: bx(x.clone()),
        };
        assert_eq!(
            p.bitvector(&read),
            Ok(("(select (store v10 v1 v2) v1)".to_string(), 8))
        );
        let chosen = SymExpr::Ite {
            cond: bx(var(4, Sort::BitVector(1))),
            t: bx(mem.clone()),
            f: bx(other.clone()),
        };
        let read = SymExpr::ArraySelect {
            array: bx(chosen),
            index: bx(x.clone()),
        };
        assert_eq!(
            p.bitvector(&read),
            Ok(("(select (ite (= v4 #b1) v10 v11) v1)".to_string(), 8))
        );
        assert_eq!(p.declared_arrays.len(), 2);

        let array_err = |e: &SymExpr| Printer::default().array(e).unwrap_err().0;
        let bad_store = SymExpr::ArrayStore {
            array: bx(mem.clone()),
            index: bx(n.clone()),
            value: bx(y.clone()),
        };
        assert_eq!(
            array_err(&bad_store),
            "a store of 8 bits at a 4-bit index into an array from 8 to 8 bits"
        );
        let bad_value = SymExpr::ArrayStore {
            array: bx(mem.clone()),
            index: bx(x.clone()),
            value: bx(n.clone()),
        };
        assert!(array_err(&bad_value).starts_with("a store of 4 bits"));
        let mixed = SymExpr::Ite {
            cond: bx(var(4, Sort::BitVector(1))),
            t: bx(mem.clone()),
            f: bx(var(12, arr(4, 8))),
        };
        assert_eq!(array_err(&mixed), "an ite of two array sorts");
        assert_eq!(
            array_err(&SymExpr::new_const(0, 8)),
            "Const used as an array"
        );
        let wide_cond = SymExpr::Ite {
            cond: bx(x.clone()),
            t: bx(mem.clone()),
            f: bx(other),
        };
        assert_eq!(array_err(&wide_cond), "a 8-bit condition");
    }

    /// One symbol, one declaration: a second use at another sort is refused.
    #[test]
    fn a_symbol_keeps_the_sort_it_was_declared_with() {
        let mut p = Printer::default();
        p.bitvector(&var(20, Sort::BitVector(8))).unwrap();
        assert_eq!(
            p.bitvector(&var(20, Sort::BitVector(8))),
            Ok(("v20".to_string(), 8))
        );
        assert_eq!(
            p.bitvector(&var(20, Sort::BitVector(4))).unwrap_err().0,
            "symbol v20 declared with conflicting widths: 8 vs 4"
        );
        assert_eq!(
            p.array(&var(20, arr(8, 8))).unwrap_err().0,
            "symbol v20 collides between bitvector and array declarations"
        );

        let mut p = Printer::default();
        p.array(&var(21, arr(8, 8))).unwrap();
        assert!(p.array(&var(21, arr(8, 8))).is_ok());
        assert_eq!(
            p.array(&var(21, arr(4, 8))).unwrap_err().0,
            "array symbol v21 declared with conflicting sorts: (8, 8) vs (4, 8)"
        );
        assert_eq!(
            p.bitvector(&var(21, Sort::BitVector(8))).unwrap_err().0,
            "symbol v21 collides between bitvector and array declarations"
        );
    }
}
