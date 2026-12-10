//! SMT-LIB 2 input for the fragment [`super::script`] prints.
//!
//! This is the other half of the printer: a script written by
//! [`super::script`] -- or by anything that stays inside the same fragment --
//! reads back into [`SymExpr`] assertions this solver can answer, so a query
//! recorded from a real run can be solved again, by this solver and by an
//! external one, from the same file.
//!
//! The fragment, and nothing else (anything outside it is an error naming
//! the construct, never a guess):
//!
//! * commands `set-logic`, `set-info`, `set-option`, `declare-const`,
//!   `declare-fun` with no arguments, `assert`, `check-sat`, `exit`;
//! * sorts `(_ BitVec n)`, `Bool` (declared constants only through `ite`),
//!   and `(Array (_ BitVec d) (_ BitVec r))`;
//! * literals `(_ bvN w)` (N fitting its width), `#b...` and `#x...` (at most 512
//!   bits);
//! * `bvadd bvsub bvmul bvudiv bvurem bvsdiv bvsrem bvsmod bvand bvor bvxor
//!   bvshl bvlshr bvashr bvnot`, `concat`, `(_ extract h l)`,
//!   `(_ zero_extend k)`, `select`, `store`;
//! * `= bvult bvule bvslt bvsle bvsgt` (Bool), and `ite`.
//!
//! The printer encodes a one-bit result as `(ite C #b1 #b0)` and a condition
//! as `(= T #b1)`; both read back as the one-bit [`SymExpr`] they came from,
//! which is exact because this solver does not separate `Bool` from one-bit
//! vectors. A `zero_extend` under an operation that zero-extends its
//! narrower operand anyway is dropped when the result keeps its width (the
//! printer inserted it); anywhere else it becomes a [`SymExpr::Concat`] with
//! zero.

use std::collections::BTreeMap;

use crate::ast::{Sort, SymExpr};

/// A script read back: its declarations and assertions in order.
#[derive(Debug, Clone, Default)]
pub struct Script {
    /// The `set-logic` argument, if any.
    pub logic: Option<String>,
    /// `set-info` attributes in order, e.g. `(":status", "unsat")`.
    pub info: Vec<(String, String)>,
    /// Declared symbols and the variable each reads as. A fresh variable
    /// (a new [`SymExpr::Var`] id) is made for each.
    pub declarations: BTreeMap<String, SymExpr>,
    /// Asserted one-bit expressions, in script order.
    pub assertions: Vec<SymExpr>,
    /// How many `check-sat` commands the script holds.
    pub check_sats: usize,
}

impl Script {
    /// The value of a `set-info` attribute, e.g. `status`.
    pub fn info(&self, key: &str) -> Option<&str> {
        let key = key.trim_start_matches(':');
        self.info
            .iter()
            .find(|(name, _)| name.trim_start_matches(':') == key)
            .map(|(_, value)| value.as_str())
    }
}

/// Why a script could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadError {
    /// Byte offset of the offending token.
    pub offset: usize,
    pub message: String,
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SMT-LIB read error at byte {}: {}",
            self.offset, self.message
        )
    }
}

impl std::error::Error for ReadError {}

/// Read a script in the supported fragment.
pub fn parse_script(text: &str) -> Result<Script, ReadError> {
    let forms = parse_sexprs(text)?;
    let mut reader = Reader::default();
    for form in &forms {
        reader.command(form)?;
    }
    Ok(reader.script)
}

// ---------------------------------------------------------------------------
// S-expressions

#[derive(Debug, Clone)]
enum Sexp {
    Atom(String, usize),
    List(Vec<Sexp>, usize),
}

impl Sexp {
    fn offset(&self) -> usize {
        match self {
            Sexp::Atom(_, at) | Sexp::List(_, at) => *at,
        }
    }

    fn atom(&self) -> Option<&str> {
        match self {
            Sexp::Atom(text, _) => Some(text),
            Sexp::List(..) => None,
        }
    }
}

fn error<T>(offset: usize, message: impl Into<String>) -> Result<T, ReadError> {
    Err(ReadError {
        offset,
        message: message.into(),
    })
}

fn parse_sexprs(text: &str) -> Result<Vec<Sexp>, ReadError> {
    let bytes = text.as_bytes();
    let mut stack: Vec<(Vec<Sexp>, usize)> = Vec::new();
    let mut top = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b';' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'(' => {
                stack.push((Vec::new(), i));
                i += 1;
            }
            b')' => {
                let Some((items, at)) = stack.pop() else {
                    return error(i, "unbalanced ')'");
                };
                let list = Sexp::List(items, at);
                match stack.last_mut() {
                    Some((parent, _)) => parent.push(list),
                    None => top.push(list),
                }
                i += 1;
            }
            b'|' | b'"' => return error(i, "quoted symbols and strings are not supported"),
            c if c.is_ascii_whitespace() => i += 1,
            _ => {
                let start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'(' | b')' | b';' | b'|' | b'"')
                {
                    i += 1;
                }
                let atom = Sexp::Atom(text[start..i].to_string(), start);
                match stack.last_mut() {
                    Some((parent, _)) => parent.push(atom),
                    None => top.push(atom),
                }
            }
        }
    }
    if let Some((_, at)) = stack.last() {
        return error(*at, "unclosed '('");
    }
    Ok(top)
}

// ---------------------------------------------------------------------------
// Terms

/// A term and its sort. `Bool` terms are one-bit expressions too; the
/// distinction is kept only to reject ill-sorted scripts.
#[derive(Debug, Clone)]
enum Term {
    Bool(SymExpr),
    Bv(SymExpr, u32),
    /// `((_ zero_extend k) inner)`, kept apart so an operation that
    /// zero-extends anyway can drop it; anywhere else it is a `Concat`.
    Extended {
        inner: SymExpr,
        inner_width: u32,
        k: u32,
    },
    Array(SymExpr, u32, u32),
}

impl Term {
    /// A bitvector term as an expression and its width.
    fn into_bv(self) -> Option<(SymExpr, u32)> {
        match self {
            Term::Bv(expr, width) => Some((expr, width)),
            Term::Extended {
                inner,
                inner_width,
                k,
            } => Some((
                SymExpr::Concat(
                    Box::new(SymExpr::Const { val: 0, size: k }),
                    Box::new(inner),
                ),
                inner_width + k,
            )),
            _ => None,
        }
    }

    fn bv_width(&self) -> Option<u32> {
        match self {
            Term::Bv(_, width) => Some(*width),
            Term::Extended { inner_width, k, .. } => Some(inner_width + k),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Reader {
    script: Script,
}

fn numeral(sexp: &Sexp, what: &str) -> Result<u64, ReadError> {
    match sexp.atom().and_then(|text| text.parse::<u64>().ok()) {
        Some(n) => Ok(n),
        None => error(sexp.offset(), format!("expected a numeral for {what}")),
    }
}

fn width_of(sexp: &Sexp, what: &str) -> Result<u32, ReadError> {
    let n = numeral(sexp, what)?;
    match u32::try_from(n) {
        Ok(n) if n > 0 => Ok(n),
        _ => error(
            sexp.offset(),
            format!("{what} must be between 1 and 2^32-1"),
        ),
    }
}

/// Parse a bounded unsigned literal without truncating high bits.
fn literal(digits: &str, radix: u32, width: u32, at: usize) -> Result<Term, ReadError> {
    if !(1..=crate::ast::MAX_BITVECTOR_WIDTH).contains(&width) || digits.is_empty() {
        return error(at, "bitvector literal width outside 1..=512");
    }
    let mut bytes = vec![0u8; width.div_ceil(8) as usize];
    for digit in digits.chars() {
        let Some(mut carry) = digit.to_digit(radix) else {
            return error(at, "invalid bitvector literal digit");
        };
        for byte in &mut bytes {
            carry += u32::from(*byte) * radix;
            *byte = carry as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return error(
                at,
                format!("bitvector literal does not fit in {width} bits"),
            );
        }
    }
    let Some(expr) = SymExpr::new_bv_from_le_bytes(&bytes, width) else {
        return error(
            at,
            format!("bitvector literal does not fit in {width} bits"),
        );
    };
    Ok(Term::Bv(expr, width))
}

fn is_atom(sexp: &Sexp, text: &str) -> bool {
    sexp.atom() == Some(text)
}

fn two<'a>(args: &'a [Sexp], at: usize, op: &str) -> Result<(&'a Sexp, &'a Sexp), ReadError> {
    match args {
        [a, b] => Ok((a, b)),
        _ => error(at, format!("{op} takes two arguments")),
    }
}

/// See [`Reader::aligned`].
fn align(a: Term, b: Term, at: usize) -> Result<(SymExpr, SymExpr, u32), ReadError> {
    let (Some(a_width), Some(b_width)) = (a.bv_width(), b.bv_width()) else {
        return error(at, "expected bitvector operands");
    };
    if a_width != b_width {
        return error(at, format!("operands of {a_width} and {b_width} bits"));
    }
    let extended = |term: &Term| matches!(term, Term::Extended { .. });
    let narrow = |term: Term| match term {
        Term::Extended { inner, .. } => inner,
        other => other.into_bv().expect("a bitvector").0,
    };
    let full = |term: Term| term.into_bv().expect("a bitvector").0;
    Ok(match (extended(&a), extended(&b)) {
        // Dropping one keeps the width: the other operand is full width.
        (true, false) => (narrow(a), full(b), a_width),
        (false, true) => (full(a), narrow(b), a_width),
        _ => (full(a), full(b), a_width),
    })
}

impl Reader {
    fn command(&mut self, form: &Sexp) -> Result<(), ReadError> {
        let Sexp::List(items, at) = form else {
            return error(form.offset(), "expected a command");
        };
        let Some(head) = items.first().and_then(Sexp::atom) else {
            return error(*at, "expected a command name");
        };
        match head {
            "set-logic" => {
                let [_, logic] = items.as_slice() else {
                    return error(*at, "set-logic takes one argument");
                };
                let Some(logic) = logic.atom() else {
                    return error(logic.offset(), "expected a logic name");
                };
                self.script.logic = Some(logic.to_string());
            }
            "set-info" => {
                let [_, key, value] = items.as_slice() else {
                    return error(*at, "set-info takes an attribute and a value");
                };
                let (Some(key), Some(value)) = (key.atom(), value.atom()) else {
                    return error(*at, "set-info values must be atoms here");
                };
                self.script.info.push((key.to_string(), value.to_string()));
            }
            "set-option" | "exit" => {}
            "declare-const" => {
                let [_, name, sort] = items.as_slice() else {
                    return error(*at, "declare-const takes a name and a sort");
                };
                self.declare(name, sort)?;
            }
            "declare-fun" => {
                let [_, name, args, sort] = items.as_slice() else {
                    return error(*at, "declare-fun takes a name, arguments and a sort");
                };
                if !matches!(args, Sexp::List(args, _) if args.is_empty()) {
                    return error(args.offset(), "declare-fun with arguments is not supported");
                }
                self.declare(name, sort)?;
            }
            "assert" => {
                let [_, body] = items.as_slice() else {
                    return error(*at, "assert takes one term");
                };
                match self.term(body)? {
                    Term::Bool(expr) => self.script.assertions.push(expr),
                    _ => return error(body.offset(), "an assertion must be Bool"),
                }
            }
            "check-sat" => self.script.check_sats += 1,
            other => return error(*at, format!("unsupported command {other}")),
        }
        Ok(())
    }

    fn declare(&mut self, name: &Sexp, sort: &Sexp) -> Result<(), ReadError> {
        let Some(name) = name.atom() else {
            return error(name.offset(), "expected a symbol");
        };
        if self.script.declarations.contains_key(name) {
            return error(sort.offset(), format!("{name} is declared twice"));
        }
        let var = match self.sort(sort)? {
            Sort::BitVector(width) => SymExpr::new_var(name, width),
            Sort::Array { domain, range } => {
                let (Sort::BitVector(d), Sort::BitVector(r)) = (*domain, *range) else {
                    return error(sort.offset(), "arrays must map bitvectors to bitvectors");
                };
                SymExpr::new_array_var(name, d, r)
            }
            Sort::Float(_) => return error(sort.offset(), "floating-point sorts"),
        };
        self.script.declarations.insert(name.to_string(), var);
        Ok(())
    }

    fn sort(&self, sort: &Sexp) -> Result<Sort, ReadError> {
        match sort {
            Sexp::List(items, at) => match items.as_slice() {
                [under, bitvec, width] if is_atom(under, "_") && is_atom(bitvec, "BitVec") => {
                    Ok(Sort::BitVector(width_of(width, "a BitVec width")?))
                }
                [array, domain, range] if is_atom(array, "Array") => Ok(Sort::Array {
                    domain: Box::new(self.sort(domain)?),
                    range: Box::new(self.sort(range)?),
                }),
                _ => error(*at, "unsupported sort"),
            },
            Sexp::Atom(name, at) => error(*at, format!("unsupported sort {name}")),
        }
    }

    fn bv(&self, sexp: &Sexp) -> Result<(SymExpr, u32), ReadError> {
        match self.term(sexp)?.into_bv() {
            Some(bv) => Ok(bv),
            None => error(sexp.offset(), "expected a bitvector term"),
        }
    }

    fn boolean(&self, sexp: &Sexp) -> Result<SymExpr, ReadError> {
        match self.term(sexp)? {
            Term::Bool(expr) => Ok(expr),
            _ => error(sexp.offset(), "expected a Bool term"),
        }
    }

    fn array(&self, sexp: &Sexp) -> Result<(SymExpr, u32, u32), ReadError> {
        match self.term(sexp)? {
            Term::Array(expr, d, r) => Ok((expr, d, r)),
            _ => error(sexp.offset(), "expected an array term"),
        }
    }

    /// Two operands of an operation that zero-extends the narrower one
    /// (this solver's unsigned operations, equality and `ite` arms), each
    /// parsed once. A `zero_extend` the printer added for that is dropped,
    /// provided the other operand still carries the full width.
    fn aligned(&self, a: &Sexp, b: &Sexp) -> Result<(SymExpr, SymExpr, u32), ReadError> {
        let a_term = self.term(a)?;
        let b_term = self.term(b)?;
        align(a_term, b_term, a.offset())
    }

    fn term(&self, sexp: &Sexp) -> Result<Term, ReadError> {
        match sexp {
            Sexp::Atom(text, at) => self.atom_term(text, *at),
            Sexp::List(items, at) => self.application(items, *at),
        }
    }

    fn atom_term(&self, text: &str, at: usize) -> Result<Term, ReadError> {
        if let Some(bits) = text.strip_prefix("#b") {
            return literal(bits, 2, u32::try_from(bits.len()).unwrap_or(u32::MAX), at);
        }
        if let Some(digits) = text.strip_prefix("#x") {
            let width = u32::try_from(digits.len())
                .unwrap_or(u32::MAX)
                .saturating_mul(4);
            return literal(digits, 16, width, at);
        }
        match text {
            "true" => return Ok(Term::Bool(SymExpr::Const { val: 1, size: 1 })),
            "false" => return Ok(Term::Bool(SymExpr::Const { val: 0, size: 1 })),
            _ => {}
        }
        let Some(var) = self.script.declarations.get(text) else {
            return error(at, format!("undeclared symbol {text}"));
        };
        Ok(match var {
            SymExpr::Var {
                sort: Sort::BitVector(width),
                ..
            } => Term::Bv(var.clone(), *width),
            SymExpr::Var {
                sort: Sort::Array { domain, range },
                ..
            } => match (domain.as_ref(), range.as_ref()) {
                (Sort::BitVector(d), Sort::BitVector(r)) => Term::Array(var.clone(), *d, *r),
                _ => return error(at, "unsupported array sort"),
            },
            _ => return error(at, format!("unsupported symbol {text}")),
        })
    }

    fn application<'a>(&self, items: &'a [Sexp], at: usize) -> Result<Term, ReadError> {
        let Some((head, args)) = items.split_first() else {
            return error(at, "empty application");
        };
        if let Sexp::List(index, _) = head {
            return self.indexed(index, args, at);
        }
        // `(_ bvN w)`: an indexed constant, not an application.
        if is_atom(head, "_") {
            return self.indexed(items, &[], at);
        }
        let op = head.atom().expect("an atom");
        let binary = |args: &'a [Sexp]| two(args, at, op);
        use SymExpr::*;
        let unsigned =
            |make: fn(Box<SymExpr>, Box<SymExpr>) -> SymExpr| -> Result<Term, ReadError> {
                let (a, b) = binary(args)?;
                let (a, b, width) = self.aligned(a, b)?;
                Ok(Term::Bv(make(Box::new(a), Box::new(b)), width))
            };
        let same = |make: fn(Box<SymExpr>, Box<SymExpr>) -> SymExpr| -> Result<Term, ReadError> {
            let (a, b) = binary(args)?;
            let (a_expr, a_width) = self.bv(a)?;
            let (b_expr, b_width) = self.bv(b)?;
            if a_width != b_width {
                return error(at, format!("{op} of {a_width} and {b_width} bits"));
            }
            Ok(Term::Bv(make(Box::new(a_expr), Box::new(b_expr)), a_width))
        };
        let compare = |make: fn(Box<SymExpr>, Box<SymExpr>) -> SymExpr,
                       signed: bool|
         -> Result<Term, ReadError> {
            let (a, b) = binary(args)?;
            let (a, b) = if signed {
                let (a_expr, a_width) = self.bv(a)?;
                let (b_expr, b_width) = self.bv(b)?;
                if a_width != b_width {
                    return error(at, format!("{op} of {a_width} and {b_width} bits"));
                }
                (a_expr, b_expr)
            } else {
                let (a, b, _) = self.aligned(a, b)?;
                (a, b)
            };
            Ok(Term::Bool(make(Box::new(a), Box::new(b))))
        };
        match op {
            "bvadd" => unsigned(Add),
            "bvsub" => unsigned(Sub),
            "bvmul" => unsigned(Mul),
            "bvudiv" => unsigned(Udiv),
            "bvurem" => unsigned(Urem),
            "bvand" => unsigned(And),
            "bvor" => unsigned(Or),
            "bvxor" => unsigned(Xor),
            "bvsdiv" => same(Sdiv),
            "bvsrem" => same(Srem),
            "bvsmod" => same(Smod),
            "bvshl" => same(Shl),
            "bvlshr" => same(Lshr),
            "bvashr" => same(Ashr),
            "bvult" => compare(Ult, false),
            "bvule" => compare(Ule, false),
            "bvslt" => compare(Slt, true),
            "bvsle" => compare(Sle, true),
            "bvsgt" => compare(Sgt, true),
            "=" => self.equal(args, at),
            "bvnot" => {
                let [a] = args else {
                    return error(at, "bvnot takes one argument");
                };
                let (expr, width) = self.bv(a)?;
                Ok(Term::Bv(
                    match expr {
                        // The printer's `Neq`: `(bvnot (ite (= a b) #b1 #b0))`.
                        Eq(a, b) => Neq(a, b),
                        other if width > 64 => SymExpr::new_not(other),
                        other => Xor(
                            Box::new(other),
                            Box::new(SymExpr::Const {
                                val: crate::ast::bitvector_mask(width),
                                size: width,
                            }),
                        ),
                    },
                    width,
                ))
            }
            "concat" => {
                let (a, b) = binary(args)?;
                let (a, a_width) = self.bv(a)?;
                let (b, b_width) = self.bv(b)?;
                let Some(width) = a_width.checked_add(b_width) else {
                    return error(at, "concat width overflow");
                };
                Ok(Term::Bv(Concat(Box::new(a), Box::new(b)), width))
            }
            "select" => {
                let (array, index) = binary(args)?;
                let (array, domain, range) = self.array(array)?;
                let (index, index_width) = self.bv(index)?;
                if index_width != domain {
                    return error(at, "select index is not the array's index sort");
                }
                Ok(Term::Bv(
                    ArraySelect {
                        array: Box::new(array),
                        index: Box::new(index),
                    },
                    range,
                ))
            }
            "store" => {
                let [array, index, value] = args else {
                    return error(at, "store takes three arguments");
                };
                let (array, domain, range) = self.array(array)?;
                let (index, index_width) = self.bv(index)?;
                let (value, value_width) = self.bv(value)?;
                if index_width != domain || value_width != range {
                    return error(at, "store index or value is not the array's sort");
                }
                Ok(Term::Array(
                    ArrayStore {
                        array: Box::new(array),
                        index: Box::new(index),
                        value: Box::new(value),
                    },
                    domain,
                    range,
                ))
            }
            "ite" => self.ite(args, at),
            other => error(at, format!("unsupported operation {other}")),
        }
    }

    /// `=` between bitvectors is a Bool comparison; `(= T #b1)` with a
    /// one-bit `T` is the printer's condition encoding and reads as `T`.
    fn equal(&self, args: &[Sexp], at: usize) -> Result<Term, ReadError> {
        let [a, b] = args else {
            return error(at, "= takes two arguments here");
        };
        let a_term = self.term(a)?;
        if is_atom(b, "#b1") {
            if let Term::Bv(expr, 1) = a_term {
                return Ok(Term::Bool(expr));
            }
        }
        let b_term = self.term(b)?;
        match (a_term, b_term) {
            (Term::Bool(a), Term::Bool(b)) => Ok(Term::Bool(SymExpr::Eq(Box::new(a), Box::new(b)))),
            (
                a @ (Term::Bv(..) | Term::Extended { .. }),
                b @ (Term::Bv(..) | Term::Extended { .. }),
            ) => {
                let (a, b, _) = align(a, b, at)?;
                Ok(Term::Bool(SymExpr::Eq(Box::new(a), Box::new(b))))
            }
            _ => error(at, "= of different sorts, or of arrays"),
        }
    }

    fn ite(&self, args: &[Sexp], at: usize) -> Result<Term, ReadError> {
        let [cond, t, f] = args else {
            return error(at, "ite takes three arguments");
        };
        let cond = self.boolean(cond)?;
        // The printer's one-bit result: `(ite C #b1 #b0)`.
        if is_atom(t, "#b1") && is_atom(f, "#b0") {
            return Ok(Term::Bv(cond, 1));
        }
        let t_offset = t.offset();
        match self.term(t)? {
            t @ (Term::Bv(..) | Term::Extended { .. }) => {
                let (t, f, width) = align(t, self.term(f)?, t_offset)?;
                Ok(Term::Bv(
                    SymExpr::Ite {
                        cond: Box::new(cond),
                        t: Box::new(t),
                        f: Box::new(f),
                    },
                    width,
                ))
            }
            Term::Array(t_expr, d, r) => {
                let (f_expr, f_d, f_r) = self.array(f)?;
                if (d, r) != (f_d, f_r) {
                    return error(at, "ite of two array sorts");
                }
                Ok(Term::Array(
                    SymExpr::Ite {
                        cond: Box::new(cond),
                        t: Box::new(t_expr),
                        f: Box::new(f_expr),
                    },
                    d,
                    r,
                ))
            }
            Term::Bool(t) => {
                let f = self.boolean(f)?;
                Ok(Term::Bool(SymExpr::Ite {
                    cond: Box::new(cond),
                    t: Box::new(t),
                    f: Box::new(f),
                }))
            }
        }
    }

    fn indexed(&self, index: &[Sexp], args: &[Sexp], at: usize) -> Result<Term, ReadError> {
        match index {
            [under, name, n] if is_atom(under, "_") && is_atom(name, "zero_extend") => {
                let k = numeral(n, "a zero_extend count")?;
                let [inner] = args else {
                    return error(at, "zero_extend takes one argument");
                };
                let (inner, width) = self.bv(inner)?;
                if k == 0 {
                    return Ok(Term::Bv(inner, width));
                }
                let k = width_of(n, "a zero_extend count")?;
                if width.checked_add(k).is_none() {
                    return error(at, "zero_extend width overflow");
                }
                Ok(Term::Extended {
                    inner,
                    inner_width: width,
                    k,
                })
            }
            [under, name, high, low] if is_atom(under, "_") && is_atom(name, "extract") => {
                let high = numeral(high, "an extract bound")?;
                let low = numeral(low, "an extract bound")?;
                let [inner] = args else {
                    return error(at, "extract takes one argument");
                };
                let (inner, width) = self.bv(inner)?;
                if low > high || high >= u64::from(width) {
                    return error(at, format!("extract [{high}:{low}] from {width} bits"));
                }
                let size = (high - low + 1) as u32;
                Ok(Term::Bv(
                    SymExpr::Extract {
                        expr: Box::new(inner),
                        lsb: low as u32,
                        size,
                    },
                    size,
                ))
            }
            [under, name, width] if is_atom(under, "_") && args.is_empty() => {
                let Some(digits) = name.atom().and_then(|n| n.strip_prefix("bv")) else {
                    return error(at, "unsupported indexed constant");
                };
                let width = width_of(width, "a constant width")?;
                literal(digits, 10, width, at)
            }
            _ => error(at, "unsupported indexed operation"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The printer's encodings read back as the one-bit expressions they
    /// came from.
    #[test]
    fn the_printers_bool_encodings_read_back_as_one_bit_terms() {
        let script = parse_script(
            "(set-logic QF_BV)\n\
             (set-info :status unsat)\n\
             (declare-const x (_ BitVec 8))\n\
             (declare-const y (_ BitVec 4))\n\
             (assert (= (ite (bvult x ((_ zero_extend 4) y)) #b1 #b0) #b1))\n\
             (assert (= (bvnot (ite (= x (_ bv3 8)) #b1 #b0)) #b1))\n\
             (check-sat)\n",
        )
        .expect("reads");
        assert_eq!(script.info("status"), Some("unsat"));
        assert_eq!(script.check_sats, 1);
        let x = script.declarations["x"].clone();
        let y = script.declarations["y"].clone();
        assert_eq!(
            script.assertions,
            vec![
                // The zero_extend the printer added is gone again.
                SymExpr::Ult(Box::new(x.clone()), Box::new(y)),
                SymExpr::Neq(Box::new(x), Box::new(SymExpr::Const { val: 3, size: 8 })),
            ]
        );
    }

    /// Where dropping a zero_extend would change the width, it is kept.
    #[test]
    fn a_zero_extend_that_sets_the_width_is_kept() {
        let script = parse_script(
            "(declare-const a (_ BitVec 4))\n\
             (declare-const b (_ BitVec 4))\n\
             (assert (= (bvadd ((_ zero_extend 4) a) ((_ zero_extend 4) b)) (_ bv16 8)))\n",
        )
        .expect("reads");
        let SymExpr::Eq(sum, _) = &script.assertions[0] else {
            panic!("{:?}", script.assertions[0]);
        };
        let SymExpr::Add(a, b) = sum.as_ref() else {
            panic!("{sum:?}");
        };
        assert!(matches!(a.as_ref(), SymExpr::Concat(..)), "{a:?}");
        assert!(matches!(b.as_ref(), SymExpr::Concat(..)), "{b:?}");
    }

    /// Anything outside the fragment is an error naming it.
    #[test]
    fn what_is_outside_the_fragment_is_refused() {
        let cases = [
            ("(declare-const x Int)", "unsupported sort"),
            (
                "(declare-const x (_ BitVec 8))(assert (bvsge x x))",
                "bvsge",
            ),
            ("(declare-fun f ((_ BitVec 8)) (_ BitVec 8))", "arguments"),
            (
                "(declare-const x (_ BitVec 8))(assert (= x (_ bv1 4)))",
                "operands of 8 and 4",
            ),
            ("(declare-const x (_ BitVec 8))(assert x)", "must be Bool"),
            ("(assert (= y y))", "undeclared symbol y"),
            ("(push 1)", "unsupported command push"),
            (
                "(assert (= (_ bv256 8) (_ bv0 8)))",
                "does not fit in 8 bits",
            ),
            ("(assert true", "unclosed"),
            ("(declare-const |x y| (_ BitVec 8))", "quoted"),
        ];
        for (text, expected) in cases {
            let err = parse_script(text).expect_err(text);
            assert!(err.message.contains(expected), "{text}: {err}");
        }
    }
}
