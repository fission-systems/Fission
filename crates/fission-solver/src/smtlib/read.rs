//! SMT-LIB 2 input for the fragment [`super::script`] prints.
//!
//! This is the other half of the printer: a script written by
//! [`super::script`] -- or by anything that stays inside the same fragment --
//! reads back into [`SymExpr`] assertions this solver can answer, so a query
//! recorded from a real run can be solved again, by this solver and by an
//! external one, from the same file.
//!
//! Supports Boolean, bitvector, array read/write, and IEEE
//! binary16/32/64/128 and x87 extended (`(_ FloatingPoint 15 64)`) terms. Unsupported
//! operators and sorts are explicit errors.
//! FP equality is abstract equality (NaNs equal, signed zeros distinct), not fp.eq.
//! Sort aliases (nullary or parametric, `(define-sort Vec (X) (Array (_ BitVec 8) X))`)
//! and nonrecursive, typed function definitions are accepted.
//! Ground BV-array equality is reduced to bounded read and witness axioms.
//! `declare-fun` with arguments declares an uninterpreted function: an array
//! variable when its sorts fit the array theory, pairwise congruence axioms
//! when they do not; with an array argument or result, or a RoundingMode result,
//! every pair of applications gets a congruence axiom over array equalities.
//! `declare-sort` stands a bitvector wide enough for the
//! distinct ground terms of the sort in for it.
//! [`parse_script`] reads one non-incremental query; [`parse_incremental_script`]
//! also reads `push`, `pop`, several `check-sat` and `check-sat-assuming`,
//! and returns the problem of each check, with `get-model`, `get-value`,
//! `get-info`, `echo`, `reset` and `reset-assertions` as ordered steps that
//! [`super::run_script`] answers.
//!
//! The printer encodes a one-bit result as `(ite C #b1 #b0)` and a condition
//! as `(= T #b1)`; both read back as the one-bit [`SymExpr`] they came from,
//! which is exact because this solver does not separate `Bool` from one-bit
//! vectors. A `zero_extend` under an operation that zero-extends its
//! narrower operand anyway is dropped when the result keeps its width (the
//! printer inserted it); anywhere else it becomes a [`SymExpr::Concat`] with
//! zero.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use super::real::{Big, Rational};
use crate::arith::{ArithProblem, ArithVar, Atom, Poly};

mod arith_terms;
mod real_terms;
use crate::ast::{FpConversion, FpOperation, FpRounding, SymExpr};
use crate::theory::array::{ground_extensionality, GroundArrayEquality};
use real_terms::{RealTerm, Rel, Unspecified};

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
    /// SMT-LIB scalar sorts that are represented as bitvectors internally.
    pub bool_symbols: Vec<String>,
    pub rounding_symbols: Vec<String>,
    /// Symbols of an uninterpreted sort (`declare-sort`), each a bitvector
    /// whose value only names an element.
    pub opaque_symbols: Vec<String>,
    /// Asserted one-bit expressions, in script order.
    pub assertions: Vec<SymExpr>,
    /// How many `check-sat` commands the script holds.
    pub check_sats: usize,
    /// The `Int` and `Real` variables and the comparison atoms over them
    /// (see [`crate::arith`]); decide the script with
    /// [`crate::arith::check_sat`] when it is not empty.
    pub arith: ArithProblem,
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

/// Upper bound on the tree nodes of the congruence axioms generated eagerly
/// for FP conversions and for functions without a table.
const MAX_CONGRUENCE_TREE_NODES: usize = 200_000;

/// Read a script in the supported fragment.
///
/// The script is one non-incremental query: a single `check-sat`, no `push`
/// or `pop`. [`parse_incremental_script`] reads the incremental commands.
pub fn parse_script(text: &str) -> Result<Script, ReadError> {
    let forms = parse_sexprs(text)?;
    let mut reader = read_commands(&forms, false)?;
    let mut assertions = std::mem::take(&mut reader.script.assertions);
    reader.complete(&mut assertions, &[])?;
    reader.script.assertions = assertions;
    reader.script.arith = reader.arith_problem();
    Ok(reader.script)
}

/// The sort of a declared constant or of a `get-value` term, as a model
/// prints it. Arrays and functions are not values here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueSort {
    Bool,
    BitVec(u32),
    /// `(_ FloatingPoint eb sb)`; the stored bits are the solver's layout,
    /// which for x87 has an explicit integer bit.
    Float {
        eb: u32,
        sb: u32,
    },
    RoundingMode,
    /// An element of a `declare-sort` sort: its name and number.
    Uninterpreted {
        name: String,
        id: u32,
    },
    Int,
    Real,
}

/// A term of `get-value`: how it was written, the bitvector expression that
/// holds its value, and its sort.
#[derive(Debug, Clone)]
pub struct ValueTerm {
    pub text: String,
    /// Always bitvector-sorted (an FP term is bit-cast); a constant for an
    /// `Int` or `Real` term, whose value is [`ValueTerm::poly`].
    pub expr: SymExpr,
    pub sort: ValueSort,
    /// The polynomial an `Int` or `Real` term has, evaluated in the model.
    pub poly: Option<Poly>,
    /// Arithmetic variables, atoms and axioms reading the term made.
    pub extra: ArithExtra,
}

/// What reading a `get-value` term added to the arithmetic problem: the
/// check it follows must include them to know the term's value.
#[derive(Debug, Clone, Default)]
pub struct ArithExtra {
    /// Index of the first of `vars` in the problem's variables.
    pub vars_start: usize,
    pub vars: Vec<ArithVar>,
    pub atoms: Vec<Atom>,
    pub axioms: Vec<SymExpr>,
}

/// One output-producing step of an incremental script, in script order.
#[derive(Debug, Clone)]
pub enum Step {
    /// The n-th of [`IncrementalScript::checks`].
    Check(usize),
    /// `(echo "text")`: the string literal as written, quotes included.
    Echo(String),
    /// `(get-info :keyword)`.
    GetInfo(String),
    /// `(get-info :keyword)` with a static answer resolved while reading.
    InfoText(String),
    /// `(get-option :keyword)`: its current value, or `unsupported`.
    GetOption(String),
    GetModel,
    GetValue(Vec<ValueTerm>),
    /// `(eval term)`: evaluate one term in the model of the last check.
    Eval(Box<ValueTerm>),
    /// `(simplify term)`: validated; its text is returned unchanged.
    Simplify(String),
    /// A model/assignment query made while `:produce-models` is false.
    ModelUnavailable,
    /// `(get-assignment)`: the named Boolean terms and their model values.
    GetAssignment,
    /// `(get-assertions)`: the asserted terms in force, as written.
    GetAssertions(Vec<String>),
    /// `(get-unsat-core)`; whether `:produce-unsat-cores` was set.
    GetUnsatCore {
        enabled: bool,
    },
    /// `(get-unsat-assumptions)`; whether `:produce-unsat-assumptions` was set.
    GetUnsatAssumptions {
        enabled: bool,
    },
    /// `(get-proof)`: answered with an error, said plainly.
    GetProof,
    /// A command that changes the assertion stack (`assert`, `push`, `pop`,
    /// `reset`, `reset-assertions`): the model of the last check is gone.
    Invalidate,
}

/// One `check-sat` (or `check-sat-assuming`) of an incremental script: the
/// complete problem it asks about, independent of every other check.
#[derive(Debug, Clone, Default)]
pub struct Check {
    /// Every assertion in force at the check, in script order, followed by
    /// the axioms this reader generates for it (declaration ranges, FP
    /// conversion and function congruence, array extensionality).
    pub assertions: Vec<SymExpr>,
    /// The one-bit literals of `check-sat-assuming`, empty for `check-sat`.
    /// They hold for this check only.
    pub assumptions: Vec<SymExpr>,
    /// The symbols declared and not popped at the check.
    pub declarations: BTreeMap<String, SymExpr>,
    /// Which of them are `Bool` / `RoundingMode`.
    pub bool_symbols: Vec<String>,
    pub rounding_symbols: Vec<String>,
    pub opaque_symbols: Vec<String>,
    /// The sort of each declared constant (not of arrays and functions).
    pub sorts: BTreeMap<String, ValueSort>,
    /// Width of the bitvector for each `declare-sort` sort, by number.
    pub opaque_widths: Vec<u32>,
    /// The functions declared and in scope.
    pub functions: Vec<String>,
    /// The named assertions (`(assert (! t :named n))`): the name and the
    /// index of the assertion in [`Check::assertions`].
    pub named: Vec<(String, usize)>,
    /// The named Boolean terms in scope and their expressions, for
    /// `get-assignment`.
    pub named_bools: Vec<(String, SymExpr)>,
    /// The text of each assumption, for `get-unsat-assumptions`.
    pub assumption_texts: Vec<String>,
    /// The arithmetic variables and atoms in scope at the check.
    pub arith: ArithProblem,
}

/// An incremental script read back: its `check-sat` commands, each with the
/// problem it asks about.
#[derive(Debug, Clone, Default)]
pub struct IncrementalScript {
    pub logic: Option<String>,
    pub info: Vec<(String, String)>,
    /// One entry per `check-sat` / `check-sat-assuming`, in script order.
    pub checks: Vec<Check>,
    /// The checks and the commands that print, in script order.
    pub steps: Vec<Step>,
}

/// The deepest `push` nesting a script may build.
const MAX_SCOPE_DEPTH: usize = 4096;

/// Read a script that may use `push`, `pop`, several `check-sat` and
/// `check-sat-assuming`.
///
/// Every check carries a self-contained problem ([`Check`]), so the verdict
/// of one never depends on the order of the others: a consumer can answer
/// each with a fresh [`crate::Solver`], or share one and pop between checks.
/// `pop` removes what the scope added: its assertions and every symbol,
/// function and sort it declared or defined, so a name is free again
/// afterwards. A `pop` past level 0 and `(set-option :global-declarations
/// true)` (declarations that survive a pop) are errors. The expansion
/// budgets that bound each script's work are counted over the whole script,
/// not per check.
pub fn parse_incremental_script(text: &str) -> Result<IncrementalScript, ReadError> {
    let forms = parse_sexprs(text)?;
    let reader = read_commands(&forms, true)?;
    Ok(IncrementalScript {
        logic: reader.script.logic,
        info: reader.script.info,
        checks: reader.checks,
        steps: reader.steps,
    })
}

/// Run the commands. A script with `declare-sort` is read twice: the first
/// reading counts the terms of each sort, the second encodes each sort in the
/// width that holds them ([`Reader::opaque_widths`]).
fn read_commands(forms: &[Sexp], incremental: bool) -> Result<Reader, ReadError> {
    let declares_sort = forms.iter().any(|form| {
        matches!(form, Sexp::List(items, _)
            if items.first().and_then(Sexp::atom) == Some("declare-sort"))
    });
    let mut widths = Vec::new();
    if declares_sort {
        let mut counting = Reader {
            incremental,
            counting: true,
            ..Reader::default()
        };
        for form in forms {
            counting.command(form)?;
        }
        let constants = counting.opaque_constants.borrow();
        let applications = counting.opaque_applications.borrow();
        for (constants, applications) in constants.iter().zip(applications.iter()) {
            // One element at least, and an exact power of two is enough.
            let terms = (constants + applications.len()).max(2);
            let width = usize::BITS - (terms - 1).leading_zeros();
            if width > MAX_OPAQUE_WIDTH {
                return error(0, "too many terms of an uninterpreted sort");
            }
            widths.push(width);
        }
    }
    let mut reader = Reader {
        incremental,
        opaque_widths: widths,
        ..Reader::default()
    };
    for form in forms {
        reader.command(form)?;
    }
    Ok(reader)
}

impl Reader {
    /// Append the axioms a query needs beyond what the script asserted:
    /// congruence of the FP conversions and functions without a table, then
    /// ground array extensionality over `assertions` and `assumptions`.
    ///
    /// Each is a fact about fresh variables or Skolem witnesses that holds in
    /// every model, so keeping one for a term that a `pop` removed is
    /// harmless; the recorded terms are truncated at a pop all the same, so
    /// that the cost follows what is in scope.
    fn complete(
        &self,
        assertions: &mut Vec<SymExpr>,
        assumptions: &[SymExpr],
    ) -> Result<(), ReadError> {
        // Undefined FP-to-BV conversions are still functions: identical abstract
        // inputs must produce identical outputs even when SMT-LIB leaves them unspecified.
        let conversions = self.conversions.borrow();
        // The number of conversions alone does not bound the quadratic cloning
        // cost: each operand can be an expanded function or let expression.
        // Charge an upper bound on each generated axiom before cloning it.
        let tree_size = |expr: &SymExpr| {
            let mut count = 0usize;
            expr.visit_preorder(&mut |_| count = count.saturating_add(1));
            count
        };
        let costs: Vec<_> = conversions
            .iter()
            .map(|(_, _, rm, a, out)| {
                tree_size(a)
                    .saturating_mul(2) // fp_equal reads the source twice
                    .saturating_add(tree_size(rm))
                    .saturating_add(tree_size(out))
            })
            .collect();
        let mut generated_nodes = 0usize;
        for (i, (c, w, rm, a, out)) in conversions.iter().enumerate() {
            for (j, (d, v, rm2, b, out2)) in conversions[..i].iter().enumerate() {
                if (c, w) == (d, v) {
                    generated_nodes = generated_nodes
                        .saturating_add(costs[i])
                        .saturating_add(costs[j])
                        .saturating_add(32); // guard, equality and bitcast wrappers
                    if generated_nodes > MAX_CONGRUENCE_TREE_NODES {
                        return error(0, "FP conversion congruence tree budget exceeded");
                    }
                    let same = SymExpr::And(
                        Box::new(fp_equal(a.clone(), b.clone())),
                        Box::new(SymExpr::Eq(Box::new(rm.clone()), Box::new(rm2.clone()))),
                    );
                    assertions.push(SymExpr::Or(
                        Box::new(SymExpr::new_not(same)),
                        Box::new(SymExpr::Eq(Box::new(out.clone()), Box::new(out2.clone()))),
                    ));
                }
            }
        }
        self.unspecified.borrow().axioms(assertions);
        assertions.extend(self.arith_axioms.borrow().iter().cloned());
        // `fp.to_ieee_bv` of a NaN is one NaN pattern for the sort, any
        // (sign and payload free): an unspecified value that is a NaN.
        for (&w, nan) in self.ieee_nans.borrow().iter() {
            let (eb, fraction) = match w {
                16 => (5, 10),
                32 => (8, 23),
                64 => (11, 52),
                80 => (15, 63),
                _ => (15, 112),
            };
            let field = |lsb, size| SymExpr::Extract {
                expr: Box::new(nan.clone()),
                lsb,
                size,
            };
            assertions.push(SymExpr::Eq(
                Box::new(field(fraction, eb)),
                Box::new(SymExpr::new_const((1u64 << eb) - 1, eb)),
            ));
            assertions.push(SymExpr::Neq(
                Box::new(field(0, fraction)),
                Box::new(SymExpr::new_const(0, fraction)),
            ));
        }
        // Functions without a table: every pair of applications of one function.
        let applications = self.applications.borrow();
        let mut generated_nodes = 0usize;
        let size = |expr: &SymExpr| {
            let mut count = 0usize;
            expr.visit_preorder(&mut |_| count = count.saturating_add(1));
            count
        };
        for (i, (name, index, value)) in applications.iter().enumerate() {
            for (other, other_index, other_value) in &applications[..i] {
                if name != other {
                    continue;
                }
                generated_nodes = generated_nodes
                    .saturating_add(size(index))
                    .saturating_add(size(other_index))
                    .saturating_add(16);
                if generated_nodes > MAX_CONGRUENCE_TREE_NODES {
                    return error(0, "function congruence tree budget exceeded");
                }
                assertions.push(SymExpr::Or(
                    Box::new(SymExpr::Neq(
                        Box::new(index.clone()),
                        Box::new(other_index.clone()),
                    )),
                    Box::new(SymExpr::Eq(
                        Box::new(value.clone()),
                        Box::new(other_value.clone()),
                    )),
                ));
            }
        }
        // Functions outside the array table (arrays and arithmetic sorts): a
        // pair of applications of one function is congruent when every
        // argument is equal, by the sort's equality, and then so are the
        // results.
        let mut equalities = self.array_equalities.borrow().clone();
        let general = self.general_applications.borrow();
        let mut generated_nodes = 0usize;
        let mut array_equalities = 0usize;
        for (i, one) in general.iter().enumerate() {
            for other in &general[..i] {
                if one.name != other.name {
                    continue;
                }
                let axiom = self.general_application_axiom(
                    one,
                    other,
                    &mut generated_nodes,
                    &mut array_equalities,
                    &mut equalities,
                )?;
                assertions.push(axiom);
            }
        }
        drop(general);
        let seen: std::borrow::Cow<'_, [SymExpr]> = if assumptions.is_empty() {
            std::borrow::Cow::Borrowed(assertions.as_slice())
        } else {
            std::borrow::Cow::Owned(assertions.iter().chain(assumptions).cloned().collect())
        };
        let axioms = ground_extensionality(&seen, &equalities).map_err(|message| ReadError {
            offset: 0,
            message: message.to_owned(),
        })?;
        drop(seen);
        assertions.extend(axioms);
        Ok(())
    }

    /// The congruence axiom for one pair of applications: equal arguments
    /// (by the sort's equality) imply equal results. `generated_nodes` and
    /// `array_equalities` carry the shared work budget; array premises are
    /// pushed to `equalities` for the extensionality reduction.
    fn general_application_axiom(
        &self,
        one: &GeneralApplication,
        other: &GeneralApplication,
        generated_nodes: &mut usize,
        array_equalities: &mut usize,
        equalities: &mut Vec<GroundArrayEquality>,
    ) -> Result<SymExpr, ReadError> {
        let size = |expr: &SymExpr| {
            let mut count = 0usize;
            expr.visit_preorder(&mut |_| count = count.saturating_add(1));
            count
        };
        let mut same = |a: &Arg, b: &Arg| -> Result<SymExpr, ReadError> {
            Ok(match (a, b) {
                (Arg::Scalar(a), Arg::Scalar(b)) => {
                    *generated_nodes = generated_nodes
                        .saturating_add(size(a))
                        .saturating_add(size(b))
                        .saturating_add(4);
                    SymExpr::Eq(Box::new(a.clone()), Box::new(b.clone()))
                }
                (Arg::Array(a, d, r), Arg::Array(b, ..)) => {
                    *array_equalities += 1;
                    if *array_equalities > MAX_CONGRUENCE_ARRAY_EQUALITIES {
                        return error(
                            0,
                            "function congruence over arrays exceeds the array equality budget",
                        );
                    }
                    *generated_nodes = generated_nodes
                        .saturating_add(size(a))
                        .saturating_add(size(b))
                        .saturating_add(4);
                    let (equality, indicator) =
                        GroundArrayEquality::new(a.clone(), b.clone(), *d, *r);
                    equalities.push(equality);
                    indicator
                }
                (Arg::Arith(a), Arg::Arith(b)) => {
                    *generated_nodes = generated_nodes.saturating_add(16);
                    self.arith_compare("=", a, b, 0)?
                }
                _ => unreachable!("arguments of one function have one sort each"),
            })
        };
        let mut premise: Option<SymExpr> = None;
        for (a, b) in one.args.iter().zip(&other.args) {
            let eq = same(a, b)?;
            premise = Some(match premise {
                None => eq,
                Some(rest) => SymExpr::And(Box::new(rest), Box::new(eq)),
            });
        }
        let conclusion = same(&one.result, &other.result)?;
        if *generated_nodes > MAX_CONGRUENCE_TREE_NODES {
            return error(0, "function congruence tree budget exceeded");
        }
        let premise = premise.expect("a function with arguments");
        Ok(SymExpr::Or(
            Box::new(SymExpr::new_not(premise)),
            Box::new(conclusion),
        ))
    }

    /// Congruence axioms tying applications made while reading a `get-value`
    /// or `eval` term to the applications already in scope that check solves
    /// (those terms are read after the check, so the assertion's `complete`
    /// will not see them). Only scalar/arithmetic pairs are handled here; an
    /// array premise would also need an extensionality axiom.
    fn general_extra_axioms(&self, from: usize) -> Result<(), ReadError> {
        let uses_arith = |app: &GeneralApplication| {
            matches!(app.result, Arg::Arith(_))
                || app.args.iter().any(|arg| matches!(arg, Arg::Arith(_)))
        };
        let has_array = |app: &GeneralApplication| {
            matches!(app.result, Arg::Array(..))
                || app.args.iter().any(|arg| matches!(arg, Arg::Array(..)))
        };
        let applications = self.general_applications.borrow();
        for i in from.min(applications.len())..applications.len() {
            let one = &applications[i];
            if !uses_arith(one) || has_array(one) {
                continue;
            }
            for other in &applications[..i] {
                if one.name != other.name || !uses_arith(other) || has_array(other) {
                    continue;
                }
                let mut generated_nodes = 0usize;
                let mut array_equalities = 0usize;
                let mut equalities = Vec::new();
                let axiom = self.general_application_axiom(
                    one,
                    other,
                    &mut generated_nodes,
                    &mut array_equalities,
                    &mut equalities,
                )?;
                self.arith_axioms.borrow_mut().push(axiom);
            }
        }
        Ok(())
    }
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

    /// The term printed back with single spaces.
    fn text(&self) -> String {
        match self {
            Sexp::Atom(text, _) => text.clone(),
            Sexp::List(items, _) => {
                let parts: Vec<String> = items.iter().map(Sexp::text).collect();
                format!("({})", parts.join(" "))
            }
        }
    }
}

/// The most applications of functions outside the array table (functions
/// over arrays or arithmetic sorts) a script may make.
const MAX_GENERAL_APPLICATIONS: usize = 64;
/// The most array equalities their congruence axioms may need.
const MAX_CONGRUENCE_ARRAY_EQUALITIES: usize = 32;

/// What a function's table or fresh variable holds, read as a term of the
/// result sort.
fn scalar_result(sort: TermSort, select: SymExpr) -> Term {
    match sort {
        TermSort::Bool => Term::Bool(select),
        TermSort::Bv(w) => Term::Bv(select, w),
        // An x87 result is read as the value its bits stand for in the sort.
        TermSort::Fp(80) => Term::Fp(bitcast(x87_canonical(select), true), 80),
        TermSort::Fp(w) => Term::Fp(bitcast(select, true), w),
        TermSort::Opaque(sort) => Term::Opaque(select, sort),
        // A table holds arbitrary bits; the codes beyond the five modes are
        // read as nearest-even, as everywhere, so a function result is as
        // valid a mode as a declared constant.
        TermSort::Rm => Term::Rm(SymExpr::Ite {
            cond: Box::new(SymExpr::Ule(
                Box::new(select.clone()),
                Box::new(FpRounding::Rtz.expr()),
            )),
            t: Box::new(select),
            f: Box::new(FpRounding::Rne.expr()),
        }),
        TermSort::Array(..) => unreachable!("an array result is made by the caller"),
        TermSort::Real | TermSort::Int => {
            unreachable!("no function or symbol has the sort Int or Real")
        }
    }
}

/// `(_ FloatingPoint eb sb)` of a stored width.
fn fp_value_sort(width: u32) -> ValueSort {
    let (eb, sb) = match width {
        16 => (5, 11),
        32 => (8, 24),
        64 => (11, 53),
        80 => (15, 64),
        _ => (15, 113),
    };
    ValueSort::Float { eb, sb }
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
                if stack.len() >= 128 {
                    return error(i, "S-expression nesting limit exceeded");
                }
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
            b'|' | b'"' => {
                let start = i;
                i += 1;
                loop {
                    if i == bytes.len() {
                        return error(start, "unterminated quoted token");
                    }
                    if bytes[i] == c {
                        i += 1;
                        if c == b'"' && bytes.get(i) == Some(&c) {
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
                let atom = Sexp::Atom(text[start..i].to_string(), start);
                match stack.last_mut() {
                    Some((parent, _)) => parent.push(atom),
                    None => top.push(atom),
                }
            }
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
    Array(SymExpr, u32, u32, Kinds),
    Fp(SymExpr, u32),
    Rm(SymExpr),
    /// An element of a `declare-sort` sort, encoded as a bitvector.
    Opaque(SymExpr, OpaqueSort),
    /// A Real: a constant or linear in one `fp.to_real` (see `real_terms`).
    Real(RealTerm),
    /// A linear term over free `Int` and `Real` variables, and whether it is
    /// Real (see `arith_terms`).
    Arith(Poly, bool),
}

/// What an array index or element is, beyond its width: the array theory
/// holds bits, and these say how to read them back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Elem {
    #[default]
    Bv,
    Bool,
    Fp,
}

/// The index and element kinds of an array.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Kinds {
    index: Elem,
    value: Elem,
}

impl Kinds {
    /// Whether array equality (extensionality over bit patterns) is exact:
    /// not with a float, whose NaNs are one value in many bit patterns.
    fn bitwise_equality_is_exact(self) -> bool {
        self.index != Elem::Fp && self.value != Elem::Fp
    }
}

/// The bits an array holds for `term`, which must be of `kind` and `width`.
/// A float index has one pattern for every NaN, so a NaN reads and writes
/// one entry.
fn array_bits(
    term: Term,
    kind: Elem,
    width: u32,
    canonical_nan: bool,
    at: usize,
) -> Result<SymExpr, ReadError> {
    match (kind, term) {
        (Elem::Bool, Term::Bool(e)) => Ok(e),
        (Elem::Fp, Term::Fp(e, w)) if w == width => Ok(if canonical_nan {
            canonical_nan_bits(e, w)
        } else {
            bitcast(e, false)
        }),
        (Elem::Bv, term) => match term.into_bv() {
            Some((e, w)) if w == width => Ok(e),
            _ => error(at, "array index or element is not of the array's sort"),
        },
        _ => error(at, "array index or element is not of the array's sort"),
    }
}

/// An array's bits read as a term of `kind`.
fn array_term(kind: Elem, width: u32, bits: SymExpr) -> Term {
    match kind {
        Elem::Bv => Term::Bv(bits, width),
        Elem::Bool => Term::Bool(bits),
        Elem::Fp => Term::Fp(bitcast(bits, true), width),
    }
}

/// The bits of the float `e`, with the quiet NaN for every NaN.
fn canonical_nan_bits(e: SymExpr, w: u32) -> SymExpr {
    let exp_bits = match w {
        16 => 5,
        32 => 8,
        64 => 11,
        _ => 15,
    };
    // The x87 layout stores the integer bit before the fraction.
    let fraction = w - 1 - exp_bits - u32::from(w == 80);
    let head = SymExpr::Concat(
        Box::new(SymExpr::new_const(0, 1)),
        Box::new(SymExpr::new_const((1 << exp_bits) - 1, exp_bits)),
    );
    let head = if w == 80 {
        SymExpr::Concat(Box::new(head), Box::new(SymExpr::new_const(1, 1)))
    } else {
        head
    };
    let tail = SymExpr::Concat(
        Box::new(SymExpr::new_const(1, 1)),
        Box::new(SymExpr::new_const(0, fraction - 1)),
    );
    SymExpr::Ite {
        cond: Box::new(SymExpr::FIsNan(Box::new(e.clone()))),
        t: Box::new(SymExpr::Concat(Box::new(head), Box::new(tail))),
        f: Box::new(bitcast(e, false)),
    }
}

/// A sort declared with `declare-sort`: the bit width that stands for it.
/// See [`Reader::opaque_widths`] for why a finite width is exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OpaqueSort {
    id: u32,
    width: u32,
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

/// Reader-level sort: Bool and rounding mode are distinct from their BV encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TermSort {
    Bool,
    Rm,
    Bv(u32),
    Fp(u32),
    Array(u32, u32, Kinds),
    Opaque(OpaqueSort),
    /// A linear arithmetic term, variable or function argument or result.
    Real,
    Int,
}

impl TermSort {
    fn of(term: &Term) -> Self {
        match term {
            Term::Bool(_) => Self::Bool,
            Term::Rm(_) => Self::Rm,
            Term::Fp(_, width) => Self::Fp(*width),
            Term::Array(_, d, r, k) => Self::Array(*d, *r, *k),
            Term::Opaque(_, sort) => Self::Opaque(*sort),
            Term::Real(_) => Self::Real,
            Term::Arith(_, real) => {
                if *real {
                    Self::Real
                } else {
                    Self::Int
                }
            }
            Term::Bv(_, width) => Self::Bv(*width),
            Term::Extended { inner_width, k, .. } => Self::Bv(inner_width + k),
        }
    }

    fn variable(self, name: &str) -> (SymExpr, Term) {
        match self {
            Self::Bool => {
                let v = SymExpr::new_var(name, 1);
                (v.clone(), Term::Bool(v))
            }
            Self::Rm => {
                let v = SymExpr::new_var(name, 3);
                (v.clone(), Term::Rm(v))
            }
            Self::Bv(width) => {
                let v = SymExpr::new_var(name, width);
                (v.clone(), Term::Bv(v, width))
            }
            Self::Fp(width) => {
                let v = SymExpr::new_float_var(name, width);
                (v.clone(), Term::Fp(v, width))
            }
            Self::Array(d, r, k) => {
                let v = SymExpr::new_array_var(name, d, r);
                (v.clone(), Term::Array(v, d, r, k))
            }
            Self::Opaque(sort) => {
                let v = SymExpr::new_var(name, sort.width);
                (v.clone(), Term::Opaque(v, sort))
            }
            // Only a function parameter gets here, to check a body once: any
            // constant will do.
            Self::Real | Self::Int => (
                SymExpr::Const { val: 0, size: 1 },
                Term::Real(RealTerm::constant(Rational::one())),
            ),
        }
    }
}

/// A function declared with `declare-fun` and arguments.
///
/// When its arguments and result fit the array theory (at most 64 bits each,
/// the arguments concatenated) it is one array variable indexed by the
/// arguments, so applications agree whenever their arguments do: the array
/// theory's read consistency is functional congruence, generated lazily.
/// Otherwise each application is a fresh variable and every pair of
/// applications gets the congruence axiom eagerly (Ackermann's reduction),
/// within a size budget. FP arguments enter the index with every NaN as one
/// pattern, because SMT-LIB's `=` on FP equates all NaNs.
struct Uninterpreted {
    /// The table, when the array theory can hold it.
    array: Option<SymExpr>,
    params: Vec<TermSort>,
    result: TermSort,
    range: u32,
    /// Some argument or the result is an array or an arithmetic sort: each
    /// application is a fresh term and every pair gets a congruence axiom
    /// whose premises are array equalities or arithmetic equalities, and
    /// whose conclusion is the result sort's equality.
    general: bool,
}

/// An argument or result of a [`GeneralApplication`].
#[derive(Clone)]
enum Arg {
    Scalar(SymExpr),
    Arith(Poly),
    Array(SymExpr, u32, u32),
}

/// An application of a function outside the array table (an array argument
/// or result, or an arithmetic argument or result).
struct GeneralApplication {
    name: String,
    args: Vec<Arg>,
    result: Arg,
}

struct Function {
    params: Vec<(String, TermSort)>,
    result: TermSort,
    body: Sexp,
}

/// What a `define-sort` name stands for.
#[derive(Clone)]
enum SortDef {
    /// `(define-sort T () S)`: resolved once, when defined.
    Alias(TermSort),
    /// `(define-sort T (X Y) S)`: `S` is read again for each use, with the
    /// parameters bound to the (already resolved) argument sorts.
    Parametric { params: Vec<String>, body: Sexp },
    /// `(declare-sort S 0)`, the n-th of the script.
    Opaque(u32),
    /// `(declare-sort S n)` with parameters: each ground application
    /// `(S T1 .. Tn)` is its own uninterpreted sort, interned by its resolved
    /// arguments to an id in the same tables as the non-parametric sorts.
    ParametricOpaque {
        name: String,
        arity: usize,
        instances: RefCell<Vec<(Vec<TermSort>, u32)>>,
    },
}

/// Sorts a parametric definition may use without defining them.
const BUILTIN_SORT_WORDS: [&str; 10] = [
    "_",
    "BitVec",
    "FloatingPoint",
    "Array",
    "Bool",
    "RoundingMode",
    "Float16",
    "Float32",
    "Float64",
    "Float128",
];

/// How deeply parametric sorts may expand one another.
const MAX_SORT_DEPTH: usize = 64;

/// How many parametric uses a script may expand in all. Depth alone does not
/// bound the work: definitions that each use the previous one twice make a
/// chain of n of them cost 2^n.
const MAX_SORT_EXPANSIONS: usize = 100_000;

#[derive(Default)]
struct Reader {
    script: Script,
    symbols: RefCell<BTreeMap<String, Term>>,
    locals: RefCell<Vec<BTreeMap<String, Term>>>,
    sorts: BTreeMap<String, SortDef>,
    sort_depth: Cell<usize>,
    sort_expansions: Cell<usize>,
    functions: BTreeMap<String, Function>,
    uninterpreted: BTreeMap<String, Uninterpreted>,
    /// Applications of the functions without a table: name, index, result.
    applications: RefCell<Vec<(String, SymExpr, SymExpr)>>,
    /// Applications of the functions with an array argument or result.
    general_applications: RefCell<Vec<GeneralApplication>>,
    function_depth: Cell<usize>,
    function_expansion_steps: Cell<usize>,
    expanded: Cell<usize>,
    exited: bool,
    conversions: RefCell<Vec<(FpConversion, u32, SymExpr, SymExpr, SymExpr)>>,
    array_equalities: RefCell<Vec<GroundArrayEquality>>,
    /// Whether `push`, `pop` and further checks are accepted.
    incremental: bool,
    /// One entry per open `push`.
    frames: Vec<Frame>,
    /// What each open scope added, to remove again at its `pop`.
    undo: RefCell<Vec<Undo>>,
    checks: Vec<Check>,
    /// The width of each `declare-sort` sort, in declaration order.
    ///
    /// A quantifier-free formula over an uninterpreted sort is satisfiable
    /// iff it is over a domain with one element per distinct ground term of
    /// the sort in it: restrict a model to the values of those terms, close
    /// the functions into that set by sending every other argument to a
    /// fixed element, and every term and atom keeps its value. So a
    /// bitvector wide enough for that many terms stands for the sort
    /// exactly, in both directions. The widths come from a first reading
    /// that counts the terms ([`Reader::counting`]); a script without
    /// `declare-sort` is read once.
    opaque_widths: Vec<u32>,
    steps: Vec<Step>,
    symbol_sorts: BTreeMap<String, ValueSort>,
    /// The printable name of each uninterpreted sort instance: the declared
    /// name for a non-parametric sort, or `(S T1 .. Tn)` for an instance of a
    /// parametric one.
    opaque_names: RefCell<Vec<String>>,
    /// `None` for an assertion that is a range a declaration makes of its
    /// symbol (kept by `reset-assertions`), the text and name of one the
    /// script asserted otherwise.
    asserted: Vec<Option<Asserted>>,
    /// Options set with `set-option`, by keyword, with their printed value.
    options: BTreeMap<String, String>,
    /// Named Boolean terms in scope, by name, for `get-assignment`.
    named_bools: RefCell<BTreeMap<String, SymExpr>>,
    /// The first reading: widths are provisional, nothing is generated.
    counting: bool,
    /// Per sort: declared constants, and the distinct applications of
    /// functions that return it.
    opaque_constants: RefCell<Vec<usize>>,
    opaque_applications: RefCell<Vec<std::collections::HashSet<(String, Vec<SymExpr>)>>>,
    /// What `fp.to_real` of an infinity or a NaN is compared with.
    unspecified: RefCell<Unspecified>,
    /// The float widths `fp.to_ieee_bv` was applied to: the pattern it gives
    /// a NaN is one unspecified NaN pattern per sort.
    ieee_nans: RefCell<BTreeMap<u32, SymExpr>>,
    /// The `Int` / `Real` variables (declared, and introduced for `div`,
    /// `ite`, ...), the comparison atoms over them, and the definitions of
    /// the introduced variables.
    arith_vars: RefCell<Vec<ArithVar>>,
    arith_atoms: RefCell<Vec<Atom>>,
    arith_axioms: RefCell<Vec<SymExpr>>,
    arith_index: RefCell<std::collections::HashMap<ArithKey, usize>>,
}

type ArithKey = (Vec<(u32, crate::arith::Q)>, crate::arith::Q, bool);

/// An assertion the script made.
#[derive(Clone)]
struct Asserted {
    text: String,
    name: Option<String>,
}

/// The widest bitvector standing for an uninterpreted sort: 2^20 terms.
const MAX_OPAQUE_WIDTH: u32 = 20;
/// The width used while counting.
const COUNTING_OPAQUE_WIDTH: u32 = 16;

/// The extent of the reader's state when a `push` opened a scope. Nothing
/// is ever replaced or removed except by a `pop` (a second definition of a
/// name is an error), so truncating to these lengths restores it.
struct Frame {
    assertions: usize,
    bool_symbols: usize,
    rounding_symbols: usize,
    opaque_symbols: usize,
    conversions: usize,
    array_equalities: usize,
    applications: usize,
    general_applications: usize,
    undo: usize,
    arith_vars: usize,
    arith_atoms: usize,
    arith_axioms: usize,
}

/// A name a scope introduced.
enum Undo {
    Sort(String),
    Symbol(String),
    Function(String),
    Uninterpreted(String),
    Declaration(String),
}

fn ieee_width(e: u32, m: u32, at: usize) -> Result<u32, ReadError> {
    match (e, m) {
        (5, 11) | (8, 24) | (11, 53) | (15, 113) => Ok(e + m),
        // x87 extended precision: 79 interchange bits, stored here as the 80
        // bits of the x87 layout, whose integer bit is explicit.
        (15, 64) => Ok(80),
        _ => error(at, "unsupported IEEE FP format"),
    }
}
fn fp_width(e: &Sexp, m: &Sexp) -> Result<u32, ReadError> {
    ieee_width(
        width_of(e, "exponent width")?,
        width_of(m, "significand width")?,
        e.offset(),
    )
}
/// `((_ to_fp eb sb) rm real)`: the exact value rounded under each mode,
/// chosen by `rm` (a constant, or a chain of `ite` over the five codes;
/// reserved codes alias RNE as everywhere else).
fn real_to_fp(
    real: &Rational,
    eb: u32,
    sb: u32,
    width: u32,
    rm: SymExpr,
    at: usize,
) -> Result<SymExpr, ReadError> {
    let constant = |mode: u8| {
        let mut raw = real.round_to_ieee(eb, sb, mode);
        if width == 80 {
            raw = x87_from_interchange(raw);
        }
        SymExpr::new_bv_from_le_bytes(&raw.to_le_bytes()[..width as usize / 8], width).ok_or(
            ReadError {
                offset: at,
                message: "real literal does not fit its format".into(),
            },
        )
    };
    let value = match rm {
        SymExpr::Const { val, .. } => constant(if val <= 4 { val as u8 } else { 0 })?,
        rm => {
            let mut value = constant(0)?;
            for mode in 1..=4u8 {
                let next = constant(mode)?;
                if next != value {
                    value = SymExpr::Ite {
                        cond: Box::new(SymExpr::new_eq(
                            rm.clone(),
                            SymExpr::new_const(u64::from(mode), 3),
                        )),
                        t: Box::new(next),
                        f: Box::new(value),
                    };
                }
            }
            value
        }
    };
    Ok(bitcast(value, true))
}
fn bitcast(a: SymExpr, to_float: bool) -> SymExpr {
    SymExpr::FpBitcast {
        expr: Box::new(a),
        to_float,
    }
}
/// An FP value's bits from its SMT-LIB fields. The interchange layout has an
/// implicit leading significand bit; the 80-bit x87 layout stores it, and it
/// is set exactly when the exponent field is nonzero. That is the only
/// encoding of each SMT-LIB value (no pseudo-denormal, no unnormal).
fn fp_pack(sign: SymExpr, exp: SymExpr, frac: SymExpr, width: u32) -> SymExpr {
    use SymExpr::*;
    if width == 80 {
        let exp_width = 15;
        let leading = Neq(
            Box::new(exp.clone()),
            Box::new(SymExpr::new_const(0, exp_width)),
        );
        Concat(
            Box::new(sign),
            Box::new(Concat(
                Box::new(exp),
                Box::new(Concat(Box::new(leading), Box::new(frac))),
            )),
        )
    } else {
        Concat(
            Box::new(sign),
            Box::new(Concat(Box::new(exp), Box::new(frac))),
        )
    }
}

/// The 80 bits of an x87 pattern with its integer bit made the one SMT-LIB's
/// sort has: set exactly when the exponent field is nonzero.
fn x87_canonical(bits: SymExpr) -> SymExpr {
    let field = |lsb, size| SymExpr::Extract {
        expr: Box::new(bits.clone()),
        lsb,
        size,
    };
    fp_pack(field(79, 1), field(64, 15), field(0, 63), 80)
}

/// The interchange bits of a rounded real, as the x87 layout.
fn x87_from_interchange(raw: u128) -> u128 {
    let exp_field = raw >> 63 & 0x7fff;
    (raw & ((1u128 << 63) - 1)) | u128::from(exp_field != 0) << 63 | (raw >> 63) << 64
}

fn fp_equal(a: SymExpr, b: SymExpr) -> SymExpr {
    use SymExpr::*;
    Or(
        Box::new(And(
            Box::new(FIsNan(Box::new(a.clone()))),
            Box::new(FIsNan(Box::new(b.clone()))),
        )),
        Box::new(Eq(Box::new(bitcast(a, false)), Box::new(bitcast(b, false)))),
    )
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
        Ok(n) if (1..=512).contains(&n) => Ok(n),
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
        if self.exited {
            return error(*at, "command after exit");
        }
        if !self.incremental && self.script.check_sats != 0 && head != "exit" {
            return error(*at, "command after check-sat is not supported");
        }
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
            "set-option" => {
                if items.len() != 3 {
                    return error(*at, "set-option requires attribute and value");
                }
                let Some(key) = items[1].atom() else {
                    return error(items[1].offset(), "an option is a keyword");
                };
                if !key.starts_with(':') {
                    return error(items[1].offset(), "an option is a keyword");
                }
                // Declarations that outlive a `pop` would change what every
                // scope below means; this reader has only the default.
                if key == ":global-declarations" && items[2].atom() != Some("false") {
                    return error(*at, "global declarations are not supported");
                }
                self.options.insert(key.to_owned(), items[2].text());
            }
            "exit" => {
                if items.len() != 1 {
                    return error(*at, "exit takes no arguments");
                }
                self.exited = true;
            }

            "define-sort" => {
                let [_, name, Sexp::List(params, _), sort] = items.as_slice() else {
                    return error(*at, "invalid define-sort");
                };
                let Some(name) = name.atom() else {
                    return error(*at, "expected a sort symbol");
                };
                if self.sorts.contains_key(name) || BUILTIN_SORT_WORDS.contains(&name) {
                    return error(*at, "duplicate or builtin sort");
                }
                if params.is_empty() {
                    let sort = self.sort(sort)?;
                    self.sorts.insert(name.to_owned(), SortDef::Alias(sort));
                    self.remember(Undo::Sort(name.to_owned()));
                } else {
                    let def = self.parametric_sort(params, sort)?;
                    self.sorts.insert(name.to_owned(), def);
                    self.remember(Undo::Sort(name.to_owned()));
                }
            }
            "declare-sort" => {
                let (name, arity) = match items.as_slice() {
                    [_, name] => (name, None),
                    [_, name, arity] => (name, Some(arity)),
                    _ => return error(*at, "declare-sort takes a name and an arity"),
                };
                let Some(name) = name.atom() else {
                    return error(*at, "expected a sort symbol");
                };
                let arity = match arity {
                    Some(arity) => usize::try_from(numeral(arity, "a sort arity")?)
                        .or_else(|_| error(arity.offset(), "sort arity too large"))?,
                    None => 0,
                };
                if self.sorts.contains_key(name) || BUILTIN_SORT_WORDS.contains(&name) {
                    return error(*at, "duplicate or builtin sort");
                }
                if arity > 0 {
                    self.sorts.insert(
                        name.to_owned(),
                        SortDef::ParametricOpaque {
                            name: name.to_owned(),
                            arity,
                            instances: RefCell::new(Vec::new()),
                        },
                    );
                    self.remember(Undo::Sort(name.to_owned()));
                } else {
                    let id = self.opaque_constants.borrow().len();
                    self.opaque_constants.borrow_mut().push(0);
                    self.opaque_applications
                        .borrow_mut()
                        .push(Default::default());
                    self.opaque_names.borrow_mut().push(name.to_owned());
                    self.sorts
                        .insert(name.to_owned(), SortDef::Opaque(id as u32));
                    self.remember(Undo::Sort(name.to_owned()));
                }
            }
            "define-fun" => {
                let [_, name, Sexp::List(params, _), sort, body] = items.as_slice() else {
                    return error(*at, "invalid define-fun");
                };
                let Some(name) = name.atom() else {
                    return error(*at, "expected a symbol");
                };
                if self.name_taken(name) {
                    return error(*at, "duplicate symbol");
                }
                let result = self.sort(sort)?;
                if params.is_empty() {
                    let term = self.term(body)?;
                    if !arith_terms::sort_accepts(&term, result) {
                        return error(*at, "define-fun result sort mismatch");
                    }
                    self.symbols.borrow_mut().insert(name.to_owned(), term);
                    self.remember(Undo::Symbol(name.to_owned()));
                } else {
                    if params.len() > 64 {
                        return error(*at, "function parameter limit exceeded");
                    }
                    let mut typed = Vec::new();
                    let mut placeholders = BTreeMap::new();
                    for param in params {
                        let Sexp::List(pair, _) = param else {
                            return error(param.offset(), "invalid function parameter");
                        };
                        let [symbol, sort] = pair.as_slice() else {
                            return error(param.offset(), "invalid function parameter");
                        };
                        let Some(symbol) = symbol.atom() else {
                            return error(param.offset(), "expected a parameter symbol");
                        };
                        let sort = self.sort(sort)?;
                        if placeholders
                            .insert(symbol.to_owned(), sort.variable(symbol).1)
                            .is_some()
                        {
                            return error(param.offset(), "duplicate function parameter");
                        }
                        typed.push((symbol.to_owned(), sort));
                    }
                    // Type-check the definition in its lexical environment now,
                    // not only if a caller happens to use it. Placeholder conversions
                    // are not part of the query; discard their congruence records.
                    let checkpoint = self.conversions.borrow().len();
                    let array_checkpoint = self.array_equalities.borrow().len();
                    let application_checkpoint = self.applications.borrow().len();
                    let general_checkpoint = self.general_applications.borrow().len();
                    let term = self.function_body(placeholders, body);
                    self.general_applications
                        .borrow_mut()
                        .truncate(general_checkpoint);
                    self.conversions.borrow_mut().truncate(checkpoint);
                    self.applications
                        .borrow_mut()
                        .truncate(application_checkpoint);
                    self.array_equalities
                        .borrow_mut()
                        .truncate(array_checkpoint);
                    if !arith_terms::sort_accepts(&term?, result) {
                        return error(*at, "define-fun result sort mismatch");
                    }
                    self.functions.insert(
                        name.to_owned(),
                        Function {
                            params: typed,
                            result,
                            body: body.clone(),
                        },
                    );
                    self.remember(Undo::Function(name.to_owned()));
                }
            }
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
                match args {
                    Sexp::List(params, _) if params.is_empty() => self.declare(name, sort)?,
                    Sexp::List(params, _) => self.declare_function(name, params, sort)?,
                    Sexp::Atom(..) => {
                        return error(args.offset(), "expected an argument sort list")
                    }
                }
            }
            "assert" => {
                let [_, body] = items.as_slice() else {
                    return error(*at, "assert takes one term");
                };
                match self.term(body)? {
                    Term::Bool(expr) => {
                        // `(! t :named n)`: n names the term, in the scope
                        // of the assertion, and `get-unsat-core` reports it.
                        let name = self.named_by(body)?;
                        self.add_assertion(
                            expr,
                            Some(Asserted {
                                text: body.text(),
                                name,
                            }),
                        );
                        self.invalidate();
                    }
                    _ => return error(body.offset(), "an assertion must be Bool"),
                }
            }
            "check-sat" => {
                if items.len() != 1 {
                    return error(*at, "check-sat takes no arguments");
                }
                if !self.incremental {
                    if self.script.check_sats != 0 {
                        return error(*at, "only one non-incremental check-sat is supported");
                    }
                } else {
                    self.check(Vec::new(), Vec::new())?;
                }
                self.script.check_sats += 1;
            }
            "check-sat-using" => {
                let [_, tactic] = items.as_slice() else {
                    return error(*at, "check-sat-using takes one tactic");
                };
                if matches!(tactic, Sexp::List(list, _) if list.is_empty()) {
                    return error(tactic.offset(), "empty tactic in check-sat-using");
                }
                if !self.incremental {
                    if self.script.check_sats != 0 {
                        return error(*at, "only one non-incremental check-sat is supported");
                    }
                } else {
                    self.check(Vec::new(), Vec::new())?;
                }
                self.script.check_sats += 1;
            }
            "check-sat-assuming" if self.incremental => {
                let [_, Sexp::List(literals, _)] = items.as_slice() else {
                    return error(*at, "check-sat-assuming takes a list of literals");
                };
                // The literals' terms leave records (array equalities, FP
                // conversions, applications) that are only theirs.
                let frame = self.frame();
                let mut assumptions = Vec::new();
                for literal in literals {
                    match self.term(literal)? {
                        Term::Bool(expr) => assumptions.push(expr),
                        _ => return error(literal.offset(), "an assumption must be Bool"),
                    }
                }
                let texts = literals.iter().map(Sexp::text).collect();
                let result = self.check(assumptions, texts);
                self.restore_records(&frame);
                result?;
                self.script.check_sats += 1;
            }
            "push" if self.incremental => {
                let levels = self.levels(items, *at)?;
                if self.frames.len().saturating_add(levels) > MAX_SCOPE_DEPTH {
                    return error(*at, "push nesting limit exceeded");
                }
                for _ in 0..levels {
                    let frame = self.frame();
                    self.frames.push(frame);
                }
                self.invalidate();
            }
            "pop" if self.incremental => {
                let levels = self.levels(items, *at)?;
                if levels > self.frames.len() {
                    return error(*at, "pop below the base level");
                }
                for _ in 0..levels {
                    let frame = self.frames.pop().expect("checked above");
                    self.restore(&frame);
                }
                self.invalidate();
            }
            "echo" if self.incremental => {
                let [_, text] = items.as_slice() else {
                    return error(*at, "echo takes one string");
                };
                match text.atom() {
                    Some(text) if text.starts_with('"') => {
                        self.steps.push(Step::Echo(text.to_owned()))
                    }
                    _ => return error(text.offset(), "echo takes a string literal"),
                }
            }
            "get-info" if self.incremental => {
                let [_, key] = items.as_slice() else {
                    return error(*at, "get-info takes one keyword");
                };
                match key.atom() {
                    Some(key) if key.starts_with(':') => {
                        let static_answer = match key {
                            ":name" | ":version" | ":reason-unknown" => None,
                            ":authors" => {
                                Some("(:authors \"fission-solver contributors\")".to_owned())
                            }
                            ":error-behavior" => {
                                Some("(:error-behavior immediate-exit)".to_owned())
                            }
                            ":status" => {
                                let value = self
                                    .script
                                    .info
                                    .iter()
                                    .rev()
                                    .find(|(name, _)| name.trim_start_matches(':') == "status")
                                    .map(|(_, value)| value.clone())
                                    .unwrap_or_else(|| "unknown".to_owned());
                                Some(format!("(:status {value})"))
                            }
                            ":assertion-stack-levels" => {
                                Some(format!("(:assertion-stack-levels {})", self.frames.len()))
                            }
                            _ => Some("unsupported".to_owned()),
                        };
                        match static_answer {
                            Some(answer) => self.steps.push(Step::InfoText(answer)),
                            None => self.steps.push(Step::GetInfo(key.to_owned())),
                        }
                    }
                    _ => return error(key.offset(), "get-info takes a keyword"),
                }
            }
            "get-option" if self.incremental => {
                let [_, key] = items.as_slice() else {
                    return error(*at, "get-option takes one keyword");
                };
                match key.atom() {
                    Some(key) if key.starts_with(':') => {
                        let value = self.option_value(key);
                        self.steps.push(Step::GetOption(value));
                    }
                    _ => return error(key.offset(), "get-option takes a keyword"),
                }
            }
            "get-assignment" if self.incremental => {
                if items.len() != 1 {
                    return error(*at, "get-assignment takes no arguments");
                }
                if self.option_enabled(":produce-models") {
                    self.steps.push(Step::GetAssignment);
                } else {
                    self.steps.push(Step::ModelUnavailable);
                }
            }
            "get-assertions" if self.incremental => {
                if items.len() != 1 {
                    return error(*at, "get-assertions takes no arguments");
                }
                let texts = self
                    .asserted
                    .iter()
                    .flatten()
                    .map(|asserted| asserted.text.clone())
                    .collect();
                self.steps.push(Step::GetAssertions(texts));
            }
            "get-unsat-core" if self.incremental => {
                if items.len() != 1 {
                    return error(*at, "get-unsat-core takes no arguments");
                }
                self.steps.push(Step::GetUnsatCore {
                    enabled: self.option_enabled(":produce-unsat-cores"),
                });
            }
            "get-unsat-assumptions" if self.incremental => {
                if items.len() != 1 {
                    return error(*at, "get-unsat-assumptions takes no arguments");
                }
                self.steps.push(Step::GetUnsatAssumptions {
                    enabled: self.option_enabled(":produce-unsat-assumptions"),
                });
            }
            "get-proof" if self.incremental => {
                if items.len() != 1 {
                    return error(*at, "get-proof takes no arguments");
                }
                self.steps.push(Step::GetProof);
            }
            "get-model" if self.incremental => {
                if items.len() != 1 {
                    return error(*at, "get-model takes no arguments");
                }
                if self.option_enabled(":produce-models") {
                    self.steps.push(Step::GetModel);
                } else {
                    self.steps.push(Step::ModelUnavailable);
                }
            }
            "get-value" if self.incremental => {
                let [_, Sexp::List(terms, _)] = items.as_slice() else {
                    return error(*at, "get-value takes a list of terms");
                };
                if terms.is_empty() || terms.len() > 1024 {
                    return error(*at, "get-value takes between 1 and 1024 terms");
                }
                let mut values = Vec::new();
                for term in terms {
                    values.push(self.value_term(term)?);
                }
                if self.option_enabled(":produce-models") {
                    self.steps.push(Step::GetValue(values));
                } else {
                    self.steps.push(Step::ModelUnavailable);
                }
            }
            "eval" if self.incremental => {
                let [_, term] = items.as_slice() else {
                    return error(*at, "eval takes one term");
                };
                let value = self.value_term(term)?;
                if self.option_enabled(":produce-models") {
                    self.steps.push(Step::Eval(Box::new(value)));
                } else {
                    self.steps.push(Step::ModelUnavailable);
                }
            }
            "simplify" if self.incremental => {
                let [_, term] = items.as_slice() else {
                    return error(*at, "simplify takes one term");
                };
                let frame = self.frame();
                let read = self.term(term);
                self.restore_records(&frame);
                read?;
                self.steps.push(Step::Simplify(term.text()));
            }
            "reset-assertions" if self.incremental => {
                if items.len() != 1 {
                    return error(*at, "reset-assertions takes no arguments");
                }
                // As z3 does: every assertion goes, at every level, while
                // the declarations, the definitions and the scopes stay (and
                // so the range constraints that declarations carry).
                let keep: Vec<bool> = std::mem::take(&mut self.asserted)
                    .iter()
                    .map(Option::is_none)
                    .collect();
                for frame in &mut self.frames {
                    frame.assertions = keep[..frame.assertions].iter().filter(|k| **k).count();
                }
                let mut index = 0;
                self.script.assertions.retain(|_| {
                    index += 1;
                    keep[index - 1]
                });
                self.asserted = vec![None; self.script.assertions.len()];
                self.invalidate();
            }
            "reset" if self.incremental => {
                if items.len() != 1 {
                    return error(*at, "reset takes no arguments");
                }
                self.reset();
                self.invalidate();
            }
            other => return error(*at, format!("unsupported command {other}")),
        }
        Ok(())
    }

    fn invalidate(&mut self) {
        if self.incremental && !matches!(self.steps.last(), Some(Step::Invalidate)) {
            self.steps.push(Step::Invalidate);
        }
    }

    /// The value `(get-option :key)` reports: what was set, the common
    /// defaults, or `unsupported` for an option this reader does not know.
    fn option_value(&self, key: &str) -> String {
        if let Some(value) = self.options.get(key) {
            return value.clone();
        }
        match key {
            // Models are always available unless the script turns them off.
            ":produce-models" => "true".to_owned(),
            ":produce-unsat-cores"
            | ":produce-unsat-assumptions"
            | ":produce-assignments"
            | ":produce-proofs"
            | ":global-declarations"
            | ":print-success" => "false".to_owned(),
            ":verbosity" | ":random-seed" => "0".to_owned(),
            ":timeout" => "4294967295".to_owned(),
            _ => "unsupported".to_owned(),
        }
    }

    fn option_enabled(&self, key: &str) -> bool {
        self.option_value(key) == "true"
    }

    fn add_assertion(&mut self, expr: SymExpr, asserted: Option<Asserted>) {
        self.script.assertions.push(expr);
        self.asserted.push(asserted);
    }

    /// Bind every `:named` attribute of an annotation `(! t ...)` to the term,
    /// so later terms can use the name and `get-assignment` can report a
    /// Boolean term's value. A name is scoped like a declaration.
    fn bind_named_attributes(&self, attributes: &[Sexp], term: &Term) -> Result<(), ReadError> {
        let mut names = Vec::new();
        for pair in attributes.chunks(2) {
            if let [key, value] = pair {
                if is_atom(key, ":named") {
                    let Some(text) = value.atom() else {
                        return error(value.offset(), "a name must be a symbol");
                    };
                    names.push((text.to_owned(), value.offset()));
                }
            }
        }
        for (name, at) in names {
            if self.name_taken(&name) || self.script.declarations.contains_key(&name) {
                return error(at, format!("{name} is declared twice"));
            }
            self.symbols.borrow_mut().insert(name.clone(), term.clone());
            if let Term::Bool(expr) = term {
                self.named_bools
                    .borrow_mut()
                    .insert(name.clone(), expr.clone());
            }
            self.remember(Undo::Symbol(name));
        }
        Ok(())
    }

    /// The top-level name of `(assert (! t :named n))`, already bound while
    /// reading the annotation; `get-unsat-core` reports it.
    fn named_by(&self, body: &Sexp) -> Result<Option<String>, ReadError> {
        let Sexp::List(items, _) = body else {
            return Ok(None);
        };
        let [head, _, attributes @ ..] = items.as_slice() else {
            return Ok(None);
        };
        if !is_atom(head, "!") {
            return Ok(None);
        }
        let mut name = None;
        for pair in attributes.chunks(2) {
            if let [key, value] = pair {
                if is_atom(key, ":named") {
                    let Some(text) = value.atom() else {
                        return error(value.offset(), "a name must be a symbol");
                    };
                    name = Some(text.to_owned());
                }
            }
        }
        Ok(name)
    }

    /// The model-printing sort of a declared constant.
    fn value_sort(&self, sort: TermSort) -> Option<ValueSort> {
        Some(match sort {
            TermSort::Bool => ValueSort::Bool,
            TermSort::Rm => ValueSort::RoundingMode,
            TermSort::Bv(w) => ValueSort::BitVec(w),
            TermSort::Fp(w) => fp_value_sort(w),
            TermSort::Opaque(sort) => ValueSort::Uninterpreted {
                name: self.opaque_names.borrow()[sort.id as usize].clone(),
                id: sort.id,
            },
            TermSort::Array(..) | TermSort::Real | TermSort::Int => return None,
        })
    }

    /// `(reset)`: the declarations, definitions, options and assertions go;
    /// what the script has produced so far, and the work budgets, stay.
    fn reset(&mut self) {
        *self = Reader {
            incremental: self.incremental,
            counting: self.counting,
            opaque_widths: std::mem::take(&mut self.opaque_widths),
            steps: std::mem::take(&mut self.steps),
            checks: std::mem::take(&mut self.checks),
            opaque_names: RefCell::new(self.opaque_names.replace(Vec::new())),
            opaque_constants: std::mem::take(&mut self.opaque_constants),
            opaque_applications: std::mem::take(&mut self.opaque_applications),
            sort_expansions: self.sort_expansions.clone(),
            function_expansion_steps: self.function_expansion_steps.clone(),
            expanded: self.expanded.clone(),
            script: Script {
                check_sats: self.script.check_sats,
                ..Script::default()
            },
            ..Reader::default()
        };
    }

    /// The optional numeral of `(push n)` / `(pop n)`: one level by default.
    fn levels(&self, items: &[Sexp], at: usize) -> Result<usize, ReadError> {
        match items {
            [_] => Ok(1),
            [_, n] => usize::try_from(numeral(n, "a scope count")?)
                .or_else(|_| error(n.offset(), "scope count too large")),
            _ => error(at, "expected at most one scope count"),
        }
    }

    /// The extent of the state a `pop` has to return to.
    fn frame(&self) -> Frame {
        Frame {
            assertions: self.script.assertions.len(),
            bool_symbols: self.script.bool_symbols.len(),
            rounding_symbols: self.script.rounding_symbols.len(),
            opaque_symbols: self.script.opaque_symbols.len(),
            conversions: self.conversions.borrow().len(),
            array_equalities: self.array_equalities.borrow().len(),
            applications: self.applications.borrow().len(),
            general_applications: self.general_applications.borrow().len(),
            undo: self.undo.borrow().len(),
            arith_vars: self.arith_vars.borrow().len(),
            arith_atoms: self.arith_atoms.borrow().len(),
            arith_axioms: self.arith_axioms.borrow().len(),
        }
    }

    /// Forget what the terms read since `frame` recorded about themselves.
    fn restore_records(&self, frame: &Frame) {
        self.conversions.borrow_mut().truncate(frame.conversions);
        self.array_equalities
            .borrow_mut()
            .truncate(frame.array_equalities);
        self.applications.borrow_mut().truncate(frame.applications);
        self.general_applications
            .borrow_mut()
            .truncate(frame.general_applications);
    }

    /// Undo everything since `frame`: assertions, records and names.
    fn restore(&mut self, frame: &Frame) {
        self.script.assertions.truncate(frame.assertions);
        self.asserted.truncate(frame.assertions);
        self.script.bool_symbols.truncate(frame.bool_symbols);
        self.script
            .rounding_symbols
            .truncate(frame.rounding_symbols);
        self.script.opaque_symbols.truncate(frame.opaque_symbols);
        self.restore_records(frame);
        self.arith_vars.borrow_mut().truncate(frame.arith_vars);
        self.arith_atoms.borrow_mut().truncate(frame.arith_atoms);
        self.arith_axioms.borrow_mut().truncate(frame.arith_axioms);
        self.arith_index
            .borrow_mut()
            .retain(|_, index| *index < frame.arith_atoms);
        while self.undo.borrow().len() > frame.undo {
            let undo = self.undo.borrow_mut().pop().expect("longer than the frame");
            match undo {
                Undo::Sort(name) => {
                    self.sorts.remove(&name);
                }
                Undo::Symbol(name) => {
                    self.symbols.borrow_mut().remove(&name);
                    self.named_bools.borrow_mut().remove(&name);
                }
                Undo::Function(name) => {
                    self.functions.remove(&name);
                }
                Undo::Uninterpreted(name) => {
                    self.uninterpreted.remove(&name);
                }
                Undo::Declaration(name) => {
                    self.symbol_sorts.remove(&name);
                    self.script.declarations.remove(&name);
                }
            }
        }
    }

    /// Note a name for the innermost scope to remove; nothing to remember at
    /// the base level, where nothing is ever popped.
    fn remember(&self, undo: Undo) {
        if !self.frames.is_empty() {
            self.undo.borrow_mut().push(undo);
        }
    }

    /// Read a `get-value` or `eval` term: how it prints, its bitvector or
    /// polynomial expression, its sort, and the arithmetic records reading it
    /// added (left out of the check itself).
    fn value_term(&self, term: &Sexp) -> Result<ValueTerm, ReadError> {
        let frame = self.frame();
        let previous = frame.general_applications;
        let read = self.term(term);
        let extra_axioms = if read.is_ok() {
            self.general_extra_axioms(previous)
        } else {
            Ok(())
        };
        self.restore_records(&frame);
        extra_axioms?;
        let extra = ArithExtra {
            vars_start: frame.arith_vars,
            vars: self.arith_vars.borrow()[frame.arith_vars..].to_vec(),
            atoms: self.arith_atoms.borrow()[frame.arith_atoms..].to_vec(),
            axioms: self.arith_axioms.borrow()[frame.arith_axioms..].to_vec(),
        };
        let mut poly = None;
        let (expr, sort) = match read? {
            Term::Arith(value, real) => {
                poly = Some(value);
                (
                    SymExpr::Const { val: 0, size: 1 },
                    if real {
                        ValueSort::Real
                    } else {
                        ValueSort::Int
                    },
                )
            }
            Term::Real(value) if value.as_constant().is_some() => {
                let (value, real) = self.arith_operand(&Term::Real(value), term.offset())?;
                poly = Some(value);
                // A numeral without a point is an Int; a compound is Real
                // when its value is or its text mentions a decimal.
                let text = term.text();
                let sort = if matches!(term, Sexp::Atom(text, _) if text.bytes().all(|b| b.is_ascii_digit()))
                {
                    ValueSort::Int
                } else if matches!(term, Sexp::Atom(..))
                    || real
                    || text.contains('.')
                    || text.contains('/')
                    || text.contains("to_real")
                {
                    ValueSort::Real
                } else {
                    ValueSort::Int
                };
                (SymExpr::Const { val: 0, size: 1 }, sort)
            }
            Term::Bool(expr) => (expr, ValueSort::Bool),
            Term::Rm(expr) => (expr, ValueSort::RoundingMode),
            Term::Fp(expr, width) => (bitcast(expr, false), fp_value_sort(width)),
            Term::Opaque(expr, sort) => (
                expr,
                ValueSort::Uninterpreted {
                    name: self.opaque_names.borrow()[sort.id as usize].clone(),
                    id: sort.id,
                },
            ),
            Term::Array(..) => {
                return error(term.offset(), "the value of an array is not supported")
            }
            Term::Real(_) => return error(term.offset(), "the value of a Real is not supported"),
            other => match other.into_bv() {
                Some((expr, width)) => (expr, ValueSort::BitVec(width)),
                None => return error(term.offset(), "a term without a value"),
            },
        };
        Ok(ValueTerm {
            text: term.text(),
            expr,
            sort,
            poly,
            extra,
        })
    }

    /// Record the problem a check asks about.
    fn check(
        &mut self,
        assumptions: Vec<SymExpr>,
        assumption_texts: Vec<String>,
    ) -> Result<(), ReadError> {
        if self.counting {
            return Ok(());
        }
        let mut assertions = self.script.assertions.clone();
        self.complete(&mut assertions, &assumptions)?;
        self.checks.push(Check {
            assertions,
            assumptions,
            declarations: self.script.declarations.clone(),
            bool_symbols: self.script.bool_symbols.clone(),
            rounding_symbols: self.script.rounding_symbols.clone(),
            opaque_symbols: self.script.opaque_symbols.clone(),
            sorts: self.symbol_sorts.clone(),
            opaque_widths: self.opaque_widths.clone(),
            functions: self.uninterpreted.keys().cloned().collect(),
            named: self
                .asserted
                .iter()
                .enumerate()
                .filter_map(|(index, asserted)| Some((asserted.as_ref()?.name.clone()?, index)))
                .collect(),
            named_bools: self
                .named_bools
                .borrow()
                .iter()
                .map(|(name, expr)| (name.clone(), expr.clone()))
                .collect(),
            assumption_texts,
            arith: self.arith_problem(),
        });
        self.steps.push(Step::Check(self.checks.len() - 1));
        Ok(())
    }

    fn name_taken(&self, name: &str) -> bool {
        self.symbols.borrow().contains_key(name)
            || self.functions.contains_key(name)
            || self.uninterpreted.contains_key(name)
    }

    /// `(declare-fun f (S1 .. Sn) R)`: the scalar sorts (Bool, BitVec, FP,
    /// RoundingMode as an argument, Int/Real) whose concatenated width fits
    /// the array table, or the Ackermann path when a sort is an array or an
    /// arithmetic sort. A table is recorded as the array variable `f`, so a
    /// consumer that registers every declaration sees it.
    fn declare_function(
        &mut self,
        name: &Sexp,
        params: &[Sexp],
        sort: &Sexp,
    ) -> Result<(), ReadError> {
        let Some(name) = name.atom() else {
            return error(name.offset(), "expected a symbol");
        };
        if self.name_taken(name) || self.script.declarations.contains_key(name) {
            return error(sort.offset(), format!("{name} is declared twice"));
        }
        let scalar_width = |sort: TermSort| match sort {
            TermSort::Bool => 1,
            TermSort::Rm => 3,
            TermSort::Bv(w) | TermSort::Fp(w) => w,
            TermSort::Opaque(sort) => sort.width,
            TermSort::Array(..) | TermSort::Real | TermSort::Int => 0,
        };
        // The array theory's equality machinery works on 1..=64-bit arrays.
        let array_ok = |sort: TermSort, at: usize| match sort {
            TermSort::Array(_, _, k) if !k.bitwise_equality_is_exact() => error(
                at,
                "a function over arrays with FloatingPoint indices or elements is not supported",
            ),
            TermSort::Array(d, r, _) if !(1..=64).contains(&d) || !(1..=64).contains(&r) => error(
                at,
                "an array argument or result needs 1..=64-bit indices and elements",
            ),
            _ => Ok(()),
        };
        let mut sorts = Vec::new();
        let mut domain = 0u32;
        let mut general = false;
        for param in params {
            let sort = self.sort(param)?;
            array_ok(sort, param.offset())?;
            general |= matches!(sort, TermSort::Array(..) | TermSort::Real | TermSort::Int);
            domain = domain.saturating_add(scalar_width(sort));
            sorts.push(sort);
        }
        if domain > crate::ast::MAX_BITVECTOR_WIDTH {
            return error(
                sort.offset(),
                "the arguments of a function are wider than 512 bits together",
            );
        }
        let result = self.sort(sort)?;
        array_ok(result, sort.offset())?;
        general |= matches!(result, TermSort::Array(..) | TermSort::Real | TermSort::Int);
        let range = scalar_width(result);
        let array = (!general && domain <= 64 && range <= 64).then(|| {
            let array = SymExpr::new_array_var(name, domain, range);
            self.script
                .declarations
                .insert(name.to_string(), array.clone());
            array
        });
        if array.is_some() {
            self.remember(Undo::Declaration(name.to_string()));
        }
        self.remember(Undo::Uninterpreted(name.to_string()));
        self.uninterpreted.insert(
            name.to_string(),
            Uninterpreted {
                array,
                params: sorts,
                result,
                range,
                general,
            },
        );
        Ok(())
    }

    fn uninterpreted_call(
        &self,
        name: &str,
        function: &Uninterpreted,
        args: &[Sexp],
        at: usize,
    ) -> Result<Term, ReadError> {
        if function.params.len() != args.len() {
            return error(at, "function argument count mismatch");
        }
        let mut parts: Vec<Arg> = Vec::new();
        for (sort, arg) in function.params.iter().zip(args) {
            let term = self.term(arg)?;
            if !arith_terms::sort_accepts(&term, *sort) {
                return error(arg.offset(), "function argument sort mismatch");
            }
            if matches!(*sort, TermSort::Int | TermSort::Real) {
                let (poly, _) = self.arith_operand(&term, arg.offset())?;
                parts.push(Arg::Arith(poly));
                continue;
            }
            let part = match term {
                Term::Array(e, d, r, _) => {
                    parts.push(Arg::Array(e, d, r));
                    continue;
                }
                Term::Bool(e) | Term::Rm(e) | Term::Opaque(e, _) => e,
                // One pattern for every NaN, so `a = b` implies `f(a) = f(b)`.
                Term::Fp(e, w) => canonical_nan_bits(e, w),
                other => match other.into_bv() {
                    Some((e, _)) => e,
                    None => return error(arg.offset(), "unsupported function argument"),
                },
            };
            parts.push(Arg::Scalar(part));
        }
        if let TermSort::Opaque(sort) = function.result {
            let key = parts
                .iter()
                .map(|part| match part {
                    Arg::Scalar(e) | Arg::Array(e, ..) => e.clone(),
                    // An arithmetic argument is fresh here; counting it as
                    // a new ground term only over-estimates the width.
                    Arg::Arith(_) => SymExpr::new_var("opaque!arith", 1),
                })
                .collect();
            self.opaque_applications.borrow_mut()[sort.id as usize].insert((name.to_owned(), key));
        }
        if function.general {
            let mut applications = self.general_applications.borrow_mut();
            if applications.len() >= MAX_GENERAL_APPLICATIONS {
                return error(
                    at,
                    "too many applications of functions outside the array table",
                );
            }
            let fresh = format!("{name}!g{}", applications.len());
            let (result, term) = match function.result {
                TermSort::Array(d, r, k) => {
                    let var = SymExpr::new_array_var(&fresh, d, r);
                    (Arg::Array(var.clone(), d, r), Term::Array(var, d, r, k))
                }
                TermSort::Int | TermSort::Real => {
                    let real = function.result == TermSort::Real;
                    let index = self.new_arith_var(format!("arith!{fresh}"), !real, at)?;
                    let poly = Poly::var(index);
                    (Arg::Arith(poly.clone()), Term::Arith(poly, real))
                }
                sort => {
                    let var = SymExpr::new_var(&fresh, function.range);
                    (Arg::Scalar(var.clone()), scalar_result(sort, var))
                }
            };
            applications.push(GeneralApplication {
                name: name.to_owned(),
                args: parts,
                result,
            });
            return Ok(term);
        }
        // The arguments side by side are the index into the table.
        let mut index: Option<SymExpr> = None;
        for part in parts {
            let Arg::Scalar(part) = part else {
                unreachable!("an array argument makes the function general")
            };
            index = Some(match index {
                None => part,
                Some(rest) => SymExpr::Concat(Box::new(rest), Box::new(part)),
            });
        }
        let index = index.expect("a function with arguments");
        let select = match &function.array {
            Some(array) => SymExpr::ArraySelect {
                array: Box::new(array.clone()),
                index: Box::new(index),
            },
            None => {
                let mut applications = self.applications.borrow_mut();
                let value =
                    SymExpr::new_var(&format!("{name}!{}", applications.len()), function.range);
                applications.push((name.to_owned(), index, value.clone()));
                value
            }
        };
        Ok(scalar_result(function.result, select))
    }

    fn declare(&mut self, name: &Sexp, sort: &Sexp) -> Result<(), ReadError> {
        let Some(name) = name.atom() else {
            return error(name.offset(), "expected a symbol");
        };
        if self.script.declarations.contains_key(name) {
            return error(sort.offset(), format!("{name} is declared twice"));
        }
        if self.name_taken(name) {
            return error(sort.offset(), "duplicate symbol");
        }
        let sort_at = sort.offset();
        let sort = self.sort(sort)?;
        if matches!(sort, TermSort::Real | TermSort::Int) {
            let real = sort == TermSort::Real;
            let index = self.new_arith_var(name.to_string(), !real, sort_at)?;
            self.symbols
                .borrow_mut()
                .insert(name.to_string(), Term::Arith(Poly::var(index), real));
            self.remember(Undo::Symbol(name.to_string()));
            return Ok(());
        }
        let (var, term) = sort.variable(name);
        match sort {
            TermSort::Bool => self.script.bool_symbols.push(name.to_string()),
            TermSort::Opaque(sort) => {
                self.script.opaque_symbols.push(name.to_string());
                self.opaque_constants.borrow_mut()[sort.id as usize] += 1;
            }
            TermSort::Rm => {
                self.script.rounding_symbols.push(name.to_string());
                self.add_assertion(
                    SymExpr::Ule(Box::new(var.clone()), Box::new(FpRounding::Rtz.expr())),
                    None,
                );
            }
            // An x87 variable ranges over the values of SMT-LIB's sort, which
            // has one encoding each: without this it could also be a
            // pseudo-denormal or an unnormal, neither NaN nor anything else
            // the sort's predicates know, and `Sat` would follow.
            TermSort::Fp(80) => {
                let canonical = x87_canonical(bitcast(var.clone(), false));
                self.add_assertion(
                    SymExpr::Eq(Box::new(bitcast(var.clone(), false)), Box::new(canonical)),
                    None,
                );
            }
            _ => {}
        }
        if let Some(value_sort) = self.value_sort(sort) {
            self.symbol_sorts.insert(name.to_string(), value_sort);
        }
        self.symbols.borrow_mut().insert(name.to_string(), term);
        self.script.declarations.insert(name.to_string(), var);
        self.remember(Undo::Symbol(name.to_string()));
        self.remember(Undo::Declaration(name.to_string()));
        Ok(())
    }

    fn sort(&self, sort: &Sexp) -> Result<TermSort, ReadError> {
        self.sort_in(sort, &BTreeMap::new())
    }

    /// Check a parametric `define-sort` now: parameters are distinct and do
    /// not shadow a builtin, and every name its body uses is a parameter, a
    /// builtin, a number or a sort defined earlier. That also rules out a
    /// definition that mentions itself.
    fn parametric_sort(&self, params: &[Sexp], body: &Sexp) -> Result<SortDef, ReadError> {
        let mut names = Vec::new();
        for param in params {
            let Some(name) = param.atom() else {
                return error(param.offset(), "expected a sort parameter");
            };
            if names.iter().any(|n| n == name) || BUILTIN_SORT_WORDS.contains(&name) {
                return error(param.offset(), "duplicate or builtin sort parameter");
            }
            names.push(name.to_owned());
        }
        let mut pending = vec![body];
        while let Some(node) = pending.pop() {
            match node {
                Sexp::List(items, _) => pending.extend(items),
                Sexp::Atom(word, at) => {
                    let known = names.contains(word)
                        || BUILTIN_SORT_WORDS.contains(&word.as_str())
                        || self.sorts.contains_key(word)
                        || word.bytes().all(|b| b.is_ascii_digit());
                    if !known {
                        return error(*at, format!("unsupported sort {word}"));
                    }
                }
            }
        }
        Ok(SortDef::Parametric {
            params: names,
            body: body.clone(),
        })
    }

    fn sort_in(
        &self,
        sort: &Sexp,
        env: &BTreeMap<String, TermSort>,
    ) -> Result<TermSort, ReadError> {
        match sort {
            Sexp::List(items, at) => match items.as_slice() {
                [under, bitvec, width] if is_atom(under, "_") && is_atom(bitvec, "BitVec") => {
                    Ok(TermSort::Bv(width_of(width, "a BitVec width")?))
                }
                [under, fp, e, m] if is_atom(under, "_") && is_atom(fp, "FloatingPoint") => {
                    Ok(TermSort::Fp(fp_width(e, m)?))
                }
                [array, domain, range] if is_atom(array, "Array") => {
                    let scalar = |sort: TermSort| match sort {
                        TermSort::Bv(w) => Some((w, Elem::Bv)),
                        TermSort::Bool => Some((1, Elem::Bool)),
                        // The x87 layout has encodings no value of the sort has.
                        TermSort::Fp(w) if w != 80 => Some((w, Elem::Fp)),
                        _ => None,
                    };
                    let (Some((d, index)), Some((r, value))) = (
                        scalar(self.sort_in(domain, env)?),
                        scalar(self.sort_in(range, env)?),
                    ) else {
                        return error(
                            *at,
                            "an array index and element must each be Bool, BitVec or FloatingPoint (not extended80)",
                        );
                    };
                    Ok(TermSort::Array(d, r, Kinds { index, value }))
                }
                [head, args @ ..] if head.atom().is_some_and(|n| self.sorts.contains_key(n)) => {
                    let name = head.atom().unwrap_or_default();
                    match self.sorts.get(name).expect("checked by the guard") {
                        SortDef::Parametric { params, body } => {
                            if params.len() != args.len() {
                                return error(
                                    *at,
                                    format!(
                                        "sort {name} takes {} arguments, not {}",
                                        params.len(),
                                        args.len()
                                    ),
                                );
                            }
                            // Arguments are resolved before the body is read, so a
                            // nested use never grows the text being read.
                            let mut inner = BTreeMap::new();
                            for (param, arg) in params.iter().zip(args) {
                                inner.insert(param.clone(), self.sort_in(arg, env)?);
                            }
                            let depth = self.sort_depth.get();
                            if depth >= MAX_SORT_DEPTH {
                                return error(*at, "sort expansion depth exceeded");
                            }
                            let expansions = self.sort_expansions.get() + 1;
                            if expansions > MAX_SORT_EXPANSIONS {
                                return error(*at, "sort expansion budget exceeded");
                            }
                            self.sort_expansions.set(expansions);
                            self.sort_depth.set(depth + 1);
                            let result = self.sort_in(body, &inner);
                            self.sort_depth.set(depth);
                            result
                        }
                        SortDef::ParametricOpaque {
                            name: constructor,
                            arity,
                            instances,
                        } => {
                            if args.len() != *arity {
                                return error(
                                    *at,
                                    format!(
                                        "sort {name} takes {} arguments, not {}",
                                        arity,
                                        args.len()
                                    ),
                                );
                            }
                            let depth = self.sort_depth.get();
                            if depth >= MAX_SORT_DEPTH {
                                return error(*at, "sort nesting depth exceeded");
                            }
                            let expansions = self.sort_expansions.get() + 1;
                            if expansions > MAX_SORT_EXPANSIONS {
                                return error(*at, "sort expansion budget exceeded");
                            }
                            self.sort_expansions.set(expansions);
                            self.sort_depth.set(depth + 1);
                            let mut resolved = Vec::with_capacity(args.len());
                            for arg in args {
                                resolved.push(self.sort_in(arg, env)?);
                            }
                            self.sort_depth.set(depth);
                            let existing = instances
                                .borrow()
                                .iter()
                                .find(|(known, _)| known == &resolved)
                                .map(|(_, id)| *id);
                            let id = match existing {
                                Some(id) => id,
                                None => {
                                    let id = self.opaque_constants.borrow().len() as u32;
                                    self.opaque_constants.borrow_mut().push(0);
                                    self.opaque_applications
                                        .borrow_mut()
                                        .push(Default::default());
                                    let display_args: Vec<String> =
                                        args.iter().map(Sexp::text).collect();
                                    self.opaque_names.borrow_mut().push(format!(
                                        "({constructor} {})",
                                        display_args.join(" ")
                                    ));
                                    instances.borrow_mut().push((resolved, id));
                                    id
                                }
                            };
                            let width = self
                                .opaque_widths
                                .get(id as usize)
                                .copied()
                                .unwrap_or(COUNTING_OPAQUE_WIDTH);
                            Ok(TermSort::Opaque(OpaqueSort { id, width }))
                        }
                        _ => error(*at, format!("sort {name} takes no arguments")),
                    }
                }
                _ => error(*at, "unsupported sort"),
            },
            Sexp::Atom(name, at) => match name.as_str() {
                _ if env.contains_key(name) => Ok(env[name]),
                "Bool" => Ok(TermSort::Bool),
                "Real" => Ok(TermSort::Real),
                "Int" => Ok(TermSort::Int),
                "RoundingMode" => Ok(TermSort::Rm),
                "Float16" => Ok(TermSort::Fp(16)),
                "Float32" => Ok(TermSort::Fp(32)),
                "Float64" => Ok(TermSort::Fp(64)),
                "Float128" => Ok(TermSort::Fp(128)),
                _ => match self.sorts.get(name) {
                    Some(SortDef::Alias(sort)) => Ok(*sort),
                    Some(SortDef::Opaque(id)) => Ok(TermSort::Opaque(OpaqueSort {
                        id: *id,
                        width: self
                            .opaque_widths
                            .get(*id as usize)
                            .copied()
                            .unwrap_or(COUNTING_OPAQUE_WIDTH),
                    })),
                    Some(SortDef::Parametric { params, .. }) => {
                        error(*at, format!("sort {name} takes {} arguments", params.len()))
                    }
                    Some(SortDef::ParametricOpaque { arity, .. }) => {
                        error(*at, format!("sort {name} takes {arity} arguments"))
                    }
                    None => error(*at, format!("unsupported sort {name}")),
                },
            },
        }
    }

    /// Evaluate a body with only its parameters and global declarations in
    /// scope, never with caller-local let bindings. Restore the caller even
    /// when parsing the body fails.
    fn function_body(
        &self,
        bindings: BTreeMap<String, Term>,
        body: &Sexp,
    ) -> Result<Term, ReadError> {
        let depth = self.function_depth.get();
        if depth >= 64 {
            return error(body.offset(), "function expansion depth exceeded");
        }
        self.function_depth.set(depth + 1);
        let previous = self.locals.replace(vec![bindings]);
        let result = self.term(body);
        let _ = self.locals.replace(previous);
        self.function_depth.set(depth);
        result
    }

    fn call(&self, function: &Function, args: &[Sexp], at: usize) -> Result<Term, ReadError> {
        if function.params.len() != args.len() {
            return error(at, "function argument count mismatch");
        }
        let mut bindings = BTreeMap::new();
        for ((name, sort), arg) in function.params.iter().zip(args) {
            let value = self.term(arg)?;
            if !arith_terms::sort_accepts(&value, *sort) {
                return error(arg.offset(), "function argument sort mismatch");
            }
            bindings.insert(name.clone(), value);
        }
        let result = self.function_body(bindings, &function.body)?;
        if !arith_terms::sort_accepts(&result, function.result) {
            return error(at, "function result sort mismatch");
        }
        Ok(result)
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

    fn array(&self, sexp: &Sexp) -> Result<(SymExpr, u32, u32, Kinds), ReadError> {
        match self.term(sexp)? {
            Term::Array(expr, d, r, k) => Ok((expr, d, r, k)),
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
        // Charge every term evaluated inside a function body, including
        // literals and nested calls that never clone a bound symbol. Keep
        // this budget across definition checks and calls in the whole script.
        const MAX_FUNCTION_EXPANSION_STEPS: usize = 200_000;
        if self.function_depth.get() != 0 {
            let steps = self.function_expansion_steps.get();
            if steps >= MAX_FUNCTION_EXPANSION_STEPS {
                return error(sexp.offset(), "function expansion budget exceeded");
            }
            self.function_expansion_steps.set(steps + 1);
        }
        let result = match sexp {
            Sexp::Atom(text, at) => self.atom_term(text, *at),
            Sexp::List(items, at) => {
                if items.len() > 128 {
                    return error(*at, "term arity limit exceeded");
                }
                self.application(items, *at)
            }
        }?;
        let expr = match &result {
            Term::Bool(a)
            | Term::Bv(a, _)
            | Term::Fp(a, _)
            | Term::Rm(a)
            | Term::Opaque(a, _)
            | Term::Array(a, ..)
            | Term::Extended { inner: a, .. } => a,
            Term::Real(_) | Term::Arith(..) => return Ok(result),
        };
        let mut count = 0;
        expr.visit_preorder(&mut |_| count += 1);
        if count > 50_000 {
            return error(sexp.offset(), "term tree budget exceeded");
        }
        Ok(result)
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
        if text.starts_with(|c: char| c.is_ascii_digit()) {
            return Rational::from_decimal(text)
                .map(|value| Term::Real(RealTerm::constant(value)))
                .map_err(|message| ReadError {
                    offset: at,
                    message,
                });
        }
        match text {
            "true" => return Ok(Term::Bool(SymExpr::Const { val: 1, size: 1 })),
            "false" => return Ok(Term::Bool(SymExpr::Const { val: 0, size: 1 })),
            _ => {}
        }
        let mode = match text {
            "RNE" | "roundNearestTiesToEven" => Some(FpRounding::Rne),
            "RNA" | "roundNearestTiesToAway" => Some(FpRounding::Rna),
            "RTP" | "roundTowardPositive" => Some(FpRounding::Rtp),
            "RTN" | "roundTowardNegative" => Some(FpRounding::Rtn),
            "RTZ" | "roundTowardZero" => Some(FpRounding::Rtz),
            _ => None,
        };
        if let Some(mode) = mode {
            return Ok(Term::Rm(mode.expr()));
        }
        let symbols = self.symbols.borrow();
        let locals = self.locals.borrow();
        let term = locals
            .iter()
            .rev()
            .find_map(|scope| scope.get(text))
            .or_else(|| symbols.get(text))
            .ok_or_else(|| ReadError {
                offset: at,
                message: format!("undeclared symbol {text}"),
            })?;
        let expr = match term {
            Term::Bool(a)
            | Term::Bv(a, _)
            | Term::Array(a, ..)
            | Term::Fp(a, _)
            | Term::Rm(a)
            | Term::Opaque(a, _)
            | Term::Extended { inner: a, .. } => a,
            Term::Real(_) | Term::Arith(..) => return Ok(term.clone()),
        };
        let mut count = 0usize;
        expr.visit_preorder(&mut |_| count += 1);
        let total = self.expanded.get().saturating_add(count);
        if total > 200_000 {
            return error(at, "term expansion budget exceeded");
        }
        self.expanded.set(total);
        Ok(term.clone())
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
        if args.len() > 2
            && matches!(
                op,
                "bvadd" | "bvmul" | "bvand" | "bvor" | "bvxor" | "concat"
            )
        {
            let (mut result, mut width) = self.bv(&args[0])?;
            for arg in &args[1..] {
                let (b, w) = self.bv(arg)?;
                if op == "concat" {
                    width =
                        width
                            .checked_add(w)
                            .filter(|v| *v <= 512)
                            .ok_or_else(|| ReadError {
                                offset: at,
                                message: "concat width exceeds 512".into(),
                            })?;
                } else if width != w {
                    return error(at, "n-ary BV operand width mismatch");
                }
                let make = match op {
                    "bvadd" => SymExpr::Add,
                    "bvmul" => SymExpr::Mul,
                    "bvand" => SymExpr::And,
                    "bvor" => SymExpr::Or,
                    "bvxor" => SymExpr::Xor,
                    _ => SymExpr::Concat,
                };
                result = make(Box::new(result), Box::new(b));
            }
            return Ok(Term::Bv(result, width));
        }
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
            "let" => {
                let [Sexp::List(bindings, _), body] = args else {
                    return error(at, "invalid let");
                };
                let mut values = BTreeMap::new();
                for binding in bindings {
                    let Sexp::List(pair, _) = binding else {
                        return error(at, "invalid let binding");
                    };
                    let [name, value] = pair.as_slice() else {
                        return error(at, "invalid let binding");
                    };
                    let Some(name) = name.atom() else {
                        return error(at, "invalid let symbol");
                    };
                    if values.insert(name.to_string(), self.term(value)?).is_some() {
                        return error(at, "duplicate let binding");
                    }
                }
                self.locals.borrow_mut().push(values);
                let result = self.term(body);
                let _ = self.locals.borrow_mut().pop();
                result
            }
            "distinct" => self.relation(args, at, true),
            "+" | "-" | "*" | "/" => self.real_arithmetic(op, args, at),
            "<" | "<=" | ">" | ">=" => self.real_order(op, args, at),
            "div" | "mod" | "abs" | "to_real" | "to_int" | "is_int" => {
                self.arith_function(op, args, at)
            }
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
            "bvugt" => compare(|a, b| Ult(b, a), false),
            "bvuge" => compare(|a, b| Ule(b, a), false),
            "bvsge" => compare(|a, b| Sle(b, a), true),
            "bvnego" | "bvuaddo" | "bvsaddo" | "bvumulo" | "bvsmulo" | "bvusubo" | "bvssubo"
            | "bvsdivo" => self.bv_overflow(op, args, at),
            "bvcomp" => {
                let (a, b) = binary(args)?;
                let (a, b, _) = self.aligned(a, b)?;
                Ok(Term::Bv(Eq(Box::new(a), Box::new(b)), 1))
            }
            "bvneg" => {
                let [a] = args else {
                    return error(at, "bvneg takes one argument");
                };
                let (a, w) = self.bv(a)?;
                Ok(Term::Bv(
                    Sub(Box::new(SymExpr::new_const(0, w)), Box::new(a)),
                    w,
                ))
            }
            "bvnand" | "bvnor" | "bvxnor" => {
                let make = match op {
                    "bvnand" => And,
                    "bvnor" => Or,
                    _ => Xor,
                };
                let (v, w) = unsigned(make)?.into_bv().expect("BV");
                Ok(Term::Bv(SymExpr::new_not(v), w))
            }
            "not" => {
                let [a] = args else {
                    return error(at, "not takes one argument");
                };
                Ok(Term::Bool(SymExpr::new_not(self.boolean(a)?)))
            }
            "and" | "or" | "xor" | "=>" => {
                if args.len() < 2 {
                    return error(at, "Boolean connective needs at least two operands");
                }
                let mut terms = args
                    .iter()
                    .map(|a| self.boolean(a))
                    .collect::<Result<Vec<_>, _>>()?;
                if op == "=>" {
                    let Some(mut result) = terms.pop() else {
                        return error(at, "implication requires at least two operands");
                    };
                    for a in terms.into_iter().rev() {
                        result = Or(Box::new(SymExpr::new_not(a)), Box::new(result));
                    }
                    Ok(Term::Bool(result))
                } else {
                    let make = match op {
                        "and" => And,
                        "or" => Or,
                        _ => Xor,
                    };
                    let Some(combined) = terms
                        .into_iter()
                        .reduce(|a, b| make(Box::new(a), Box::new(b)))
                    else {
                        return error(at, "Boolean connective requires at least one operand");
                    };
                    Ok(Term::Bool(combined))
                }
            }
            "!" => {
                if args.len() < 2 {
                    return error(at, "annotation requires attributes");
                }
                let term = self.term(&args[0])?;
                self.bind_named_attributes(&args[1..], &term)?;
                Ok(term)
            }
            "fp" => {
                let [s, e, m] = args else {
                    return error(at, "fp takes three arguments");
                };
                let (s, sw) = self.bv(s)?;
                let (e, ew) = self.bv(e)?;
                let (m, mw) = self.bv(m)?;
                if sw != 1 {
                    return error(at, "fp sign must have one bit");
                }
                let w = ieee_width(ew, mw + 1, at)?;
                Ok(Term::Fp(bitcast(fp_pack(s, e, m, w), true), w))
            }
            "fp.add" | "fp.sub" | "fp.mul" | "fp.div" | "fp.sqrt" | "fp.neg" | "fp.abs"
            | "fp.min" | "fp.max" | "fp.rem" | "fp.roundToIntegral" | "fp.fma" | "fp.eq"
            | "fp.lt" | "fp.leq" | "fp.gt" | "fp.geq" | "fp.isNaN" | "fp.isInfinite"
            | "fp.isZero" | "fp.isNormal" | "fp.isSubnormal" | "fp.isNegative"
            | "fp.isPositive" | "fp.to_real" | "fp.to_ieee_bv" => self.fp_application(op, args, at),
            "=" => {
                if args.len() == 2 {
                    self.equal(args, at)
                } else {
                    self.relation(args, at, false)
                }
            }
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
                let Some(width) = a_width.checked_add(b_width).filter(|w| *w <= 512) else {
                    return error(at, "concat width overflow");
                };
                Ok(Term::Bv(Concat(Box::new(a), Box::new(b)), width))
            }
            "select" => {
                let (array, index) = binary(args)?;
                let (array, domain, range, kinds) = self.array(array)?;
                let index = array_bits(self.term(index)?, kinds.index, domain, true, at)?;
                Ok(array_term(
                    kinds.value,
                    range,
                    ArraySelect {
                        array: Box::new(array),
                        index: Box::new(index),
                    },
                ))
            }
            "store" => {
                let [array, index, value] = args else {
                    return error(at, "store takes three arguments");
                };
                let (array, domain, range, kinds) = self.array(array)?;
                let index = array_bits(self.term(index)?, kinds.index, domain, true, at)?;
                let value = array_bits(self.term(value)?, kinds.value, range, false, at)?;
                Ok(Term::Array(
                    ArrayStore {
                        array: Box::new(array),
                        index: Box::new(index),
                        value: Box::new(value),
                    },
                    domain,
                    range,
                    kinds,
                ))
            }
            "ite" => self.ite(args, at),
            other => {
                if self
                    .locals
                    .borrow()
                    .iter()
                    .rev()
                    .any(|scope| scope.contains_key(other))
                {
                    return error(at, "local binding is not a function");
                }
                if let Some(function) = self.uninterpreted.get(other) {
                    return self.uninterpreted_call(other, function, args, at);
                }
                match self.functions.get(other) {
                    Some(function) => self.call(function, args, at),
                    None => error(at, format!("unsupported operation {other}")),
                }
            }
        }
    }

    fn bv_overflow(&self, op: &str, args: &[Sexp], at: usize) -> Result<Term, ReadError> {
        use SymExpr::*;
        let eq = |a, b| Eq(Box::new(a), Box::new(b));
        let neq = |a, b| Neq(Box::new(a), Box::new(b));
        let and = |a, b| And(Box::new(a), Box::new(b));
        let or = |a, b| Or(Box::new(a), Box::new(b));
        let min = |w| {
            if w == 1 {
                SymExpr::new_const(1, 1)
            } else {
                Concat(
                    Box::new(SymExpr::new_const(1, 1)),
                    Box::new(SymExpr::new_const(0, w - 1)),
                )
            }
        };
        if op == "bvnego" {
            let [a] = args else {
                return error(at, "bvnego takes one argument");
            };
            let (a, w) = self.bv(a)?;
            return Ok(Term::Bool(eq(a, min(w))));
        }
        let (a, b) = two(args, at, op)?;
        let (a, w) = self.bv(a)?;
        let (b, v) = self.bv(b)?;
        if w != v {
            return error(at, "overflow operands have different widths");
        }
        let sign = |a| Extract {
            expr: Box::new(a),
            lsb: w - 1,
            size: 1,
        };
        let negone = SymExpr::new_not(SymExpr::new_const(0, w));
        let exceptional = || {
            or(
                and(eq(a.clone(), min(w)), eq(b.clone(), negone.clone())),
                and(eq(b.clone(), min(w)), eq(a.clone(), negone.clone())),
            )
        };
        let result = match op {
            "bvuaddo" => Ult(Box::new(Add(Box::new(a.clone()), Box::new(b))), Box::new(a)),
            "bvusubo" => Ult(Box::new(a), Box::new(b)),
            "bvsaddo" | "bvssubo" => {
                let r = if op == "bvsaddo" {
                    Add(Box::new(a.clone()), Box::new(b.clone()))
                } else {
                    Sub(Box::new(a.clone()), Box::new(b.clone()))
                };
                let sa = sign(a);
                let sb = sign(b);
                let signs = if op == "bvsaddo" {
                    eq(sa.clone(), sb)
                } else {
                    neq(sa.clone(), sb)
                };
                and(signs, neq(sa, sign(r)))
            }
            "bvsdivo" => and(eq(a, min(w)), eq(b, negone)),
            "bvumulo" | "bvsmulo" => {
                // A non-overflowing product divided by a nonzero multiplicand
                // reproduces the other operand. Signed min / -1 is exceptional.
                let prod = Mul(Box::new(a.clone()), Box::new(b.clone()));
                let div = if op == "bvumulo" {
                    Udiv(Box::new(prod), Box::new(a.clone()))
                } else {
                    Sdiv(Box::new(prod), Box::new(a.clone()))
                };
                let wrapped = and(
                    neq(a.clone(), SymExpr::new_const(0, w)),
                    neq(div, b.clone()),
                );
                if op == "bvumulo" {
                    wrapped
                } else {
                    or(wrapped, exceptional())
                }
            }
            _ => unreachable!(),
        };
        Ok(Term::Bool(result))
    }

    fn relation(&self, args: &[Sexp], at: usize, distinct: bool) -> Result<Term, ReadError> {
        if args.len() < 2 || args.len() > 64 {
            return error(at, "relation arity outside 2..=64");
        }
        let mut clauses = Vec::new();
        for i in 1..args.len() {
            let start = if distinct { 0 } else { i - 1 };
            for j in start..i {
                let Term::Bool(eq) = self.equal(&[args[j].clone(), args[i].clone()], at)? else {
                    unreachable!()
                };
                let eq = if distinct { SymExpr::new_not(eq) } else { eq };
                clauses.push(eq);
            }
        }
        while clauses.len() > 1 {
            clauses = clauses
                .chunks(2)
                .map(|pair| {
                    if pair.len() == 2 {
                        SymExpr::And(Box::new(pair[0].clone()), Box::new(pair[1].clone()))
                    } else {
                        pair[0].clone()
                    }
                })
                .collect();
        }
        let Some(root) = clauses.pop() else {
            return error(at, "relation produced no clauses");
        };
        Ok(Term::Bool(root))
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
            (Term::Fp(a, w), Term::Fp(b, v)) if w == v => Ok(Term::Bool(fp_equal(a, b))),
            (Term::Rm(a), Term::Rm(b)) | (Term::Bool(a), Term::Bool(b)) => {
                Ok(Term::Bool(SymExpr::Eq(Box::new(a), Box::new(b))))
            }
            (Term::Opaque(a, sort), Term::Opaque(b, other)) if sort == other => {
                Ok(Term::Bool(SymExpr::Eq(Box::new(a), Box::new(b))))
            }
            (a @ Term::Arith(..), b @ (Term::Arith(..) | Term::Real(_)))
            | (a @ Term::Real(_), b @ Term::Arith(..)) => self.arith_equal(&a, &b, at),
            (Term::Real(a), Term::Real(b)) => {
                Ok(Term::Bool(self.real_relation(Rel::Eq, &a, &b, at)?))
            }
            (
                a @ (Term::Bv(..) | Term::Extended { .. }),
                b @ (Term::Bv(..) | Term::Extended { .. }),
            ) => {
                let (a, b, _) = align(a, b, at)?;
                Ok(Term::Bool(SymExpr::Eq(Box::new(a), Box::new(b))))
            }
            (Term::Array(a, d, r, k), Term::Array(b, d2, r2, k2)) if (d, r, k) == (d2, r2, k2) => {
                if !k.bitwise_equality_is_exact() {
                    return error(at, "equality of arrays with FloatingPoint indices or elements is not supported");
                }
                if !(1..=64).contains(&d) || !(1..=64).contains(&r) {
                    return error(at, "array equality requires supported scalar array widths");
                }
                let mut equalities = self.array_equalities.borrow_mut();
                if equalities.len() >= 32 {
                    return error(at, "array equality count budget exceeded");
                }
                let (equality, indicator) = GroundArrayEquality::new(a, b, d, r);
                equalities.push(equality);
                Ok(Term::Bool(indicator))
            }
            _ => error(at, "= of different sorts"),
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
        let t_term = self.term(t)?;
        match t_term {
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
            Term::Array(t_expr, d, r, k) => {
                let (f_expr, f_d, f_r, f_k) = self.array(f)?;
                if (d, r, k) != (f_d, f_r, f_k) {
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
                    k,
                ))
            }
            Term::Fp(t, w) => {
                let (f, v) = self.fp(f)?;
                if w != v {
                    return error(at, "ite FP sort mismatch");
                }
                Ok(Term::Fp(
                    SymExpr::Ite {
                        cond: Box::new(cond),
                        t: Box::new(t),
                        f: Box::new(f),
                    },
                    w,
                ))
            }
            Term::Opaque(t, sort) => {
                let f = match self.term(f)? {
                    Term::Opaque(f, other) if other == sort => f,
                    _ => return error(at, "ite of different sorts"),
                };
                Ok(Term::Opaque(
                    SymExpr::Ite {
                        cond: Box::new(cond),
                        t: Box::new(t),
                        f: Box::new(f),
                    },
                    sort,
                ))
            }
            Term::Rm(t) => {
                let f = self.rm(f)?;
                Ok(Term::Rm(SymExpr::Ite {
                    cond: Box::new(cond),
                    t: Box::new(t),
                    f: Box::new(f),
                }))
            }
            Term::Bool(t) => {
                let f = self.boolean(f)?;
                Ok(Term::Bool(SymExpr::Ite {
                    cond: Box::new(cond),
                    t: Box::new(t),
                    f: Box::new(f),
                }))
            }
            Term::Arith(..) => {
                let f = self.term(f)?;
                self.arith_ite(cond, &t_term, &f, at)
            }
            Term::Real(t) => {
                let f_term = self.term(f)?;
                if matches!(f_term, Term::Arith(..)) {
                    return self.arith_ite(cond, &Term::Real(t), &f_term, at);
                }
                let Term::Real(f) = f_term else {
                    return error(f.offset(), "expected a Real term");
                };
                let joined = RealTerm::Ite(cond, Box::new(t), Box::new(f));
                joined
                    .checked()
                    .map(Term::Real)
                    .map_err(|message| ReadError {
                        offset: at,
                        message,
                    })
            }
        }
    }

    fn fp(&self, x: &Sexp) -> Result<(SymExpr, u32), ReadError> {
        match self.term(x)? {
            Term::Fp(a, w) => Ok((a, w)),
            _ => error(x.offset(), "expected FP term"),
        }
    }
    fn rm(&self, x: &Sexp) -> Result<SymExpr, ReadError> {
        match self.term(x)? {
            Term::Rm(a) => Ok(a),
            _ => error(x.offset(), "expected rounding mode"),
        }
    }
    fn fp_application(&self, op: &str, args: &[Sexp], at: usize) -> Result<Term, ReadError> {
        use SymExpr::*;
        match (op, args) {
            ("fp.add" | "fp.sub" | "fp.mul" | "fp.div", [rm, a, b]) => {
                let (a, w) = self.fp(a)?;
                let (b, v) = self.fp(b)?;
                if w != v {
                    return error(at, "FP sort mismatch");
                }
                let operation = match op {
                    "fp.add" => FpOperation::Add,
                    "fp.sub" => FpOperation::Sub,
                    "fp.mul" => FpOperation::Mul,
                    _ => FpOperation::Div,
                };
                Ok(Term::Fp(
                    SymExpr::new_fp_eval(operation, self.rm(rm)?, a, Some(b), false),
                    w,
                ))
            }
            ("fp.fma", [rm, a, b, c]) => {
                let (a, w) = self.fp(a)?;
                let (b, v) = self.fp(b)?;
                let (c, u) = self.fp(c)?;
                if w != v || w != u {
                    return error(at, "FP sort mismatch");
                }
                Ok(Term::Fp(
                    SymExpr::new_fp_fma(self.rm(rm)?, a, b, c, false),
                    w,
                ))
            }
            ("fp.min" | "fp.max" | "fp.rem", [a, b]) => {
                let (a, w) = self.fp(a)?;
                let (b, v) = self.fp(b)?;
                if w != v {
                    return error(at, "FP sort mismatch");
                }
                let operation = match op {
                    "fp.min" => FpOperation::Min,
                    "fp.max" => FpOperation::Max,
                    _ => FpOperation::Rem,
                };
                Ok(Term::Fp(
                    SymExpr::new_fp_eval(operation, FpRounding::Rne.expr(), a, Some(b), false),
                    w,
                ))
            }
            ("fp.roundToIntegral", [rm, a]) => {
                let (a, w) = self.fp(a)?;
                Ok(Term::Fp(
                    SymExpr::new_fp_eval(
                        FpOperation::RoundToIntegral,
                        self.rm(rm)?,
                        a,
                        None,
                        false,
                    ),
                    w,
                ))
            }
            ("fp.sqrt", [rm, a]) => {
                let (a, w) = self.fp(a)?;
                Ok(Term::Fp(
                    SymExpr::new_fp_eval(FpOperation::Sqrt, self.rm(rm)?, a, None, false),
                    w,
                ))
            }
            ("fp.neg" | "fp.abs", [a]) => {
                let (a, w) = self.fp(a)?;
                Ok(Term::Fp(
                    if op == "fp.neg" {
                        FNeg(Box::new(a))
                    } else {
                        FAbs(Box::new(a))
                    },
                    w,
                ))
            }
            ("fp.eq" | "fp.lt" | "fp.leq" | "fp.gt" | "fp.geq", [a, b]) => {
                let (a, w) = self.fp(a)?;
                let (b, v) = self.fp(b)?;
                if w != v {
                    return error(at, "FP sort mismatch");
                }
                let expr = match op {
                    "fp.eq" => FEq(Box::new(a), Box::new(b)),
                    "fp.lt" => FLt(Box::new(a), Box::new(b)),
                    "fp.leq" => FLe(Box::new(a), Box::new(b)),
                    "fp.gt" => FLt(Box::new(b), Box::new(a)),
                    _ => FLe(Box::new(b), Box::new(a)),
                };
                Ok(Term::Bool(expr))
            }
            ("fp.to_ieee_bv", [a]) => {
                let (a, w) = self.fp(a)?;
                let raw = bitcast(a.clone(), false);
                // The x87 layout stores the integer bit SMT-LIB's sort omits.
                let (bits, width) = if w == 80 {
                    let field = |lsb, size| SymExpr::Extract {
                        expr: Box::new(raw.clone()),
                        lsb,
                        size,
                    };
                    (
                        SymExpr::Concat(Box::new(field(64, 16)), Box::new(field(0, 63))),
                        79,
                    )
                } else {
                    (raw, w)
                };
                let nan = self
                    .ieee_nans
                    .borrow_mut()
                    .entry(w)
                    .or_insert_with(|| SymExpr::new_var(&format!("fp.to_ieee_bv!{w}"), width))
                    .clone();
                Ok(Term::Bv(
                    SymExpr::Ite {
                        cond: Box::new(SymExpr::FIsNan(Box::new(a))),
                        t: Box::new(nan),
                        f: Box::new(bits),
                    },
                    width,
                ))
            }
            ("fp.to_real", [a]) => {
                let (a, w) = self.fp(a)?;
                Ok(Term::Real(RealTerm::of_float(a, w)))
            }
            (_, [a]) => {
                let (a, w) = self.fp(a)?;
                let unsupported = || ReadError {
                    offset: at,
                    message: format!("unsupported float width {w}"),
                };
                let expr = match op {
                    "fp.isNaN" => FIsNan(Box::new(a)),
                    "fp.isInfinite" => SymExpr::new_fisinf(a).ok_or_else(unsupported)?,
                    "fp.isZero" => SymExpr::new_fiszero(a).ok_or_else(unsupported)?,
                    "fp.isNormal" => SymExpr::new_fisnormal(a).ok_or_else(unsupported)?,
                    "fp.isSubnormal" => SymExpr::new_fissubnormal(a).ok_or_else(unsupported)?,
                    "fp.isNegative" | "fp.isPositive" => {
                        let sign = Extract {
                            expr: Box::new(bitcast(a.clone(), false)),
                            lsb: w - 1,
                            size: 1,
                        };
                        let sign = if op == "fp.isNegative" {
                            sign
                        } else {
                            SymExpr::new_not(sign)
                        };
                        And(
                            Box::new(sign),
                            Box::new(SymExpr::new_not(FIsNan(Box::new(a)))),
                        )
                    }
                    _ => return error(at, format!("invalid {op} application")),
                };
                Ok(Term::Bool(expr))
            }
            _ => error(at, format!("invalid {op} application")),
        }
    }

    fn indexed(&self, index: &[Sexp], args: &[Sexp], at: usize) -> Result<Term, ReadError> {
        if let [u, n, e, m] = index {
            if is_atom(u, "_") {
                let op = n.atom().unwrap_or("");
                if matches!(
                    op,
                    "to_fp" | "to_fp_unsigned" | "+zero" | "-zero" | "+oo" | "-oo" | "NaN"
                ) {
                    let w = fp_width(e, m)?;
                    match (op, args) {
                        ("to_fp", [a]) => {
                            let (a, v) = self.bv(a)?;
                            // x87 reads 79 interchange bits and stores 80.
                            if v != if w == 80 { 79 } else { w } {
                                return error(at, "to_fp bitcast width mismatch");
                            }
                            if w == 80 {
                                let field = |lsb, size| SymExpr::Extract {
                                    expr: Box::new(a.clone()),
                                    lsb,
                                    size,
                                };
                                return Ok(Term::Fp(
                                    bitcast(
                                        fp_pack(field(78, 1), field(63, 15), field(0, 63), 80),
                                        true,
                                    ),
                                    80,
                                ));
                            }
                            return Ok(Term::Fp(bitcast(a, true), w));
                        }
                        ("to_fp" | "to_fp_unsigned", [rm, a]) => {
                            let rm = self.rm(rm)?;
                            let (a, conversion) = match self.term(a)? {
                                Term::Real(real) if op == "to_fp" => {
                                    let eb = numeral(e, "exponent width")? as u32;
                                    let sb = numeral(m, "significand width")? as u32;
                                    return Ok(Term::Fp(
                                        self.real_to_float(&real, eb, sb, w, &rm, at)?,
                                        w,
                                    ));
                                }
                                Term::Fp(a, _) if op == "to_fp" => {
                                    (a, FpConversion::FloatToFloat { width: w })
                                }
                                other => {
                                    let Some((a, _)) = other.into_bv() else {
                                        return error(at, "unsupported to_fp source sort");
                                    };
                                    (
                                        a,
                                        FpConversion::IntToFloat {
                                            width: w,
                                            signed: op == "to_fp",
                                        },
                                    )
                                }
                            };
                            return Ok(Term::Fp(
                                SymExpr::new_fp_eval(
                                    FpOperation::Convert(conversion),
                                    rm,
                                    a,
                                    None,
                                    false,
                                ),
                                w,
                            ));
                        }
                        ("+zero" | "-zero" | "+oo" | "-oo" | "NaN", []) => {
                            let ew = numeral(e, "exponent width")? as u32;
                            let mw = numeral(m, "significand width")? as u32 - 1;
                            let sign = SymExpr::new_const(u64::from(op.starts_with('-')), 1);
                            let exp = SymExpr::new_const(
                                if op.ends_with("zero") {
                                    0
                                } else {
                                    (1u64 << ew) - 1
                                },
                                ew,
                            );
                            let frac = if op == "NaN" {
                                SymExpr::Concat(
                                    Box::new(SymExpr::new_const(1, 1)),
                                    Box::new(SymExpr::new_const(0, mw - 1)),
                                )
                            } else {
                                SymExpr::new_const(0, mw)
                            };
                            return Ok(Term::Fp(bitcast(fp_pack(sign, exp, frac, w), true), w));
                        }
                        _ => return error(at, "invalid floating-point indexed application"),
                    }
                }
            }
        }
        match index {
            [u, n, k] if is_atom(u, "_") && matches!(n.atom(), Some("fp.to_ubv" | "fp.to_sbv")) => {
                let [rm, a] = args else {
                    return error(at, "FP to integer takes rounding mode and FP");
                };
                let (a, w) = self.fp(a)?;
                let rm = self.rm(rm)?;
                let width = width_of(k, "FP to integer width")?;
                let c = FpConversion::FloatToInt {
                    width,
                    signed: is_atom(n, "fp.to_sbv"),
                };
                let out = SymExpr::new_fp_eval(
                    FpOperation::Convert(c),
                    rm.clone(),
                    a.clone(),
                    None,
                    false,
                );
                let mut conversions = self.conversions.borrow_mut();
                if conversions.len() >= 32 {
                    return error(at, "FP conversion congruence budget exceeded");
                }
                conversions.push((c, w, rm, a, out.clone()));
                Ok(Term::Bv(out, width))
            }
            [u, n, k]
                if is_atom(u, "_")
                    && matches!(
                        n.atom(),
                        Some("sign_extend" | "repeat" | "rotate_left" | "rotate_right")
                    ) =>
            {
                let [a] = args else {
                    return error(at, "indexed BV op takes one argument");
                };
                let (a, w) = self.bv(a)?;
                let k = numeral(k, "indexed BV count")?;
                let Some(op) = n.atom() else {
                    return error(at, "expected indexed BV op name");
                };
                let extract = |a: SymExpr, lsb, size| SymExpr::Extract {
                    expr: Box::new(a),
                    lsb,
                    size,
                };
                match op {
                    "sign_extend" => {
                        if k > u64::from(512 - w) {
                            return error(at, "sign_extend width exceeds 512");
                        }
                        if k == 0 {
                            return Ok(Term::Bv(a, w));
                        }
                        let k = k as u32;
                        let sign = extract(a.clone(), w - 1, 1);
                        let fill = SymExpr::Ite {
                            cond: Box::new(sign),
                            t: Box::new(SymExpr::new_not(SymExpr::new_const(0, k))),
                            f: Box::new(SymExpr::new_const(0, k)),
                        };
                        Ok(Term::Bv(
                            SymExpr::Concat(Box::new(fill), Box::new(a)),
                            w + k,
                        ))
                    }
                    "repeat" => {
                        if k == 0 || k > u64::from(512 / w) {
                            return error(at, "repeat width exceeds limits");
                        }
                        let mut copies = vec![a; k as usize];
                        while copies.len() > 1 {
                            copies = copies
                                .chunks(2)
                                .map(|pair| {
                                    if pair.len() == 2 {
                                        SymExpr::Concat(
                                            Box::new(pair[0].clone()),
                                            Box::new(pair[1].clone()),
                                        )
                                    } else {
                                        pair[0].clone()
                                    }
                                })
                                .collect();
                        }
                        let Some(value) = copies.pop() else {
                            return error(at, "repeat count must be positive");
                        };
                        Ok(Term::Bv(value, w * k as u32))
                    }
                    _ => {
                        let k = (k % u64::from(w)) as u32;
                        let k = if op == "rotate_left" { k } else { (w - k) % w };
                        if k == 0 {
                            return Ok(Term::Bv(a, w));
                        }
                        Ok(Term::Bv(
                            SymExpr::Concat(
                                Box::new(extract(a.clone(), 0, w - k)),
                                Box::new(extract(a, w - k, k)),
                            ),
                            w,
                        ))
                    }
                }
            }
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
                if width.checked_add(k).is_none_or(|w| w > 512) {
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

    #[test]
    fn sort_aliases_and_function_definitions_preserve_lexical_scope() {
        use crate::{SatResult, Solver};

        for (text, expected) in [
            (
                "(define-sort T () (_ BitVec 8))\n\
                 (define-sort P () Bool)\n\
                 (declare-const x T)\n\
                 (define-fun f ((y T)) T (bvadd x y))\n\
                 (define-fun g ((v T)) P (= (f v) #x03))\n\
                 (assert (= x #x01))\n\
                 (assert (let ((x #x09)) (g #x02)))\n\
                 (assert (let ((x #x09)) (= (f x) #x0a)))",
                SatResult::Sat,
            ),
            (
                "(define-sort FPN () (_ FloatingPoint 5 11))\n\
                 (define-fun valid ((v FPN)) Bool (not (fp.isNaN v)))\n\
                 (declare-const a FPN)\n\
                 (assert (= a (_ NaN 5 11)))\n\
                 (assert (valid a))",
                SatResult::Unsat,
            ),
            (
                "(define-sort I () (_ BitVec 8))\n\
                 (define-sort A () (Array I I))\n\
                 (define-fun load ((a A) (i I)) I (select a i))\n\
                 (declare-const a A)\n\
                 (assert (not (= (load (store a #x01 #x42) #x01) #x42)))",
                SatResult::Unsat,
            ),
        ] {
            let script = parse_script(text).expect("typed definition reads");
            let mut solver = Solver::new();
            for assertion in script.assertions {
                solver.assert(assertion);
            }
            assert_eq!(solver.check_sat().unwrap(), expected, "{text}");
        }
    }

    #[test]
    fn parametric_sorts_expand_with_their_arguments() {
        use crate::{SatResult, Solver};

        let vec = "(define-sort Vec (X) (Array (_ BitVec 8) X))\n";
        for (text, expected) in [
            // an array of 16-bit values, read twice at one index
            (
                format!(
                    "{vec}(declare-const a (Vec (_ BitVec 16)))\
                     (assert (= (select a #x01) #x1234))(assert (= (select a #x01) #x1235))"
                ),
                SatResult::Unsat,
            ),
            (
                format!(
                    "{vec}(declare-const a (Vec (_ BitVec 16)))(assert (= (select a #x01) #x1234))"
                ),
                SatResult::Sat,
            ),
            // two parameters, argument sorts that are themselves aliases
            (
                "(define-sort Byte () (_ BitVec 8))\
                 (define-sort Mem (A V) (Array A V))\
                 (declare-const m (Mem Byte Byte))\
                 (define-fun load ((a (Mem Byte Byte)) (i Byte)) Byte (select a i))\
                 (assert (not (= (load (store m #x01 #x42) #x01) #x42)))"
                    .to_string(),
                SatResult::Unsat,
            ),
            // one parametric sort defined through another, and used as a
            // function parameter and result
            (
                format!(
                    "{vec}(define-sort Word (X) (Vec X))\
                     (define-fun get ((m (Word (_ BitVec 4))) (i (_ BitVec 8))) (_ BitVec 4) \
                        (select m i))\
                     (declare-const m (Word (_ BitVec 4)))\
                     (assert (distinct (get (store m #x00 #xf) #x00) #xf))"
                ),
                SatResult::Unsat,
            ),
            // the identity sort, nested, at every scalar sort
            (
                "(define-sort Id (X) X)\
                 (declare-const f (Id (Id (Id Float32))))\
                 (declare-const b (Id Bool))\
                 (declare-const r (Id RoundingMode))\
                 (assert (fp.isNaN f))(assert b)(assert (= r RTZ))\
                 (assert (not (fp.isNaN (fp.add r f f))))"
                    .to_string(),
                SatResult::Unsat,
            ),
            // a parameter shadows a sort of the same name for the body only
            (
                "(define-sort T () (_ BitVec 8))\
                 (define-sort Wrap (U) (Array U U))\
                 (declare-const a (Wrap T))(declare-const x T)\
                 (assert (distinct (select (store a x x) x) x))"
                    .to_string(),
                SatResult::Unsat,
            ),
        ] {
            let script = parse_script(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
            let mut solver = Solver::new();
            for assertion in script.assertions {
                solver.assert(assertion);
            }
            assert_eq!(solver.check_sat().unwrap(), expected, "{text}");
        }
    }

    #[test]
    fn parametric_sort_misuse_is_an_error_naming_the_problem() {
        let defs = "(define-sort Vec (X) (Array (_ BitVec 8) X))\
                    (define-sort Byte () (_ BitVec 8))\
                    (define-sort Id (X) X)";
        for (text, expected) in [
            // at the definition
            (
                "(define-sort A (X X) X)",
                "duplicate or builtin sort parameter",
            ),
            (
                "(define-sort A (Bool) Bool)",
                "duplicate or builtin sort parameter",
            ),
            ("(define-sort A ((X)) X)", "expected a sort parameter"),
            (
                "(define-sort A (X) (Array (_ BitVec 8) Y))",
                "unsupported sort Y",
            ),
            ("(define-sort A (X) (A X))", "unsupported sort A"),
            ("(define-sort Array (X) X)", "duplicate or builtin sort"),
            // at a use
            (
                "(declare-const a (Vec))",
                "sort Vec takes 1 arguments, not 0",
            ),
            (
                "(declare-const a (Vec Byte Byte))",
                "sort Vec takes 1 arguments, not 2",
            ),
            ("(declare-const a Vec)", "sort Vec takes 1 arguments"),
            (
                "(declare-const a (Byte Byte))",
                "sort Byte takes no arguments",
            ),
            (
                "(declare-const a (Vec (Vec Bool)))",
                "must each be Bool, BitVec",
            ),
            ("(declare-const a (Vec Nope))", "unsupported sort Nope"),
        ] {
            let full = format!("{defs}{text}");
            let err = parse_script(&full).expect_err(text);
            assert!(err.message.contains(expected), "{text}: {err}");
        }
        // an alias can be redefined by no one
        let err = parse_script("(define-sort Id (X) X)(define-sort Id (Y) Y)").expect_err("dup");
        assert!(err.message.contains("duplicate"), "{err}");
    }

    #[test]
    fn parametric_sort_expansion_is_bounded_in_work_not_only_in_depth() {
        // L(n) uses L(n-1) twice, so one use of L(n) is 2^n expansions.
        let chain = |n: usize| {
            let mut text = "(define-sort L0 (X) X)".to_string();
            for i in 1..=n {
                text.push_str(&format!(
                    "(define-sort L{i} (X) (L{} (L{} X)))",
                    i - 1,
                    i - 1
                ));
            }
            text.push_str(&format!("(declare-const a (L{n} (_ BitVec 4)))"));
            text
        };
        // a short chain is ordinary use ...
        assert!(parse_script(&chain(8)).is_ok());
        // ... a long one fails closed, and quickly
        let started = std::time::Instant::now();
        let err = parse_script(&chain(40)).expect_err("2^40 expansions");
        assert!(
            started.elapsed().as_secs() < 5,
            "took {:?}",
            started.elapsed()
        );
        assert!(
            err.message.contains("sort expansion budget exceeded"),
            "{err}"
        );

        // plain nesting of one definition stays linear
        let mut sort = "(_ BitVec 4)".to_string();
        for _ in 0..40 {
            sort = format!("(Id {sort})");
        }
        let text = format!("(define-sort Id (X) X)\n(declare-const a {sort})");
        assert!(parse_script(&text).is_ok());
    }

    #[test]
    fn constant_function_expansion_has_an_aggregate_budget() {
        // Each invocation returns a single constant; the per-tree and symbol
        // clone limits cannot bound the work of repeatedly expanding its body.
        let mut text = "(define-fun f0 ((x (_ BitVec 8))) (_ BitVec 8) #x00)".to_owned();
        for n in 1..=17 {
            let prev = n - 1;
            text.push_str(&format!(
                "(define-fun f{n} ((x (_ BitVec 8))) (_ BitVec 8) (f{prev} (f{prev} #x00)))"
            ));
        }
        // Small expansions remain accepted; the cap is not a blanket
        // rejection of nested definitions.
        let small = text.split("(define-fun f8 ").next().unwrap();
        assert!(parse_script(small).is_ok());
        let err = parse_script(&text).expect_err("constant expansion must be bounded");
        assert!(err.message.contains("function expansion budget"), "{err}");
    }

    #[test]
    fn malformed_function_definitions_fail_closed() {
        for text in [
            "(define-sort X () X)",
            "(define-sort X () Bool)(define-sort X () Bool)",
            "(define-fun f ((x Bool)) Bool (f x))",
            "(define-fun f ((x Bool) (x Bool)) Bool true)",
            "(define-fun f ((x Bool)) (_ BitVec 1) x)",
            "(define-fun f ((x Bool)) Bool x)(assert (f #b1))",
            "(define-fun f ((x Bool)) Bool x)(assert (f true false))",
            "(define-fun f ((x Bool)) Bool (not y))",
        ] {
            assert!(parse_script(text).is_err(), "{text}");
        }
    }

    #[test]
    fn array_equations_and_disequations_are_extensional() {
        use crate::{SatResult, Solver};

        let declarations = "(declare-const a (Array (_ BitVec 1) (_ BitVec 8)))\n\
                            (declare-const b (Array (_ BitVec 1) (_ BitVec 8)))\n\
                            (declare-const c (Array (_ BitVec 1) (_ BitVec 8)))\n\
                            (declare-const i (_ BitVec 1))\n\
                            (declare-const p Bool)";
        for (formula, expected) in [
            (
                "(assert (= a b))(assert (distinct (select a i) (select b i)))",
                SatResult::Unsat,
            ),
            (
                "(assert (= a b))(assert (= b c))(assert (distinct a c))",
                SatResult::Unsat,
            ),
            ("(assert (distinct a b))", SatResult::Sat),
            (
                "(assert (= a (store a i #x42)))(assert (distinct (select a i) #x42))",
                SatResult::Unsat,
            ),
            (
                "(assert (= (select a i) #x42))(assert (distinct (store a i #x42) a))",
                SatResult::Unsat,
            ),
            (
                "(assert (= (select a #b0) (select b #b0)))\n\
                 (assert (= (select a #b1) (select b #b1)))\n\
                 (assert (distinct a b))",
                SatResult::Unsat,
            ),
            (
                "(assert p)(assert (distinct (ite p a b) a))",
                SatResult::Unsat,
            ),
            (
                "(define-fun same ((x (Array (_ BitVec 1) (_ BitVec 8)))) Bool (= x a))\n\
                 (assert (same b))(assert (distinct (select a i) (select b i)))",
                SatResult::Unsat,
            ),
        ] {
            let script = parse_script(&format!("{declarations}\n{formula}")).unwrap();
            let mut solver = Solver::new();
            for assertion in script.assertions {
                solver.assert(assertion);
            }
            assert_eq!(solver.check_sat().unwrap(), expected, "{formula}");
        }
    }

    #[test]
    fn fp_conversion_congruence_rejects_excessive_generated_trees() {
        let mut source = "x".to_string();
        for _ in 0..7 {
            source = format!("(fp.add RNE {source} {source})");
        }
        let mut text = format!("(declare-const x Float16)(define-fun large () Float16 {source})");
        for _ in 0..16 {
            text.push_str("(assert (= ((_ fp.to_ubv 8) RNE large) #x00))");
        }
        let Err(err) = parse_script(&text) else {
            panic!("congruence tree budget must fail closed");
        };
        assert!(err.message.contains("congruence tree budget"), "{err}");
    }

    /// Anything outside the fragment is an error naming it.
    #[test]
    fn what_is_outside_the_fragment_is_refused() {
        let cases = [
            ("(declare-const x String)", "unsupported sort"),
            (
                "(declare-sort U 1)(declare-const x (U))",
                "takes 1 arguments",
            ),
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
        ];
        for (text, expected) in cases {
            let err = parse_script(text).expect_err(text);
            assert!(err.message.contains(expected), "{text}: {err}");
        }
    }
}
