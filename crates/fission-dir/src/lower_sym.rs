//! Lowers `PreHirExpr`/`PreHirStmt` and `HirExpr`/`HirStmt` to `fission_solver::
//! ast::SymExpr` and asks the real SAT/SMT-style solver
//! ([`fission_solver::Solver`]) to either prove PreHIR and HIR equivalent
//! (`Unsat` on `prehir_result != hir_result`) or produce a genuine
//! counterexample (`Sat`) -- for **loop-free** functions only (see this
//! module's scope notes).
//!
//! `fission_solver::ast::SymExpr`'s `size` fields are bit counts, not byte
//! counts, despite `Sort::BitVector`'s doc comment -- confirmed directly
//! against `aig.rs`'s bit-blasting (`Const{val,size}` emits exactly `size`
//! bits, `Extract{lsb,size}` slices `bits[lsb..lsb+size]`), which is the
//! actual behavior `check_sat` runs on. This module uses bit counts
//! throughout to match, the same values [`crate::eval::width_of`] already
//! returns -- no bit/byte conversion needed.
//!
//! # Scope (symbolic tier, v1)
//!
//! Same base expression/statement support as [`crate::eval`] (concrete
//! tier), further restricted to:
//! - **No loops** (`While`/`DoWhile`/`For`): a general symbolic equivalence
//!   proof over loops needs either bounded unrolling (only proves
//!   equivalence up to N iterations) or genuine loop-invariant reasoning,
//!   both out of scope for v1. A function containing a loop is
//!   [`UnsupportedReason::ContainsLoop`] at this tier -- it still gets
//!   concrete-tier coverage via [`crate::diff`]/[`crate::ground_truth`].
//! - **No `Switch`/`Break`/`Continue`**: `If`/`Select`/`Goto`/`Label` cover
//!   the acyclic control-flow shapes this session's real corpus functions
//!   (`clamp`, `max`, ...) actually use; `Switch` is deferred rather than
//!   rushed (its fallthrough/break semantics interacting with path-
//!   condition forking is a real design decision, not free).
//! - **No `Div`/`Mod`**: the concrete tier traps on a zero divisor while the
//!   solver's division is total, so lowering one would prove a function the
//!   concrete tier cannot run. Refused until traps are modelled.
//! - **Memory is read-only, and only with a pointer width**: given the
//!   target's pointer width, pointers are unsigned integers of that width and
//!   `Load`/`PtrOffset`/`Index`/`FieldAccess` through a pointer read one
//!   memory both sides share ([`SharedMemory`]). Stores, the address of a
//!   global or local, and a global read by name stay refused, so only a call
//!   changes what a later read sees. Without a pointer width, pointers and
//!   memory are refused outright.
//! - **The flag intrinsics are exact**: `__carry`, `__scarry`, `__sborrow`
//!   and `__popcount` are bit-vector terms by the shared contract
//!   ([`crate::scalar_semantics::Intrinsic`]).
//! - **Any other call is an opaque event** ([`SymbolicCall`]): recorded with
//!   its target and arguments on the path that makes it, its value a free
//!   variable named by its position in that path's call sequence, and every
//!   read after it reading memory as it left it (a fresh epoch of
//!   [`SharedMemory`]). The verifier proves both sides make the same calls,
//!   in the same order, with the same arguments, before it trusts a shared
//!   return value. A call whose order C leaves open is refused: one under a
//!   `?:` arm or the right operand of `&&`/`||`, a second call in the same
//!   expression outside the first one's arguments, and a call and a memory
//!   read in one expression unless the read is in the call's arguments.
//!   `__fission_*` pseudo-calls (an unresolved indirect transfer) stay
//!   refused, and so does a call whose target is not a function's name (a
//!   rendered expression, or a parameter or local holding a pointer): the
//!   verifier compares targets as strings, which carry no pointer's value.
//!
//! # Semantics
//!
//! Every operator, conversion and condition follows the shared scalar
//! contract in [`crate::scalar_semantics`] -- the same one [`crate::eval`]
//! implements concretely, held to it by exhaustive and property tests. In
//! particular shifts use the full unsigned count (no `& 63`), run at the
//! wider of operand and result width, and saturate; and a narrowing
//! conversion into `Bool` is refused as ambiguous.
//!
//! # How it works
//!
//! Symbolic execution by explicit path enumeration: at each `If`, fork into
//! the then/else branches (each with its own cloned environment and the
//! path condition extended by the branch condition), recursively continue
//! processing the rest of the statement list from each surviving branch's
//! own state, and collect every `Return` reached as a `(path_condition,
//! value)` leaf. `Goto`/`Label` resolve exactly like [`crate::eval`]'s
//! concrete interpreter (scan the enclosing statement list for the target
//! label; propagate to the caller's list if not found there) -- the *target*
//! of a goto is always static in this IR, only whether a given goto fires is
//! symbolic. The leaves are combined into one closed-form `SymExpr` via a
//! right-fold of `Ite`s (mutually exclusive by construction, since each
//! fork ANDs in the branch condition or its negation).

use fission_solver::ast::SymExpr;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::rc::Rc;

use fission_midend_core::ir::NirType;

/// Structured lowering failure distinguishing unsupported IR types from
/// invalid variable/parameter bindings, cyclic control flow, budget exhaustion,
/// and unsupported control/op constructs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LowerSymError {
    UnsupportedType(&'static str),
    InvalidBinding(String),
    UnsupportedConstruct(String),
    CyclicControlFlow(String),
    BudgetExceeded { steps: usize, limit: usize },
}

impl fmt::Display for LowerSymError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedType(msg) => write!(f, "lower_sym: {msg}"),
            Self::InvalidBinding(msg)
            | Self::UnsupportedConstruct(msg)
            | Self::CyclicControlFlow(msg) => f.write_str(msg),
            Self::BudgetExceeded { steps, limit } => write!(
                f,
                "lower_sym: path-exploration budget exceeded ({steps} > {limit} steps)"
            ),
        }
    }
}

impl std::error::Error for LowerSymError {}

/// Validate a type for exact bitvector lowering at the symbolic tier.
///
/// Returns `(bits, signed)` for `Bool` (`1`-bit unsigned) and `1..=64`-bit
/// integers, and for pointers when `pointer_bits` is given. Rejects `0`-bit,
/// `>64`-bit, floating-point, aggregate and unknown types instead of silently
/// clamping them via [`crate::eval::width_of`].
///
/// A pointer is an unsigned integer of the target's pointer width, the width
/// the machine computes addresses in, and only when the caller says what that
/// width is (`pointer_bits`): without it a pointer stays refused, because a
/// proof at the wrong width would certify wrap-around the machine does not do.
pub(crate) fn checked_scalar_type(
    ty: &NirType,
    pointer_bits: Option<u32>,
) -> std::result::Result<(u32, bool), &'static str> {
    match ty {
        NirType::Bool => Ok((1, false)),
        NirType::Int { bits, signed } if (1..=64).contains(bits) => Ok((*bits, *signed)),
        NirType::Int { bits: 0, .. } => Err("symbolic tier rejects 0-bit integer type"),
        NirType::Int { .. } => Err("symbolic tier supports 1..=64-bit integers only"),
        NirType::Float { .. } => Err("symbolic tier does not model floating-point types"),
        NirType::Vector(_) => Err("symbolic tier does not model vector types"),
        NirType::Aggregate { .. } => Err("symbolic tier does not model aggregate types"),
        NirType::Ptr(_) => match pointer_bits {
            Some(bits) if SUPPORTED_POINTER_BITS.contains(&bits) => Ok((bits, false)),
            Some(_) => Err("symbolic tier supports 16-, 32- and 64-bit pointers only"),
            None => Err("symbolic tier does not model pointer types"),
        },
        NirType::Unknown => Err("symbolic tier rejects unknown/untyped scalar values"),
    }
}

pub(crate) fn checked_scalar_width(
    ty: &NirType,
    pointer_bits: Option<u32>,
) -> std::result::Result<u32, &'static str> {
    checked_scalar_type(ty, pointer_bits).map(|(bits, _)| bits)
}

/// Pointer widths the symbolic tier lowers a pointer at.
pub(crate) const SUPPORTED_POINTER_BITS: [u32; 3] = [16, 32, 64];

/// Memory both sides of one check read: the same uninterpreted contents,
/// never written while the function runs.
///
/// # Model
///
/// A read of `bits` at `address` is `select(mem<bits>, address)`, one array
/// per read width, all of them free. Real memory is one byte array, and a
/// 32-bit read at `a` is tied to the 8-bit read at `a`; here they are
/// independent. Every real memory gives *some* assignment of these arrays
/// (`mem<w>[a] = the w bits at a`), so a property proved for every array
/// assignment holds for every real memory: `Unsat` stays a proof. The model
/// is looser than the machine, so `Sat` is not a counterexample -- the
/// verifier reports it as inconclusive rather than as a divergence. Nor is the
/// byte order needed: no read is ever split into bytes.
///
/// Why read-only is enough: lowering refuses every store (an assignment
/// through `Deref`/`Index`/`FieldAccess`) and every global read by name, on
/// both sides, so only a call can change what a later read sees. Each call
/// starts a new *epoch*: a read after the `n`th call of its path selects from
/// arrays of epoch `n`, free and unrelated to the earlier ones, since the
/// callee may have written anything. Both sides share epoch `n` only because
/// the verifier proves they made the same `n` calls first.
#[derive(Debug)]
pub(crate) struct SharedMemory {
    pointer_bits: u32,
    arrays: RefCell<BTreeMap<(usize, u32), SymExpr>>,
}

impl SharedMemory {
    /// `None` when `pointer_bits` is not a width [`checked_scalar_type`]
    /// lowers a pointer at.
    pub(crate) fn new(pointer_bits: u32) -> Option<Self> {
        SUPPORTED_POINTER_BITS
            .contains(&pointer_bits)
            .then(|| Self {
                pointer_bits,
                arrays: RefCell::new(BTreeMap::new()),
            })
    }

    pub(crate) fn pointer_bits(&self) -> u32 {
        self.pointer_bits
    }

    /// The array every `bits`-wide read after `epoch` calls selects from,
    /// the same `Var` for both sides: minted once, on first use.
    fn array(&self, epoch: usize, bits: u32) -> SymExpr {
        self.arrays
            .borrow_mut()
            .entry((epoch, bits))
            .or_insert_with(|| {
                let name = if epoch == 0 {
                    format!("mem{bits}")
                } else {
                    format!("mem{bits}@{epoch}")
                };
                SymExpr::new_array_var(&name, self.pointer_bits, bits)
            })
            .clone()
    }
}

/// One memory read a side makes: `bits` at `address`, on exactly the inputs
/// where `guard` holds (the path condition and every enclosing `?:`/`&&`/`||`
/// condition, as the concrete tier evaluates them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MemoryRead {
    pub(crate) guard: SymExpr,
    pub(crate) address: SymExpr,
    pub(crate) bits: u32,
    /// Calls made on the path before this read ([`SharedMemory`]'s epochs).
    pub(crate) epoch: usize,
}

/// One call to a function the symbolic tier does not model, in the order the
/// path makes it: what it was called with is all that is known of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolicCall {
    pub target: String,
    pub args: Vec<SymExpr>,
}

/// The values calls return, one free 64-bit variable per position in a
/// path's call sequence: the `index`th call of every path, on either side,
/// returns the same variable, each side taking the bits of its own declared
/// type. Shared by both sides of one check, as [`SharedMemory`] is.
#[derive(Debug, Default)]
pub(crate) struct CallValues {
    vars: RefCell<Vec<SymExpr>>,
}

impl CallValues {
    /// The `index`th call's value, minted on first use. `#` keeps its name
    /// apart from every parameter's.
    fn get(&self, index: usize) -> SymExpr {
        let mut vars = self.vars.borrow_mut();
        while vars.len() <= index {
            let n = vars.len();
            vars.push(SymExpr::new_var(&format!("call#{n}"), 64));
        }
        vars[index].clone()
    }
}

/// Number of recursive `exec_from` calls before bailing -- guards against
/// pathological branch-count blowup (2^branches paths) the same way
/// `SESE_REGION_PROOF_BUDGET_CALLS` guards structuring's own region-proof
/// search: a call-count budget, not a wall-clock one.
pub const PATH_EXPLORE_BUDGET: usize = 4096;

/// How control left an explored symbolic path prior to ITE folding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymbolicExitKind {
    /// Normal value-returning `Return(Some(expr))`.
    ReturnValue(SymExpr),
    /// Void `Return(None)` without a modeled return value.
    VoidReturn,
    /// Control fell off the end of a body without returning.
    Fallthrough,
    /// `Goto(label)` whose target label does not exist in scope.
    UnresolvedGoto(String),
    /// `Goto` revisited a label already active along this path (goto cycle).
    CyclicGoto(String),
    /// Call to a non-returning callee reached on this path (not total value return).
    NonReturning(String),
    /// Path reached a modeled trap/fault rather than returning cleanly.
    Fault(String),
    /// Path reached an unmodeled construct instead of returning cleanly.
    Unsupported(String),
}

/// One symbolically explored execution path before folding into a closed-form ITE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolicPathLeaf {
    pub path_cond: SymExpr,
    pub exit: SymbolicExitKind,
    /// The calls this path makes, in order ([`SymbolicCall`]).
    pub calls: Vec<SymbolicCall>,
}

/// Pre-ITE lowered path set for one function body, preserving all path predicates
/// and exit kinds so coverage, exclusivity, and exit completeness can be checked
/// explicitly prior to equivalence solving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredFunctionPaths {
    pub leaves: Vec<SymbolicPathLeaf>,
    pub explored_steps: usize,
    pub budget_limit: usize,
    pub return_bits: Option<u32>,
}

impl LoweredFunctionPaths {
    /// Return all leaves that terminate with a scalar `ReturnValue`.
    #[must_use]
    pub fn return_leaves(&self) -> Vec<(&SymExpr, &SymExpr)> {
        self.leaves
            .iter()
            .filter_map(|leaf| match &leaf.exit {
                SymbolicExitKind::ReturnValue(val) => Some((&leaf.path_cond, val)),
                _ => None,
            })
            .collect()
    }

    /// Return all leaves that do not terminate with a scalar `ReturnValue`.
    #[must_use]
    pub fn non_return_leaves(&self) -> Vec<&SymbolicPathLeaf> {
        self.leaves
            .iter()
            .filter(|leaf| !matches!(leaf.exit, SymbolicExitKind::ReturnValue(_)))
            .collect()
    }

    /// True if any path ended in fallthrough, void return, goto cycle,
    /// unresolved goto, fault, non-returning call, or unmodeled exit.
    #[must_use]
    pub fn has_non_return_leaves(&self) -> bool {
        self.leaves
            .iter()
            .any(|leaf| !matches!(leaf.exit, SymbolicExitKind::ReturnValue(_)))
    }

    /// Fold return leaves into a single right-nested ITE once exit completeness
    /// and width consistency hold.
    pub(crate) fn fold_return_ite(&self) -> std::result::Result<SymExpr, LowerSymError> {
        if let Some(label) = self.leaves.iter().find_map(|leaf| match &leaf.exit {
            SymbolicExitKind::CyclicGoto(label) => Some(label),
            _ => None,
        }) {
            return Err(LowerSymError::CyclicControlFlow(format!(
                "lower_sym: cyclic goto control flow detected at label '{label}'"
            )));
        }
        if let Some(label) = self.leaves.iter().find_map(|leaf| match &leaf.exit {
            SymbolicExitKind::UnresolvedGoto(label) => Some(label),
            _ => None,
        }) {
            return Err(LowerSymError::UnsupportedConstruct(format!(
                "lower_sym: goto '{label}' never resolved to a label in this function"
            )));
        }
        if let Some(msg) = self.leaves.iter().find_map(|leaf| match &leaf.exit {
            SymbolicExitKind::NonReturning(msg)
            | SymbolicExitKind::Fault(msg)
            | SymbolicExitKind::Unsupported(msg) => Some(msg),
            _ => None,
        }) {
            return Err(LowerSymError::UnsupportedConstruct(msg.clone()));
        }

        let return_leaves = self.return_leaves();
        if return_leaves.is_empty() {
            return Err(LowerSymError::UnsupportedConstruct(
                "lower_sym: no path through the function returns a value".to_string(),
            ));
        }
        if self.has_non_return_leaves() {
            return Err(LowerSymError::UnsupportedConstruct(
                "lower_sym: function has incomplete return paths (fallthrough or void return)"
                    .to_string(),
            ));
        }

        let mut iter = return_leaves.into_iter().rev();
        let (_, first_val) = iter.next().expect("non-empty return_leaves");
        let mut acc = first_val.clone();
        let ret_bits = first_val.get_bit_width();
        for (cond, value) in iter {
            let branch_bits = value.get_bit_width();
            if branch_bits != ret_bits {
                return Err(LowerSymError::UnsupportedConstruct(format!(
                    "lower_sym: return branches produce mismatched widths ({branch_bits}-bit vs {ret_bits}-bit)"
                )));
            }
            acc = SymExpr::Ite {
                cond: Box::new(cond.clone()),
                t: Box::new(value.clone()),
                f: Box::new(acc),
            };
        }
        Ok(acc)
    }
}

type LabelVisitKey = (usize, usize);

enum LeafKind {
    Return(Option<SymExpr>, Vec<SymbolicCall>),
    Fallthrough(SymEnv, Vec<LabelVisitKey>),
    UnresolvedGoto(String, SymEnv, Vec<LabelVisitKey>),
    CyclicGoto(String),
}

struct Leaf {
    path_cond: SymExpr,
    kind: LeafKind,
}

#[derive(Clone, Default)]
struct SymEnv {
    values: HashMap<String, SymExpr>,
    types: HashMap<String, NirType>,
    /// `None`: pointers and memory are refused, as before memory was modelled.
    memory: Option<Rc<SharedMemory>>,
    /// Every read this side makes, across all of its paths.
    reads: Rc<RefCell<Vec<MemoryRead>>>,
    /// The calls this path has made so far; their count is the memory epoch.
    calls: RefCell<Vec<SymbolicCall>>,
    /// The values calls return, shared with the other side.
    call_values: Rc<CallValues>,
    /// How many `?:` arms and `&&`/`||` right operands enclose the
    /// expression being lowered: a call there happens only conditionally.
    conditional: Cell<u32>,
    /// Effects of the statement-level expression being lowered, to refuse an
    /// order C leaves unspecified.
    effects: Cell<ExprEffects>,
}

/// Reads and calls made so far by one statement-level expression.
#[derive(Clone, Copy, Default)]
struct ExprEffects {
    reads: u32,
    calls: u32,
}

impl SymEnv {
    fn pointer_bits(&self) -> Option<u32> {
        self.memory.as_ref().map(|m| m.pointer_bits())
    }

    fn epoch(&self) -> usize {
        self.calls.borrow().len()
    }

    /// Run `f` as code that executes only under a condition.
    fn conditionally<T>(&self, f: impl FnOnce() -> T) -> T {
        self.conditional.set(self.conditional.get() + 1);
        let out = f();
        self.conditional.set(self.conditional.get() - 1);
        out
    }
}

/// A C identifier: `[A-Za-z_][A-Za-z0-9_]*`.
fn is_plain_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn and(a: SymExpr, b: SymExpr) -> SymExpr {
    // No `new_and_bool`/short-circuit-aware helper on `SymExpr` for boolean
    // (size-1) conjunction specifically -- `Ite` is exact and simplifies
    // trivially for concrete conditions, unlike bitwise `And` which would
    // be equivalent here (both operands are always size-1) but reads as
    // arithmetic rather than logical conjunction.
    SymExpr::Ite {
        cond: Box::new(a),
        t: Box::new(b),
        f: Box::new(SymExpr::Const { val: 0, size: 1 }),
    }
}

fn sym_const(
    val: i64,
    ty: &NirType,
    pointer_bits: Option<u32>,
) -> std::result::Result<SymExpr, LowerSymError> {
    let bits = checked_scalar_width(ty, pointer_bits).map_err(LowerSymError::UnsupportedType)?;
    let mask = if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    Ok(SymExpr::Const {
        val: (val as u64) & mask,
        size: bits,
    })
}

/// Sign- or zero-extend / narrow `v` (currently `from_bits` wide) to
/// `to_bits`, matching [`crate::eval::normalize`]'s semantics for the
/// concrete tier.
pub(crate) fn resize(v: SymExpr, from_bits: u32, to_bits: u32, signed_from: bool) -> SymExpr {
    use std::cmp::Ordering;
    match to_bits.cmp(&from_bits) {
        Ordering::Equal => v,
        Ordering::Less => SymExpr::Extract {
            expr: Box::new(v),
            lsb: 0,
            size: to_bits,
        },
        Ordering::Greater => {
            let extra_bits = to_bits - from_bits;
            let high = if signed_from {
                let sign_bit_mask = 1u64 << (from_bits - 1);
                let sign_bit = SymExpr::new_and(
                    v.clone(),
                    SymExpr::Const {
                        val: sign_bit_mask,
                        size: from_bits,
                    },
                );
                let is_negative = SymExpr::new_neq(
                    sign_bit,
                    SymExpr::Const {
                        val: 0,
                        size: from_bits,
                    },
                );
                let ones = SymExpr::Const {
                    val: if extra_bits >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << extra_bits) - 1
                    },
                    size: extra_bits,
                };
                let zeros = SymExpr::Const {
                    val: 0,
                    size: extra_bits,
                };
                SymExpr::Ite {
                    cond: Box::new(is_negative),
                    t: Box::new(ones),
                    f: Box::new(zeros),
                }
            } else {
                SymExpr::Const {
                    val: 0,
                    size: extra_bits,
                }
            };
            SymExpr::Concat(Box::new(high), Box::new(v))
        }
    }
}

/// Generates one symbolic-lowering module for a `Stmt`/`Expr`/`LValue`/
/// `BinaryOp`/`UnaryOp`/`Binding`/`Function` family, mirroring [`crate::eval`]'s
/// `define_interp!` for the same reason: PreHIR-side and HIR-side lowering
/// logic generated from one macro body can't silently drift.
macro_rules! define_lower_sym {
    (
        $modname:ident, $ir_crate:path,
        $Stmt:ident, $Expr:ident, $LValue:ident, $BinaryOp:ident, $UnaryOp:ident,
        $Binding:ident, $Function:ident
    ) => {
        pub mod $modname {
            use std::collections::HashSet;

            use $ir_crate::{$BinaryOp, $Binding, $Expr, $LValue, $Stmt, $UnaryOp};
            use fission_midend_core::ir::NirType;
            use fission_solver::ast::{Sort, SymExpr};

            use std::rc::Rc;

            use super::{
                LabelVisitKey, Leaf, LeafKind, LowerSymError, LoweredFunctionPaths, MemoryRead,
                PATH_EXPLORE_BUDGET, SharedMemory, SymEnv, SymbolicExitKind, SymbolicPathLeaf,
                CallValues, SymbolicCall, ExprEffects, and, checked_scalar_type,
                checked_scalar_width, is_plain_identifier, resize, sym_const,
            };
            use crate::scalar_semantics::{Intrinsic, ShiftKind, shift_sym};
            use super::super::eval::is_signed;

            type LowerResult<T> = std::result::Result<T, LowerSymError>;

            /// Whether `body` contains a loop -- checked before attempting
            /// symbolic lowering at all (see [`crate::report::
            /// UnsupportedReason::ContainsLoop`]).
            pub fn contains_loop(stmts: &[$Stmt]) -> bool {
                stmts.iter().any(stmt_contains_loop)
            }

            fn stmt_contains_loop(stmt: &$Stmt) -> bool {
                match stmt {
                    $Stmt::While { .. } | $Stmt::DoWhile { .. } | $Stmt::For { .. } => true,
                    $Stmt::Block(b) => contains_loop(b),
                    $Stmt::If { then_body, else_body, .. } => {
                        contains_loop(then_body) || contains_loop(else_body)
                    }
                    $Stmt::Switch { cases, default, .. } => {
                        cases.iter().any(|c| contains_loop(&c.body)) || contains_loop(default)
                    }
                    _ => false,
                }
            }

            fn checked_ty(ty: &NirType, env: &SymEnv) -> LowerResult<(u32, bool)> {
                checked_scalar_type(ty, env.pointer_bits()).map_err(LowerSymError::UnsupportedType)
            }

            fn checked_width(ty: &NirType, env: &SymEnv) -> LowerResult<u32> {
                checked_scalar_width(ty, env.pointer_bits())
                    .map_err(LowerSymError::UnsupportedType)
            }

            /// The memory this side reads, or the refusal every read gets
            /// when none was given.
            fn memory<'e>(env: &'e SymEnv, what: &str) -> LowerResult<&'e SharedMemory> {
                env.memory.as_deref().ok_or_else(|| {
                    LowerSymError::UnsupportedConstruct(format!(
                        "lower_sym: {what} needs the memory model, which this check runs \
                         without (no pointer width given)"
                    ))
                })
            }

            /// The unsigned pointer-width integer an address is computed in,
            /// the type the concrete tier gives `PtrOffset`.
            fn address_ty(memory: &SharedMemory) -> NirType {
                NirType::Int { bits: memory.pointer_bits(), signed: false }
            }

            /// Lower `expr` as an address: a value exactly as wide as a
            /// pointer. A narrower or wider one is refused rather than
            /// extended, since which extension the machine does is not
            /// written in the IR.
            fn eval_address(
                expr: &$Expr,
                env: &SymEnv,
                guard: &SymExpr,
                memory: &SharedMemory,
            ) -> LowerResult<SymExpr> {
                let (v, _) = eval_typed(expr, env, guard)?;
                let bits = bit_width(&v)?;
                if bits != memory.pointer_bits() {
                    return Err(LowerSymError::UnsupportedConstruct(format!(
                        "lower_sym: {bits}-bit value used as a {}-bit address -- refused",
                        memory.pointer_bits()
                    )));
                }
                Ok(v)
            }

            /// `address + offset` at pointer width, wrapping as the machine does.
            fn offset_address(address: SymExpr, offset: i64, memory: &SharedMemory) -> SymExpr {
                let bits = memory.pointer_bits();
                let mask = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
                SymExpr::new_add(address, SymExpr::Const { val: (offset as u64) & mask, size: bits })
            }

            /// Read `ty` at `address` under `guard`, and record the read.
            fn read(
                ty: &NirType,
                address: SymExpr,
                env: &SymEnv,
                guard: &SymExpr,
                memory: &SharedMemory,
            ) -> LowerResult<SymExpr> {
                let bits = checked_width(ty, env)?;
                let mut effects = env.effects.get();
                if effects.calls > 0 {
                    return Err(LowerSymError::UnsupportedConstruct(
                        "lower_sym: a memory read and a call in one expression, the read outside \
                         the call's arguments -- C leaves their order unspecified"
                            .to_string(),
                    ));
                }
                effects.reads += 1;
                env.effects.set(effects);
                let epoch = env.epoch();
                env.reads.borrow_mut().push(MemoryRead {
                    guard: guard.clone(),
                    address: address.clone(),
                    bits,
                    epoch,
                });
                Ok(SymExpr::ArraySelect {
                    array: Box::new(memory.array(epoch, bits)),
                    index: Box::new(address),
                })
            }

            fn infer_ty(expr: &$Expr, env: &SymEnv) -> LowerResult<NirType> {
                match expr {
                    $Expr::Var(name) => {
                        let e = env.values.get(name).ok_or_else(|| {
                            LowerSymError::UnsupportedConstruct(format!(
                                "lower_sym: read of undeclared variable '{name}'"
                            ))
                        })?;
                        match env.types.get(name) {
                            Some(ty) => Ok(ty.clone()),
                            None => Ok(int_ty_of_size(bit_width(e)?)),
                        }
                    }
                    $Expr::Const(_, ty)
                    | $Expr::Cast { ty, .. }
                    | $Expr::Unary { ty, .. }
                    | $Expr::Binary { ty, .. }
                    | $Expr::Select { ty, .. }
                    | $Expr::Load { ty, .. }
                    | $Expr::FieldAccess { ty, .. } => Ok(ty.clone()),
                    // `p[i]` is the element, as the printer writes it.
                    $Expr::Index { elem_ty, .. } => Ok(elem_ty.clone()),
                    $Expr::Call { target, .. } if target.starts_with("__fission_") => {
                        Err(pseudo_call(target))
                    }
                    $Expr::Call { ty, .. } => Ok(ty.clone()),
                    // An address is an address, whatever it points at -- the
                    // concrete tier's type for it.
                    $Expr::PtrOffset { .. } => Ok(address_ty(memory(env, "PtrOffset")?)),
                    other => Err(LowerSymError::UnsupportedConstruct(format!(
                        "lower_sym: cannot infer type of unsupported expr {other:?}"
                    ))),
                }
            }

            fn bit_width(e: &SymExpr) -> LowerResult<u32> {
                match e.get_sort() {
                    Sort::BitVector(bits) => Ok(bits),
                    other => Err(LowerSymError::UnsupportedType(match other {
                        Sort::Float { .. } => "symbolic tier does not model floating-point types",
                        _ => "symbolic tier requires bitvector sorts only",
                    })),
                }
            }

            /// Fallback unsigned integer type used only when a variable has a
            /// value in `SymEnv` without a separate declared `NirType`.
            fn int_ty_of_size(bits: u32) -> NirType {
                NirType::Int { bits, signed: false }
            }

            /// Convert a `from_ty` value to `to_ty` under the shared contract
            /// (`crate::scalar_semantics`): truncate when narrowing, extend by
            /// the *source* signedness when widening. A narrowing conversion
            /// of a multi-bit value into `Bool` is refused: p-code truncates,
            /// the C the printer writes (`(bool)x`) tests `x != 0`, and a
            /// proof under either reading would certify the other wrongly.
            fn convert(
                v: SymExpr,
                from_ty: &NirType,
                to_ty: &NirType,
                env: &SymEnv,
            ) -> LowerResult<SymExpr> {
                let (from_bits, from_signed) = checked_ty(from_ty, env)?;
                convert_bits(v, from_bits, from_signed, to_ty, env)
            }

            fn convert_bits(
                v: SymExpr,
                from_bits: u32,
                from_signed: bool,
                to_ty: &NirType,
                env: &SymEnv,
            ) -> LowerResult<SymExpr> {
                let to_bits = checked_width(to_ty, env)?;
                let actual = bit_width(&v)?;
                if actual != from_bits {
                    return Err(LowerSymError::UnsupportedConstruct(format!(
                        "lower_sym: {actual}-bit value converted as a {from_bits}-bit one -- \
                         refusing an inconsistent lowering"
                    )));
                }
                if matches!(to_ty, NirType::Bool) && from_bits > 1 {
                    return Err(LowerSymError::UnsupportedConstruct(format!(
                        "lower_sym: narrowing conversion of a {from_bits}-bit value into Bool is \
                         ambiguous (p-code truncation vs C `!= 0`) -- refused at the symbolic tier"
                    )));
                }
                Ok(resize(v, from_bits, to_bits, from_signed))
            }

            /// `v != 0` at `v`'s own width, as one bit.
            fn truth(v: SymExpr) -> LowerResult<SymExpr> {
                let bits = bit_width(&v)?;
                Ok(SymExpr::new_neq(v, SymExpr::Const { val: 0, size: bits }))
            }

            /// Lower `expr` and return it with its declared type, checking
            /// the invariant every conversion relies on: the lowered value is
            /// exactly as wide as the declared type says.
            ///
            /// `guard` holds on exactly the inputs where the concrete tier
            /// evaluates `expr`: the path condition, narrowed by every `?:`
            /// arm and `&&`/`||` right operand on the way down. A memory read
            /// is recorded under it, so it must never be weaker than that --
            /// a weaker PreHIR guard would claim reads PreHIR does not make.
            fn eval_typed(
                expr: &$Expr,
                env: &SymEnv,
                guard: &SymExpr,
            ) -> LowerResult<(SymExpr, NirType)> {
                let ty = infer_ty(expr, env)?;
                let bits = checked_width(&ty, env)?;
                let v = eval_untyped(expr, env, guard)?;
                let got = bit_width(&v)?;
                if got != bits {
                    return Err(LowerSymError::UnsupportedConstruct(format!(
                        "lower_sym: lowered a {got}-bit value for a {bits}-bit declared type -- \
                         refusing an inconsistent lowering"
                    )));
                }
                Ok((v, ty))
            }

            fn eval_untyped(expr: &$Expr, env: &SymEnv, guard: &SymExpr) -> LowerResult<SymExpr> {
                match expr {
                    $Expr::Var(name) => {
                        if let Some(declared_ty) = env.types.get(name) {
                            let _ = checked_ty(declared_ty, env)?;
                        }
                        env.values.get(name).cloned().ok_or_else(|| {
                            LowerSymError::UnsupportedConstruct(format!(
                                "lower_sym: read of undeclared variable '{name}'"
                            ))
                        })
                    }
                    $Expr::Const(v, ty) => sym_const(*v, ty, env.pointer_bits()),
                    $Expr::Cast { ty, expr } => {
                        let (inner, from_ty) = eval_typed(expr, env, guard)?;
                        convert(inner, &from_ty, ty, env)
                    }
                    $Expr::Unary { op, expr, ty } => {
                        let bits = checked_width(ty, env)?;
                        let (v, v_ty) = eval_typed(expr, env, guard)?;
                        Ok(match op {
                            $UnaryOp::Neg => SymExpr::new_sub(
                                SymExpr::Const { val: 0, size: bits },
                                convert(v, &v_ty, ty, env)?,
                            ),
                            $UnaryOp::Not => {
                                let is_zero = SymExpr::new_not(truth(v)?);
                                resize(is_zero, 1, bits, false)
                            }
                            $UnaryOp::BitNot => SymExpr::new_not(convert(v, &v_ty, ty, env)?),
                        })
                    }
                    $Expr::Binary { op, lhs, rhs, ty } => eval_binary(op, lhs, rhs, ty, env, guard),
                    $Expr::Select { cond, then_expr, else_expr, ty } => {
                        let _ = checked_width(ty, env)?;
                        let (c, _) = eval_typed(cond, env, guard)?;
                        let taken = truth(c)?;
                        let then_guard = and(guard.clone(), taken.clone());
                        let else_guard = and(guard.clone(), SymExpr::new_not(taken.clone()));
                        let (t, t_ty) =
                            env.conditionally(|| eval_typed(then_expr, env, &then_guard))?;
                        let (f, f_ty) =
                            env.conditionally(|| eval_typed(else_expr, env, &else_guard))?;
                        Ok(SymExpr::Ite {
                            cond: Box::new(taken),
                            t: Box::new(convert(t, &t_ty, ty, env)?),
                            f: Box::new(convert(f, &f_ty, ty, env)?),
                        })
                    }
                    // Memory, read-only (see `SharedMemory`): the same
                    // addresses the concrete tier computes, at pointer width.
                    $Expr::Load { ptr, ty } => {
                        let memory = memory(env, "Load")?;
                        let address = eval_address(ptr, env, guard, memory)?;
                        read(ty, address, env, guard, memory)
                    }
                    $Expr::PtrOffset { base, offset } => {
                        let memory = memory(env, "PtrOffset")?;
                        let address = eval_address(base, env, guard, memory)?;
                        Ok(offset_address(address, *offset, memory))
                    }
                    $Expr::Index { base, index, elem_ty } => {
                        let memory = memory(env, "Index")?;
                        let address = eval_address(base, env, guard, memory)?;
                        // The index is extended by its own signedness, as the
                        // concrete tier's normalized value is (`convert`
                        // extends by the source type), and scaled by the
                        // element's size in bytes.
                        let (i, i_ty) = eval_typed(index, env, guard)?;
                        let i = convert(i, &i_ty, &address_ty(memory), env)?;
                        let stride = u64::from(checked_width(elem_ty, env)?.div_ceil(8).clamp(1, 8));
                        let scaled = SymExpr::Mul(
                            Box::new(i),
                            Box::new(SymExpr::Const { val: stride, size: memory.pointer_bits() }),
                        );
                        read(elem_ty, SymExpr::new_add(address, scaled), env, guard, memory)
                    }
                    $Expr::FieldAccess { base, offset, ty, .. } => {
                        let memory = memory(env, "FieldAccess")?;
                        // A member of a struct *value* has no address to read.
                        if !matches!(infer_ty(base, env)?, NirType::Ptr(_)) {
                            return Err(LowerSymError::UnsupportedConstruct(
                                "lower_sym: member access on a non-pointer base (a struct value)"
                                    .to_string(),
                            ));
                        }
                        let address = eval_address(base, env, guard, memory)?;
                        let address = offset_address(address, *offset as i64, memory);
                        read(ty, address, env, guard, memory)
                    }
                    $Expr::Call { target, args, ty, .. } => match Intrinsic::from_target(target) {
                        Some(op) => eval_intrinsic(op, target, args, ty, env, guard),
                        None => {
                            let ret = eval_call(target, args, env, guard)?;
                            let bits = checked_width(ty, env)?;
                            // The bits of the return register the callee's
                            // declared type takes (a `Bool` its low bit).
                            Ok(resize(ret, 64, bits, false))
                        }
                    },
                    other => Err(LowerSymError::UnsupportedConstruct(format!(
                        "lower_sym: unsupported expr {other:?} -- no store/call/div/mod model at \
                         the symbolic tier, see module docs"
                    ))),
                }
            }

            /// The refusal of a `__fission_*` pseudo-call: an indirect
            /// transfer the lifter left unresolved, not a call to model.
            fn pseudo_call(target: &str) -> LowerSymError {
                LowerSymError::UnsupportedConstruct(format!(
                    "lower_sym: pseudo-call '{target}' (an unresolved transfer) -- refused"
                ))
            }

            /// A call to a function the tier does not model: its arguments
            /// are lowered, the call is recorded on the path, and its value
            /// is the path's next shared return variable
            /// ([`CallValues`]), 64 bits wide.
            fn eval_call(
                target: &str,
                args: &[$Expr],
                env: &SymEnv,
                guard: &SymExpr,
            ) -> LowerResult<SymExpr> {
                let refuse = |why: String| Err(LowerSymError::UnsupportedConstruct(why));
                if target.starts_with("__fission_") {
                    return Err(pseudo_call(target));
                }
                // The verifier compares targets as strings, so a target is
                // trusted only when its string names the callee: a function
                // by name. A rendered expression (`((code *)p)`) or the name
                // of a parameter or local is a function pointer whose value
                // the string does not carry -- `fp = a; fp(b)` and
                // `fp = b; fp(b)` would print the same target.
                if !is_plain_identifier(target) {
                    return refuse(format!(
                        "lower_sym: call through '{target}' -- not a function name, so the \
                         callee is not modelled"
                    ));
                }
                if env.types.contains_key(target) || env.values.contains_key(target) {
                    return refuse(format!(
                        "lower_sym: call through '{target}', a parameter or local -- a function \
                         pointer's value is not modelled"
                    ));
                }
                if env.conditional.get() > 0 {
                    return refuse(format!(
                        "lower_sym: call to '{target}' under a `?:` arm or the right operand of \
                         `&&`/`||` -- a conditional call is not modelled"
                    ));
                }
                let effects = env.effects.get();
                if effects.calls > 0 || effects.reads > 0 {
                    return refuse(format!(
                        "lower_sym: call to '{target}' after another call or a memory read in \
                         the same expression -- C leaves their order unspecified"
                    ));
                }
                let mut values = Vec::with_capacity(args.len());
                for arg in args {
                    values.push(eval_typed(arg, env, guard)?.0);
                }
                let index = env.epoch();
                env.calls.borrow_mut().push(SymbolicCall {
                    target: target.to_string(),
                    args: values,
                });
                let mut effects = env.effects.get();
                effects.calls += 1;
                env.effects.set(effects);
                Ok(env.call_values.get(index))
            }

            /// A statement-level expression: what it reads and calls is
            /// ordered only against what it reads and calls itself.
            fn eval_root(
                expr: &$Expr,
                env: &SymEnv,
                guard: &SymExpr,
            ) -> LowerResult<(SymExpr, NirType)> {
                env.effects.set(ExprEffects::default());
                eval_typed(expr, env, guard)
            }

            /// A pure flag intrinsic, by the shared contract
            /// ([`crate::scalar_semantics::Intrinsic`]): both operands at the
            /// first one's width, the result converted to the call's type.
            fn eval_intrinsic(
                op: Intrinsic,
                target: &str,
                args: &[$Expr],
                ty: &NirType,
                env: &SymEnv,
                guard: &SymExpr,
            ) -> LowerResult<SymExpr> {
                if args.len() != op.arity() {
                    return Err(LowerSymError::UnsupportedConstruct(format!(
                        "lower_sym: {target} takes {} operand(s), given {}",
                        op.arity(),
                        args.len()
                    )));
                }
                let (l, l_ty) = eval_typed(&args[0], env, guard)?;
                let bits = checked_width(&l_ty, env)?;
                let r = match args.get(1) {
                    Some(arg) => {
                        let (r, r_ty) = eval_typed(arg, env, guard)?;
                        convert(r, &r_ty, &l_ty, env)?
                    }
                    None => SymExpr::Const { val: 0, size: bits },
                };
                let result_bits = checked_width(ty, env)?;
                let out = op.apply_sym(l, r, bits, result_bits);
                let out_bits = bit_width(&out)?;
                convert_bits(out, out_bits, false, ty, env)
            }

            /// Whether `p + 1` with this operand as `p` moves more than one
            /// byte in the printed C: whether the C print reads `expr` as a
            /// pointer whose element is not exactly one byte (or of unknown
            /// size). The printed C is the meaning of the tree, and it
            /// scales `p + n` by the element size; this tier adds bytes, so
            /// such an addition is refused instead of read as a byte step.
            ///
            /// The operand typing is the printer's (`render/lang/types.rs`),
            /// not this module's `infer_ty`: there a `+`/`-` with a pointer
            /// operand is a pointer whatever its annotation, and a select is
            /// a pointer when either arm is. Every other operator turns a
            /// pointer into an integer.
            fn steps_by_more_than_a_byte(expr: &$Expr, env: &SymEnv) -> bool {
                fn element_is_not_a_byte(ty: &NirType) -> Option<bool> {
                    match ty {
                        NirType::Ptr(element) => Some(!matches!(
                            element.as_ref(),
                            NirType::Unknown | NirType::Int { bits: 8, .. }
                        )),
                        _ => None,
                    }
                }
                fn pointer(expr: &$Expr, env: &SymEnv, depth: usize) -> Option<bool> {
                    // Too deep to type is treated as a wide pointer: refused.
                    if depth > 256 {
                        return Some(true);
                    }
                    let inner = |e: &$Expr| pointer(e, env, depth + 1);
                    match expr {
                        // A string literal the global recovery spelled as a name.
                        $Expr::Var(name) if name.starts_with('"') => Some(false),
                        $Expr::Var(name) => env.types.get(name).and_then(element_is_not_a_byte),
                        $Expr::Const(_, ty)
                        | $Expr::Cast { ty, .. }
                        | $Expr::Load { ty, .. }
                        | $Expr::FieldAccess { ty, .. } => element_is_not_a_byte(ty),
                        $Expr::Index { elem_ty, .. } => element_is_not_a_byte(elem_ty),
                        // A call is its return type, as the printer reads it.
                        $Expr::Call { ty, .. } => element_is_not_a_byte(ty),
                        $Expr::PtrOffset { .. } => Some(false),
                        $Expr::Binary { op: $BinaryOp::Add, lhs, rhs, .. } => {
                            inner(lhs).or_else(|| inner(rhs))
                        }
                        $Expr::Binary { op: $BinaryOp::Sub, lhs, .. } => inner(lhs),
                        $Expr::Binary { .. } | $Expr::Unary { .. } => None,
                        $Expr::Select { then_expr, else_expr, .. } => {
                            inner(then_expr).or_else(|| inner(else_expr))
                        }
                        // Anything else (an address of a local or global, a
                        // call, an aggregate) is not modelled here; take it
                        // as a wide pointer so an addition to it is refused.
                        _ => Some(true),
                    }
                }
                pointer(expr, env, 0).unwrap_or(false)
            }

            fn eval_binary(
                op: &$BinaryOp,
                lhs: &$Expr,
                rhs: &$Expr,
                ty: &NirType,
                env: &SymEnv,
                guard: &SymExpr,
            ) -> LowerResult<SymExpr> {
                if matches!(op, $BinaryOp::Add | $BinaryOp::Sub)
                    && (steps_by_more_than_a_byte(lhs, env)
                        || steps_by_more_than_a_byte(rhs, env))
                {
                    return Err(LowerSymError::UnsupportedConstruct(
                        "lower_sym: pointer arithmetic on a pointer whose element is not one \
                         byte -- the printed C scales the offset by the element size, and this \
                         tier adds bytes"
                            .to_string(),
                    ));
                }
                let result_bits = checked_width(ty, env)?;
                let (l, l_ty) = eval_typed(lhs, env, guard)?;
                // `&&`/`||` evaluate their right operand only when the left
                // one does not decide the result, as the concrete tier does.
                let rhs_guard = match op {
                    $BinaryOp::LogicalAnd => and(guard.clone(), truth(l.clone())?),
                    $BinaryOp::LogicalOr => {
                        and(guard.clone(), SymExpr::new_not(truth(l.clone())?))
                    }
                    _ => guard.clone(),
                };
                let (r, r_ty) = match op {
                    $BinaryOp::LogicalAnd | $BinaryOp::LogicalOr => {
                        env.conditionally(|| eval_typed(rhs, env, &rhs_guard))?
                    }
                    _ => eval_typed(rhs, env, &rhs_guard)?,
                };
                let (l_bits, l_signed) = checked_ty(&l_ty, env)?;
                let (r_bits, r_signed) = checked_ty(&r_ty, env)?;
                // Comparisons meet at the wider operand width, each operand
                // extended by its own signedness (never into `Bool`).
                let cmp_bits = l_bits.max(r_bits);
                let cmp = |v: SymExpr, signed: bool, bits: u32| {
                    convert_bits(v, bits, signed, &NirType::Int { bits: cmp_bits, signed }, env)
                };
                let flag = |b: SymExpr| resize(b, 1, result_bits, false);

                Ok(match op {
                    $BinaryOp::Add => {
                        SymExpr::new_add(convert(l, &l_ty, ty, env)?, convert(r, &r_ty, ty, env)?)
                    }
                    $BinaryOp::Sub => {
                        SymExpr::new_sub(convert(l, &l_ty, ty, env)?, convert(r, &r_ty, ty, env)?)
                    }
                    $BinaryOp::Mul => SymExpr::Mul(
                        Box::new(convert(l, &l_ty, ty, env)?),
                        Box::new(convert(r, &r_ty, ty, env)?),
                    ),
                    $BinaryOp::And => {
                        SymExpr::new_and(convert(l, &l_ty, ty, env)?, convert(r, &r_ty, ty, env)?)
                    }
                    $BinaryOp::Or => SymExpr::Or(
                        Box::new(convert(l, &l_ty, ty, env)?),
                        Box::new(convert(r, &r_ty, ty, env)?),
                    ),
                    $BinaryOp::Xor => {
                        SymExpr::new_xor(convert(l, &l_ty, ty, env)?, convert(r, &r_ty, ty, env)?)
                    }
                    // The shift contract (`crate::scalar_semantics`): shift at
                    // `W = max(operand, result)` with the operand brought to `W`
                    // as the operator says, the count read unsigned at its own
                    // width (never truncated), saturating at `W`; then narrow.
                    $BinaryOp::Shl | $BinaryOp::Shr | $BinaryOp::Sar => {
                        let width = l_bits.max(result_bits);
                        let (kind, extend_signed) = match op {
                            $BinaryOp::Shl => (ShiftKind::Left, l_signed),
                            $BinaryOp::Shr => (ShiftKind::LogicalRight, false),
                            _ => (ShiftKind::ArithmeticRight, true),
                        };
                        let operand = resize(l, l_bits, width, extend_signed);
                        let shifted = shift_sym(kind, operand, width, r, r_bits);
                        convert_bits(shifted, width, false, ty, env)?
                    }
                    $BinaryOp::LogicalAnd => flag(and(truth(l)?, truth(r)?)),
                    $BinaryOp::LogicalOr => flag(SymExpr::new_not(and(
                        SymExpr::new_not(truth(l)?),
                        SymExpr::new_not(truth(r)?),
                    ))),
                    $BinaryOp::Eq => flag(SymExpr::new_eq(
                        cmp(l, l_signed, l_bits)?,
                        cmp(r, r_signed, r_bits)?,
                    )),
                    $BinaryOp::Ne => flag(SymExpr::new_neq(
                        cmp(l, l_signed, l_bits)?,
                        cmp(r, r_signed, r_bits)?,
                    )),
                    $BinaryOp::Lt => flag(SymExpr::new_ult(
                        cmp(l, l_signed, l_bits)?,
                        cmp(r, r_signed, r_bits)?,
                    )),
                    $BinaryOp::Le => flag(SymExpr::Ule(
                        Box::new(cmp(l, l_signed, l_bits)?),
                        Box::new(cmp(r, r_signed, r_bits)?),
                    )),
                    $BinaryOp::Gt => flag(SymExpr::new_ult(
                        cmp(r, r_signed, r_bits)?,
                        cmp(l, l_signed, l_bits)?,
                    )),
                    $BinaryOp::Ge => flag(SymExpr::Ule(
                        Box::new(cmp(r, r_signed, r_bits)?),
                        Box::new(cmp(l, l_signed, l_bits)?),
                    )),
                    $BinaryOp::SLt => flag(SymExpr::new_slt(
                        cmp(l, l_signed, l_bits)?,
                        cmp(r, r_signed, r_bits)?,
                    )),
                    $BinaryOp::SLe => flag(SymExpr::new_sle(
                        cmp(l, l_signed, l_bits)?,
                        cmp(r, r_signed, r_bits)?,
                    )),
                    $BinaryOp::SGt => flag(SymExpr::new_sgt(
                        cmp(l, l_signed, l_bits)?,
                        cmp(r, r_signed, r_bits)?,
                    )),
                    $BinaryOp::SGe => flag(SymExpr::new_not(SymExpr::new_slt(
                        cmp(l, l_signed, l_bits)?,
                        cmp(r, r_signed, r_bits)?,
                    ))),
                    $BinaryOp::Div | $BinaryOp::Mod => {
                        return Err(LowerSymError::UnsupportedConstruct(
                            "lower_sym: Div/Mod not supported at the symbolic tier -- the \
                             concrete tier traps on a zero divisor and the solver's division is \
                             total, see crate::scalar_semantics"
                                .to_string(),
                        ));
                    }
                })
            }

            fn find_label(stmts: &[$Stmt], label: &str) -> Option<usize> {
                stmts.iter().position(|s| matches!(s, $Stmt::Label(l) if l == label))
            }

            /// # Partition invariant
            ///
            /// The leaves returned for one call partition the inputs that reach
            /// it: each `If` forks into `path_cond && c` and `path_cond && !c`
            /// (exact complements), and `Goto`/`Block`/`Label` pass `path_cond`
            /// through unchanged. The symbolic verifier relies on this to take
            /// path coverage and exclusivity as discharged by construction
            /// (`ObligationStatus::DischargedByConstruction`). Any new construct
            /// that can end a path must either fork exhaustively and
            /// exclusively or be refused;
            /// `lowered_leaves_partition_the_input_domain` in
            /// `tests/symbolic_path_coverage.rs` checks the invariant.
            ///
            /// Explore every path through `stmts[start..]` under `path_cond`
            /// starting from `env`, returning one [`Leaf`] per way control
            /// can leave this call (a `Return`, a `Goto` this list's own
            /// scope can't resolve, a revisited-label `CyclicGoto`, or
            /// falling off the end).
            fn exec_from(
                stmts: &[$Stmt],
                start: usize,
                path_cond: SymExpr,
                env: SymEnv,
                mut visited_labels: Vec<LabelVisitKey>,
                budget: &mut usize,
            ) -> LowerResult<Vec<Leaf>> {
                *budget += 1;
                if *budget > PATH_EXPLORE_BUDGET {
                    return Err(LowerSymError::BudgetExceeded {
                        steps: *budget,
                        limit: PATH_EXPLORE_BUDGET,
                    });
                }
                let list_key = stmts.as_ptr() as usize;
                let mut idx = start;
                let mut env = env;
                loop {
                    if idx >= stmts.len() {
                        return Ok(vec![Leaf {
                            path_cond,
                            kind: LeafKind::Fallthrough(env, visited_labels),
                        }]);
                    }
                    match &stmts[idx] {
                        $Stmt::Label(label) => {
                            let key = (list_key, idx);
                            if visited_labels.contains(&key) {
                                return Ok(vec![Leaf {
                                    path_cond,
                                    kind: LeafKind::CyclicGoto(label.clone()),
                                }]);
                            }
                            visited_labels.push(key);
                            idx += 1;
                        }
                        $Stmt::Assign { lhs, rhs, .. } => {
                            let name = match lhs {
                                $LValue::Var(name) => name,
                                other => {
                                    return Err(LowerSymError::UnsupportedConstruct(format!(
                                        "lower_sym: unsupported assignment target {other:?} -- no \
                                         memory model at the symbolic tier"
                                    )));
                                }
                            };
                            let (v, rhs_ty) = eval_root(rhs, &env, &path_cond)?;
                            let target_ty = env
                                .types
                                .get(name)
                                .cloned()
                                .unwrap_or_else(|| rhs_ty.clone());
                            let resized = convert(v, &rhs_ty, &target_ty, &env)?;
                            env.types.insert(name.clone(), target_ty);
                            env.values.insert(name.clone(), resized);
                            idx += 1;
                        }
                        $Stmt::Return(expr, _) => {
                            let v = match expr {
                                Some(e) => Some(eval_root(e, &env, &path_cond)?.0),
                                None => None,
                            };
                            let calls = env.calls.take();
                            return Ok(vec![Leaf {
                                path_cond,
                                kind: LeafKind::Return(v, calls),
                            }]);
                        }
                        $Stmt::Goto(label) => {
                            return Ok(match find_label(stmts, label) {
                                Some(target) => {
                                    let key = (list_key, target);
                                    if visited_labels.contains(&key) {
                                        vec![Leaf {
                                            path_cond,
                                            kind: LeafKind::CyclicGoto(label.clone()),
                                        }]
                                    } else {
                                        visited_labels.push(key);
                                        exec_from(
                                            stmts,
                                            target + 1,
                                            path_cond,
                                            env,
                                            visited_labels,
                                            budget,
                                        )?
                                    }
                                }
                                None => vec![Leaf {
                                    path_cond,
                                    kind: LeafKind::UnresolvedGoto(
                                        label.clone(),
                                        env,
                                        visited_labels,
                                    ),
                                }],
                            });
                        }
                        $Stmt::If { cond, then_body, else_body, .. } => {
                            let (c, _) = eval_root(cond, &env, &path_cond)?;
                            let is_true = truth(c)?;
                            let is_false = SymExpr::new_not(is_true.clone());
                            let then_leaves = exec_from(
                                then_body,
                                0,
                                and(path_cond.clone(), is_true),
                                env.clone(),
                                visited_labels.clone(),
                                budget,
                            )?;
                            let else_leaves = exec_from(
                                else_body,
                                0,
                                and(path_cond.clone(), is_false),
                                env,
                                visited_labels,
                                budget,
                            )?;
                            let mut out = Vec::new();
                            for leaf in then_leaves.into_iter().chain(else_leaves) {
                                out.extend(continue_leaf(stmts, idx + 1, leaf, budget)?);
                            }
                            return Ok(out);
                        }
                        $Stmt::Block(inner) => {
                            let inner_leaves = exec_from(
                                inner,
                                0,
                                path_cond.clone(),
                                env,
                                visited_labels,
                                budget,
                            )?;
                            let mut out = Vec::new();
                            for leaf in inner_leaves {
                                out.extend(continue_leaf(stmts, idx + 1, leaf, budget)?);
                            }
                            return Ok(out);
                        }
                        $Stmt::Switch { .. } => {
                            return Err(LowerSymError::UnsupportedConstruct(
                                "lower_sym: Switch not supported at the symbolic tier".to_string(),
                            ));
                        }
                        $Stmt::While { .. } | $Stmt::DoWhile { .. } | $Stmt::For { .. } => {
                            return Err(LowerSymError::UnsupportedConstruct(
                                "lower_sym: loops not supported at the symbolic tier (see contains_loop)".to_string(),
                            ));
                        }
                        $Stmt::Break | $Stmt::Continue => {
                            return Err(LowerSymError::UnsupportedConstruct(
                                "lower_sym: break/continue not supported at the symbolic tier".to_string(),
                            ));
                        }
                        // A call for its effect: its value, of whatever type,
                        // is never looked at.
                        $Stmt::Expr($Expr::Call { target, args, .. }, _)
                            if Intrinsic::from_target(target).is_none() =>
                        {
                            env.effects.set(ExprEffects::default());
                            eval_call(target, args, &env, &path_cond)?;
                            idx += 1;
                        }
                        $Stmt::Expr(_, _) | $Stmt::VaStart { .. } => {
                            return Err(LowerSymError::UnsupportedConstruct(
                                "lower_sym: unsupported statement at the symbolic tier".to_string(),
                            ));
                        }
                    }
                }
            }

            /// Resolve one leaf from a nested (`If`/`Block`) scope against
            /// the *enclosing* `stmts` list: a `Return` or `CyclicGoto` is
            /// terminal as-is; a `Fallthrough`/unresolved `Goto` continues
            /// processing `stmts` from `resume_idx` (or from the found label)
            /// using that leaf's own environment, visited-label set, and
            /// accumulated path condition.
            fn continue_leaf(
                stmts: &[$Stmt],
                resume_idx: usize,
                leaf: Leaf,
                budget: &mut usize,
            ) -> LowerResult<Vec<Leaf>> {
                match leaf.kind {
                    LeafKind::Return(v, calls) => Ok(vec![Leaf {
                        path_cond: leaf.path_cond,
                        kind: LeafKind::Return(v, calls),
                    }]),
                    LeafKind::CyclicGoto(label) => Ok(vec![Leaf {
                        path_cond: leaf.path_cond,
                        kind: LeafKind::CyclicGoto(label),
                    }]),
                    LeafKind::Fallthrough(env, visited_labels) => {
                        exec_from(stmts, resume_idx, leaf.path_cond, env, visited_labels, budget)
                    }
                    LeafKind::UnresolvedGoto(label, env, mut visited_labels) => {
                        match find_label(stmts, &label) {
                            Some(target) => {
                                let key = (stmts.as_ptr() as usize, target);
                                if visited_labels.contains(&key) {
                                    Ok(vec![Leaf {
                                        path_cond: leaf.path_cond,
                                        kind: LeafKind::CyclicGoto(label),
                                    }])
                                } else {
                                    visited_labels.push(key);
                                    exec_from(
                                        stmts,
                                        target + 1,
                                        leaf.path_cond,
                                        env,
                                        visited_labels,
                                        budget,
                                    )
                                }
                            }
                            None => Ok(vec![Leaf {
                                path_cond: leaf.path_cond,
                                kind: LeafKind::UnresolvedGoto(label, env, visited_labels),
                            }]),
                        }
                    }
                }
            }

            pub(crate) fn lower_paths_checked(
                body: &[$Stmt],
                params: &[$Binding],
                locals: &[$Binding],
                param_vars: &[SymExpr],
            ) -> LowerResult<LoweredFunctionPaths> {
                let (paths, reads) = lower_paths_with_memory(
                    body,
                    params,
                    locals,
                    param_vars,
                    None,
                    Rc::default(),
                )?;
                debug_assert!(reads.is_empty(), "no memory, no reads");
                Ok(paths)
            }

            /// [`lower_paths_checked`] over `memory` and `call_values`, both
            /// shared with the other side, also returning every read this
            /// side makes. With no memory, pointers and memory are refused,
            /// exactly as `lower_paths_checked`.
            pub(crate) fn lower_paths_with_memory(
                body: &[$Stmt],
                params: &[$Binding],
                locals: &[$Binding],
                param_vars: &[SymExpr],
                memory: Option<Rc<SharedMemory>>,
                call_values: Rc<CallValues>,
            ) -> LowerResult<(LoweredFunctionPaths, Vec<MemoryRead>)> {
                if param_vars.len() != params.len() {
                    return Err(LowerSymError::InvalidBinding(format!(
                        "lower_sym: {} param vars given, function has {} params",
                        param_vars.len(),
                        params.len()
                    )));
                }
                let mut env = SymEnv { memory, call_values, ..SymEnv::default() };
                let mut param_names = HashSet::with_capacity(params.len());
                for (idx, (p, v)) in params.iter().zip(param_vars).enumerate() {
                    if p.name.is_empty() {
                        return Err(LowerSymError::InvalidBinding(format!(
                            "lower_sym: parameter at index {idx} has an empty name"
                        )));
                    }
                    if !param_names.insert(p.name.as_str()) {
                        return Err(LowerSymError::InvalidBinding(format!(
                            "lower_sym: duplicate parameter name '{}'",
                            p.name
                        )));
                    }
                    if p.initializer.is_some() {
                        return Err(LowerSymError::InvalidBinding(format!(
                            "lower_sym: parameter '{}' must not carry an initializer",
                            p.name
                        )));
                    }
                    let param_bits = checked_width(&p.ty, &env)?;
                    let var_bits = bit_width(v)?;
                    if !(1..=64).contains(&var_bits) {
                        return Err(LowerSymError::UnsupportedType(
                            "symbolic tier supports 1..=64-bit integers only",
                        ));
                    }
                    if var_bits < param_bits {
                        return Err(LowerSymError::InvalidBinding(format!(
                            "lower_sym: shared symbolic variable for '{}' is narrower ({var_bits}-bit) \
                             than declared parameter width ({param_bits}-bit)",
                            p.name
                        )));
                    }
                    let bound = resize(v.clone(), var_bits, param_bits, is_signed(&p.ty));
                    env.types.insert(p.name.clone(), p.ty.clone());
                    env.values.insert(p.name.clone(), bound);
                }

                let mut local_names = HashSet::with_capacity(locals.len());
                for (idx, l) in locals.iter().enumerate() {
                    if l.name.is_empty() {
                        return Err(LowerSymError::InvalidBinding(format!(
                            "lower_sym: local at index {idx} has an empty name"
                        )));
                    }
                    if param_names.contains(l.name.as_str()) {
                        return Err(LowerSymError::InvalidBinding(format!(
                            "lower_sym: local '{}' collides with parameter name",
                            l.name
                        )));
                    }
                    if !local_names.insert(l.name.as_str()) {
                        return Err(LowerSymError::InvalidBinding(format!(
                            "lower_sym: duplicate local name '{}'",
                            l.name
                        )));
                    }
                    env.types.insert(l.name.clone(), l.ty.clone());
                    if let Some(init) = &l.initializer {
                        let always = SymExpr::Const { val: 1, size: 1 };
                        let (v, init_ty) = eval_root(init, &env, &always)?;
                        let converted = convert(v, &init_ty, &l.ty, &env)?;
                        env.values.insert(l.name.clone(), converted);
                    }
                }

                let reads = Rc::clone(&env.reads);
                let mut budget = 0usize;
                let raw_leaves = exec_from(
                    body,
                    0,
                    SymExpr::Const { val: 1, size: 1 },
                    env,
                    Vec::new(),
                    &mut budget,
                )?;

                let mut leaves = Vec::with_capacity(raw_leaves.len());
                let mut return_bits = None;
                for leaf in raw_leaves {
                    let mut calls = Vec::new();
                    let exit = match leaf.kind {
                        LeafKind::Return(Some(v), made) => {
                            calls = made;
                            let width = bit_width(&v)?;
                            if let Some(expected) = return_bits {
                                if expected != width {
                                    return Err(LowerSymError::UnsupportedConstruct(format!(
                                        "lower_sym: return branches produce mismatched widths ({width}-bit vs {expected}-bit)"
                                    )));
                                }
                            } else {
                                return_bits = Some(width);
                            }
                            SymbolicExitKind::ReturnValue(v)
                        }
                        LeafKind::Return(None, made) => {
                            calls = made;
                            SymbolicExitKind::VoidReturn
                        }
                        LeafKind::Fallthrough(env, _) => {
                            calls = env.calls.take();
                            SymbolicExitKind::Fallthrough
                        }
                        LeafKind::UnresolvedGoto(label, env, _) => {
                            calls = env.calls.take();
                            SymbolicExitKind::UnresolvedGoto(label)
                        }
                        LeafKind::CyclicGoto(label) => SymbolicExitKind::CyclicGoto(label),
                    };
                    leaves.push(SymbolicPathLeaf {
                        path_cond: leaf.path_cond,
                        exit,
                        calls,
                    });
                }

                let paths = LoweredFunctionPaths {
                    leaves,
                    explored_steps: budget,
                    budget_limit: PATH_EXPLORE_BUDGET,
                    return_bits,
                };
                let reads = reads.take();
                Ok((paths, reads))
            }

            /// Public entrypoint exposing pre-ITE symbolic leaves (`path_cond`
            /// and exit kinds) for external callers and tests.
            pub fn lower_paths(
                body: &[$Stmt],
                params: &[$Binding],
                locals: &[$Binding],
                param_vars: &[SymExpr],
            ) -> anyhow::Result<LoweredFunctionPaths> {
                lower_paths_checked(body, params, locals, param_vars).map_err(anyhow::Error::new)
            }

            pub(crate) fn lower_checked(
                body: &[$Stmt],
                params: &[$Binding],
                locals: &[$Binding],
                param_vars: &[SymExpr],
            ) -> LowerResult<SymExpr> {
                let paths = lower_paths_checked(body, params, locals, param_vars)?;
                // A closed form has nowhere to carry the call sequence the
                // shared return variables depend on.
                if let Some(call) = paths.leaves.iter().find_map(|leaf| leaf.calls.first()) {
                    return Err(LowerSymError::UnsupportedConstruct(format!(
                        "lower_sym: call to '{}' -- a closed-form lowering cannot model calls",
                        call.target
                    )));
                }
                paths.fold_return_ite()
            }

            /// Lower `body` (with `params` bound to fresh shared `SymExpr::
            /// Var`s, one per parameter -- **not** minted here; the caller
            /// passes them in so PreHIR- and HIR-side lowering share the exact
            /// same `Var` per parameter index, which is what makes "same
            /// input" a meaningful assertion) to one closed-form `SymExpr`
            /// for the function's return value.
            pub fn lower(
                body: &[$Stmt],
                params: &[$Binding],
                locals: &[$Binding],
                param_vars: &[SymExpr],
            ) -> anyhow::Result<SymExpr> {
                lower_checked(body, params, locals, param_vars).map_err(anyhow::Error::new)
            }
        }
    };
}

define_lower_sym!(
    prehir,
    fission_midend_prehir,
    PreHirStmt,
    PreHirExpr,
    PreHirLValue,
    PreHirBinaryOp,
    PreHirUnaryOp,
    PreHirBinding,
    PreHirFunction
);
define_lower_sym!(
    hir,
    fission_midend_core::ir,
    HirStmt,
    HirExpr,
    HirLValue,
    HirBinaryOp,
    HirUnaryOp,
    NirBinding,
    HirFunction
);
