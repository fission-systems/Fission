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
//! - **`Div`/`Mod` only by a literal**: the concrete tier traps on a zero
//!   divisor while the solver's division is total, so a variable divisor
//!   would prove a function the concrete tier cannot run, and `MIN / -1`
//!   overflows. A literal divisor that is neither zero nor (signed) minus one
//!   can do neither, so the two tiers agree on every input; every other
//!   divisor stays refused until traps are modelled. The node must also mean
//!   what the printed C means (the operand width and signedness C's usual
//!   arithmetic conversions give, and each literal read as printed), as the
//!   concrete tier requires, and `division_by_a_literal_agrees_with_the_concrete_tier`
//!   holds the two tiers to each other.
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

mod lowering;
use lowering::define_lower_sym;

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
