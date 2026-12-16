//! A tree-walking interpreter for `PreHirStmt`/`PreHirExpr` (from
//! `fission-midend-prehir`) and `HirStmt`/`HirExpr` (from `fission-midend-core`).
//!
//! This is the concrete-tier backend used by both [`crate::diff`] (PreHIR-vs-HIR
//! diffing, no ground truth) and [`crate::ground_truth`] (PreHIR/HIR-vs-real-
//! machine-code comparison). Two interpreters, [`prehir::interpret`] and
//! [`hir::interpret`], generated from one [`define_interp!`] macro
//! invocation each, so the interpretation *logic* can never silently drift
//! between the two even though `PreHirStmt`/`HirStmt` are genuinely separate
//! types (see `fission_midend_core::ir::hir`'s module doc). Divergence
//! between PreHIR and HIR results is exactly what this crate exists to check
//! for -- if this file's own two copies disagreed on what "the same"
//! p-code-derived logic means, that would corrupt the very comparison this
//! crate makes.
//!
//! # Scope (concrete tier)
//!
//! Supported: `Var`/`Const`/`Cast`/`Unary`/`Binary`/`Select` expressions,
//! memory (`Load`/`PtrOffset`/`Index`/`FieldAccess` through a pointer,
//! `AddressOfGlobal`, `AddressOfLocal`), calls through the world's stubs;
//! `Assign` (to a variable or through `Deref`/`Index`/`FieldAccess`),
//! `Block`, `Switch`, `If`, `While`, `DoWhile`, `For`, `Label`, `Goto`,
//! `Return`, `Break`, `Continue` statements.
//!
//! Memory is the world's: bytes the body stores, over the backing the caller
//! supplies (the program image and the run's initial state). A local whose
//! address the body takes lives there, at the address the world gives it,
//! and reading or assigning it by name reads or writes those bytes.
//!
//! Not supported -- `eval_expr`/`exec_stmt` return `Err` rather than
//! silently producing a wrong or default value: `AggregateCopy`, a member
//! access on a struct value, a call the world has no stub for, and the
//! address of a local the world did not place. A function that touches any
//! of these bails out of verification with a clear reason rather than being
//! silently skipped or falsely reported equivalent.
//!
//! `LogicalAnd`/`LogicalOr` short-circuit as in C: the right operand of
//! `flag && f()` must not run, or count as a call, when `flag` is zero.

use fission_midend_core::ir::NirType;
use std::collections::HashMap;

mod fp;

/// A single scalar value: the raw two's-complement bit pattern, meaningful
/// in its low declared-type-width bits -- every value entering or leaving
/// an interpreter's environment is normalized to its declared type
/// immediately, so callers never need to re-mask.
pub type Value = i64;

/// `ty`'s declared bit width, clamped to `[1, 64]` (this interpreter's
/// values are always plain `i64`s). Shared by both `prehir::`/`hir::` and by
/// [`crate::ground_truth`], which needs the same width to mask a real
/// emulator register value for a fair comparison against an interpreted
/// result.
#[inline(always)]
pub fn width_of(ty: &NirType) -> u32 {
    // An integer is nearly every type this evaluator asks about, and the
    // match below is a jump table: a branch the predictor cannot learn.
    if let NirType::Int { bits, .. } = ty {
        return *bits;
    }
    width_of_other(ty)
}

#[inline(never)]
fn width_of_other(ty: &NirType) -> u32 {
    match ty {
        NirType::Bool => 1,
        NirType::Int { bits, .. } | NirType::Float { bits } => *bits,
        NirType::Ptr(_) => 64,
        NirType::Vector(shape) => (shape.bytes() * 8) as u32,
        // Aggregate carrier values are not supported by this scalar tier.
        NirType::Aggregate { .. } | NirType::Unknown => 64,
    }
}

#[inline]
pub fn is_signed(ty: &NirType) -> bool {
    matches!(ty, NirType::Int { signed: true, .. })
}

/// The value the printer writes for an integer constant (`print_const`): the
/// negative reading for a signed type, or for the sign bit alone, and the
/// stored value otherwise.
fn printed_const(value: i64, ty: &NirType) -> i64 {
    let NirType::Int { bits, signed } = ty else {
        return value;
    };
    if !(1..=64).contains(bits) {
        return value;
    }
    let mask = u64::MAX >> (64 - bits);
    let raw = value as u64 & mask;
    let sign_bit = 1u64 << (bits - 1);
    let negative = (raw | !mask) as i64;
    if raw & sign_bit != 0 && negative < 0 && (*signed || raw == sign_bit) {
        negative
    } else {
        value
    }
}

/// The C type of an unsuffixed decimal literal: `int` when it fits, else a
/// signed 64-bit type. A constant's IR type is not what C sees.
fn printed_const_type(printed: i64) -> NirType {
    NirType::Int {
        bits: if printed.unsigned_abs() <= i32::MAX as u64 {
            32
        } else {
            64
        },
        signed: true,
    }
}

/// C integer promotions and usual arithmetic conversions for division and
/// remainder. Unknown, nonscalar and >64-bit operands cannot be vouched for
/// by this concrete interpreter.
fn divmod_operand_type(lhs: &NirType, rhs: &NirType) -> Option<(u32, bool)> {
    let promote = |ty: &NirType| match ty {
        NirType::Bool => Some((32, true)),
        NirType::Int { bits, .. } if matches!(bits, 8 | 16) => Some((32, true)),
        NirType::Int { bits, signed } if matches!(bits, 32 | 64) => Some((*bits, *signed)),
        _ => None,
    };
    let (a, sa) = promote(lhs)?;
    let (b, sb) = promote(rhs)?;
    let signed = if a > b {
        sa
    } else if b > a {
        sb
    } else {
        sa && sb
    };
    Some((a.max(b), signed))
}

/// Mask `raw` to `ty`'s declared width, sign-extending if `ty` is signed.
#[inline(always)]
pub fn normalize(raw: i64, ty: &NirType) -> i64 {
    // The integer case of `normalize_any`, without the jump table behind
    // `width_of_other`.
    if let NirType::Int { bits, signed } = *ty {
        let bits = bits.clamp(1, 64);
        if bits >= 64 {
            return raw;
        }
        let mask = crate::scalar_semantics::mask(bits) as i64;
        let v = raw & mask;
        return if signed && (v & (1i64 << (bits - 1))) != 0 {
            v | !mask
        } else {
            v
        };
    }
    normalize_any(raw, ty)
}

#[inline(never)]
fn normalize_any(raw: i64, ty: &NirType) -> i64 {
    let bits = width_of(ty).clamp(1, 64);
    if bits >= 64 {
        return raw;
    }
    // The mask is built unsigned: `(1i64 << 63) - 1` overflows, so every
    // 63-bit type panicked here in a debug build.
    let mask = crate::scalar_semantics::mask(bits) as i64;
    let v = raw & mask;
    if is_signed(ty) && (v & (1i64 << (bits - 1))) != 0 {
        v | !mask
    } else {
        v
    }
}

/// One call the interpreted body made: where it was printed from, what it
/// called, and the arguments as the body computed them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallEvent {
    /// The call instruction's address, when the printed call carries it.
    pub site: Option<u64>,
    pub target: String,
    pub args: Vec<Value>,
    /// Each argument's declared width in bits, for comparing it with a
    /// machine register that may carry garbage above it.
    pub arg_bits: Vec<u32>,
}

/// What the interpreted body can see outside its own variables.
///
/// Every field is something the emulator running the same function is told
/// as well; the two only agree because both were given the same world.
#[derive(Default)]
pub struct World<'a> {
    /// Guest address width, when grounded in a machine. None preserves the
    /// 64-bit default for standalone concrete interpretation.
    pub address_bits: Option<u32>,
    /// Guest byte order for multi-byte loads and stores (`false` = little-endian).
    pub big_endian: bool,
    /// Bytes placed in memory before the body runs (scratch buffers).
    pub image: &'a [(u64, u8)],
    /// Values for names the body reads and nothing declares (registers).
    pub bound: &'a [(String, Value)],
    /// Memory nobody wrote during this run: the program image as the
    /// machine holds it. Without it every global read is a refusal.
    pub backing: Option<&'a dyn Fn(u64) -> Option<u8>>,
    /// Names that are globals, and their addresses. A read of one is a load
    /// and an assignment to one is a store, as in the printed C.
    pub globals: Option<&'a HashMap<String, u64>>,
    /// The declared type of each global in `globals`: the width of its
    /// loads and stores, as the printed declaration says.
    pub global_types: Option<&'a HashMap<String, NirType>>,
    /// The value the `n`th call (counting from zero) returns. `None`
    /// refuses every call that is not a modeled intrinsic.
    pub call_return: Option<&'a dyn Fn(usize) -> u64>,
    /// The bytes the `n`th call writes, given its arguments: the same stub
    /// the machine side runs, so a value cached across a call is caught.
    pub call_writes: Option<&'a dyn Fn(usize, &[u64]) -> Vec<(u64, u8)>>,
    /// Call sites that do not return. A call made from one ends the run, as
    /// it ends the machine's.
    pub no_return_sites: Option<&'a std::collections::BTreeSet<u64>>,
    /// Where each local whose address the body takes lives. Such a local is
    /// memory, not a variable: `&x` passed to a call, or `*(&x + 4)`, reads
    /// the bytes `x` is stored in. A body that takes the address of a local
    /// missing here is refused.
    pub local_addresses: Option<&'a HashMap<String, u64>>,
    /// The function's own frame below its entry stack pointer. A read of a
    /// byte there that the body (or a call it made) did not write is an
    /// [`UndefinedRead`], as a read of a variable nothing assigned is.
    pub undefined_frame: Option<&'a std::ops::Range<u64>>,
}

/// The result of one interpreted run.
#[derive(Debug, Clone, Default)]
pub struct Run {
    pub ret: Option<Value>,
    /// The run ended at a call that does not return, the last of `calls`.
    pub ended_in_no_return: bool,
    pub calls: Vec<CallEvent>,
    /// Every byte the body stored to memory, with its final value.
    pub writes: std::collections::BTreeMap<u64, u8>,
    /// Distinct bytes read by the typed scalar interpreter (empty in legacy modes).
    pub reads: std::collections::BTreeSet<u64>,
}

/// Unwinds a run that reached a call which does not return.
#[derive(Debug)]
struct NoReturnStop;

impl std::fmt::Display for NoReturnStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("interp: reached a call that does not return")
    }
}

impl std::error::Error for NoReturnStop {}

/// A run that read something C leaves undefined: a variable before anything
/// assigned it, or a byte of the function's own frame below its entry stack
/// pointer that nothing in this run wrote. Not a refusal -- the caller weighs
/// it against whether the machine read undefined frame bytes too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndefinedRead {
    /// What was read, in words.
    pub what: String,
}

impl std::fmt::Display for UndefinedRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "interp: read of {}", self.what)
    }
}

impl std::error::Error for UndefinedRead {}

mod interpreter;
use interpreter::define_interp;

define_interp!(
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
define_interp!(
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

pub use hir::addressed_locals as hir_addressed_locals;
pub use hir::free_names as hir_free_names;
pub use hir::interpret as interpret_hir;
pub use hir::interpret_discarding_return as interpret_hir_discarding_return;
pub use hir::interpret_with_memory as interpret_hir_with_memory;
pub use hir::interpret_with_state as interpret_hir_with_state;
pub use hir::local_addresses_reach_frame as hir_local_addresses_reach_frame;
pub use hir::mentioned_names as hir_mentioned_names;
pub use hir::read_unassigned_locals as hir_read_unassigned_locals;
pub use hir::run as run_hir;
pub use prehir::addressed_locals as prehir_addressed_locals;
pub use prehir::free_names as prehir_free_names;
pub use prehir::interpret as interpret_prehir;
pub use prehir::interpret_discarding_return as interpret_prehir_discarding_return;
pub use prehir::interpret_with_memory as interpret_prehir_with_memory;
pub use prehir::interpret_with_state as interpret_prehir_with_state;
pub use prehir::local_addresses_reach_frame as prehir_local_addresses_reach_frame;
pub use prehir::read_unassigned_locals as prehir_read_unassigned_locals;
pub use prehir::run as run_prehir;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod world_tests;

#[cfg(test)]
mod free_names_tests;

#[cfg(test)]
mod typed_fp_tests;

#[cfg(test)]
mod vector_admission_tests;
