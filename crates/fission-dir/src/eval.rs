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
pub fn width_of(ty: &NirType) -> u32 {
    match ty {
        NirType::Bool => 1,
        NirType::Int { bits, .. } | NirType::Float { bits } => *bits,
        NirType::Ptr(_) => 64,
        NirType::Vector(shape) => (shape.bytes() * 8) as u32,
        // Aggregate carrier values are not supported by this scalar tier.
        NirType::Aggregate { .. } | NirType::Unknown => 64,
    }
}

pub fn is_signed(ty: &NirType) -> bool {
    matches!(ty, NirType::Int { signed: true, .. })
}

/// Mask `raw` to `ty`'s declared width, sign-extending if `ty` is signed.
pub fn normalize(raw: i64, ty: &NirType) -> i64 {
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

/// Generates one interpreter module for a `Stmt`/`Expr`/`LValue`/`BinaryOp`/
/// `UnaryOp`/`Binding`/`Function` family (either all `Dir*`, imported from
/// `fission_midend_prehir`, or all `Hir*` plus the shared `NirBinding`,
/// imported from `fission_midend_core::ir`). See this file's module doc for
/// why this is a macro instantiated twice rather than one generic/
/// trait-based implementation or two independently hand-written copies.
macro_rules! define_interp {
    (
        $modname:ident, $ir_crate:path,
        $Stmt:ident, $Expr:ident, $LValue:ident, $BinaryOp:ident, $UnaryOp:ident,
        $Binding:ident, $Function:ident
    ) => {
        pub mod $modname {
            use anyhow::{Result, bail};
            use $ir_crate::{$BinaryOp, $Binding, $Expr, $Function, $LValue, $Stmt, $UnaryOp};
            use fission_midend_core::ir::NirType;
            use rustc_hash::FxHashMap as HashMap;
            use std::cell::RefCell;

            use super::{CallEvent, Run, Value, World};

            #[derive(Debug, Clone)]
            enum Flow<'s> {
                Normal,
                Break,
                Continue,
                Return(Option<Value>),
                /// The label, borrowed from the `goto` itself: a loop built
                /// from gotos jumps every iteration.
                Goto(&'s str),
            }

            /// An address's own type. Pointer arithmetic produces an address
            /// whatever it points at, so `infer_ty` needs one to hand back.
            const PTR_TY: NirType = NirType::Int {
                bits: 64,
                signed: false,
            };

            /// Sparse byte-addressable memory.
            ///
            /// Only bytes this body actually stored exist. A read that
            /// reaches an unwritten byte is an error, not a zero -- the same
            /// contract the variable environment keeps, and for the same
            /// reason: against a real emulator, an invented value is a
            /// confident wrong answer, and it can as easily make a wrong body
            /// agree as make a right one diverge.
            ///
            /// So this models memory a function *uses internally* -- stores to
            /// a stack slot or a buffer, then loads them back -- and still
            /// refuses globals and caller-owned pointers, whose contents this
            /// tier has no way to know.
            /// Bytes per page of the interpreter's memory.
            const PAGE: u64 = 4096;

            /// One page: the bytes, which of them hold a value, and which
            /// of those this run stored.
            struct Page {
                data: [u8; PAGE as usize],
                present: [u64; (PAGE / 64) as usize],
                written: [u64; (PAGE / 64) as usize],
            }

            impl Page {
                fn new() -> Box<Self> {
                    Box::new(Self {
                        data: [0; PAGE as usize],
                        present: [0; (PAGE / 64) as usize],
                        written: [0; (PAGE / 64) as usize],
                    })
                }

                fn bit(offset: u64) -> (usize, u64) {
                    ((offset / 64) as usize, 1u64 << (offset % 64))
                }
            }

            /// Sparse byte-addressable memory, in pages.
            ///
            /// Byte-keyed maps made memory the slowest thing in a batch:
            /// a scratch image is two thousand bytes placed for every
            /// sample, and every store hashed and inserted once per byte.
            #[derive(Default)]
            struct Memory<'w> {
                pages: HashMap<u64, Box<Page>>,
                /// What the machine holds where nothing here has been placed.
                backing: Option<&'w dyn Fn(u64) -> Option<u8>>,
                /// The function's own frame below its entry stack pointer: a
                /// byte there nothing here placed is undefined, not backed.
                undefined: Option<std::ops::Range<u64>>,
                reads: RefCell<Option<std::collections::BTreeSet<u64>>>,
            }

            impl Memory<'_> {
                fn byte(&self, at: u64) -> Option<u8> {
                    let page = self.pages.get(&(at / PAGE))?;
                    let offset = at % PAGE;
                    let (word, bit) = Page::bit(offset);
                    (page.present[word] & bit != 0).then(|| page.data[offset as usize])
                }

                fn put(&mut self, at: u64, value: u8, written: bool) {
                    let page = self.pages.entry(at / PAGE).or_insert_with(Page::new);
                    let offset = at % PAGE;
                    let (word, bit) = Page::bit(offset);
                    page.data[offset as usize] = value;
                    page.present[word] |= bit;
                    if written {
                        page.written[word] |= bit;
                    }
                }

                /// Whether `n` bytes from `addr` lie in one page, so the page
                /// can be looked up once for all of them.
                fn one_page(addr: u64, n: u32) -> bool {
                    addr % PAGE + u64::from(n) <= PAGE
                }

                /// Little-endian, matching every target in the corpus this
                /// verifies against.
                fn read(&self, addr: u64, bits: u32) -> Result<Value> {
                    let n = bytes_for(bits);
                    let end = addr.checked_add(u64::from(n)).ok_or_else(|| anyhow::anyhow!("interp: memory read wraps address space"))?;
                    // `None` when the access spans pages: each byte then
                    // finds its own.
                    let page = Self::one_page(addr, n).then(|| self.pages.get(&(addr / PAGE)));
                    let mut raw: u64 = 0;
                    for i in 0..n {
                        let at = addr.wrapping_add(i as u64);
                        let own = match page {
                            Some(page) => page.and_then(|page| {
                                let offset = at % PAGE;
                                let (word, bit) = Page::bit(offset);
                                (page.present[word] & bit != 0).then(|| page.data[offset as usize])
                            }),
                            None => self.byte(at),
                        };
                        let b = match own {
                            Some(b) => b,
                            None => {
                                if self.undefined.as_ref().is_some_and(|r| r.contains(&at)) {
                                    return Err(anyhow::Error::new(super::UndefinedRead {
                                        what: format!(
                                            "frame byte {at:#x}, which nothing in this run wrote"
                                        ),
                                    }));
                                }
                                self.backing.and_then(|read| read(at)).ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "interp: load from unmapped address {at:#x} -- neither \
                                         written by the body nor present in the program image"
                                    )
                                })?
                            }
                        };
                        raw |= (b as u64) << (8 * i);
                    }
                    if let Some(reads) = self.reads.borrow_mut().as_mut() {
                        reads.extend(addr..end);
                    }
                    Ok(raw as i64)
                }

                fn write(&mut self, addr: u64, bits: u32, value: Value) {
                    let n = bytes_for(bits);
                    if Self::one_page(addr, n) {
                        let page = self.pages.entry(addr / PAGE).or_insert_with(Page::new);
                        for i in 0..n {
                            let offset = addr % PAGE + u64::from(i);
                            let (word, bit) = Page::bit(offset);
                            page.data[offset as usize] = ((value as u64) >> (8 * i)) as u8;
                            page.present[word] |= bit;
                            page.written[word] |= bit;
                        }
                        return;
                    }
                    for i in 0..n {
                        let b = ((value as u64) >> (8 * i)) as u8;
                        self.put(addr.wrapping_add(i as u64), b, true);
                    }
                }

                /// Every byte this run stored, with its final value.
                fn stores(&self) -> std::collections::BTreeMap<u64, u8> {
                    let mut out = std::collections::BTreeMap::new();
                    for (number, page) in &self.pages {
                        for (word, bits) in page.written.iter().enumerate() {
                            let mut rest = *bits;
                            while rest != 0 {
                                let offset = word as u64 * 64 + u64::from(rest.trailing_zeros());
                                rest &= rest - 1;
                                out.insert(number * PAGE + offset, page.data[offset as usize]);
                            }
                        }
                    }
                    out
                }
            }

            /// Bytes a value of `bits` occupies, rounded up and capped at 8.
            fn bytes_for(bits: u32) -> u32 {
                bits.div_ceil(8).clamp(1, 8)
            }

            struct Env<'w> {
                values: HashMap<String, Value>,
                types: HashMap<String, NirType>,
                /// Behind a cell because a call, evaluated inside an
                /// expression, writes what its stub says it writes.
                mem: RefCell<Memory<'w>>,
                call_writes: Option<&'w dyn Fn(usize, &[u64]) -> Vec<(u64, u8)>>,
                globals: Option<&'w std::collections::HashMap<String, u64>>,
                global_types: Option<&'w std::collections::HashMap<String, NirType>>,
                call_return: Option<&'w dyn Fn(usize) -> u64>,
                no_return_sites: Option<&'w std::collections::BTreeSet<u64>>,
                local_addresses: Option<&'w std::collections::HashMap<String, u64>>,
                /// Calls made so far, in order. Behind a cell because
                /// evaluating an expression is otherwise read-only.
                calls: RefCell<Vec<CallEvent>>,
                /// The returned value is not part of what this run observes
                /// (the function is declared `void`): a `return e` whose `e`
                /// makes no call is not evaluated, and none yields a value.
                discard_return: bool,
                // Some only for the explicitly typed entry point. Legacy
                // integer concrete evaluation refuses floating expressions.
                typed_return: Option<NirType>,
                /// Statements left to execute before this call gives up.
                ///
                /// A decompiled body is not a program anyone has checked
                /// terminates, and grounding runs it on invented arguments: a
                /// list walk handed a buffer that is not a well-formed list
                /// never reaches its null. The emulator side already bounds
                /// itself (`STEP_BUDGET`); without the same bound here one
                /// sample of one function can hang the caller indefinitely,
                /// which is exactly what `advanced_patterns`' `list_sum` did.
                ///
                /// Running out is an error, not a verdict: the caller counts
                /// it as "this tier said nothing", never as agreement.
                fuel: u64,
            }

            /// Statements one grounding call may execute.
            ///
            /// Most bodies that ground here run in the low thousands, but one
            /// that scans a lazily materialized buffer for a terminator
            /// (`count_char` in the aarch64 csel fixture) runs far longer on
            /// some sampled inputs. A budget of 200k cost that fixture a run
            /// where PreHIR was skipped, so the bound keeps 2M: still
            /// exhausted in well under a second by a non-terminating body.
            const STEP_FUEL: u64 = 2_000_000;

            impl Env<'_> {
                /// The address of `name` when it is a global rather than a
                /// variable of this body.
                fn global(&self, name: &str) -> Option<u64> {
                    self.globals.and_then(|globals| globals.get(name).copied())
                }

                /// The address of `name` when it is a local living in memory.
                fn local_address(&self, name: &str) -> Option<u64> {
                    self.local_addresses
                        .and_then(|addresses| addresses.get(name).copied())
                }

                fn get(&self, name: &str) -> Result<Value> {
                    if let Some(addr) = self.local_address(name) {
                        let ty = self.ty(name)?;
                        return Ok(normalize(self.mem.borrow().read(addr, width_of(ty))?, ty));
                    }
                    if let Some(v) = self.values.get(name) {
                        return Ok(*v);
                    }
                    if let Some(addr) = self.global(name) {
                        // Its declaration's width: guessing eight bytes for a
                        // 32-bit global read its neighbour into the value.
                        let ty = self.ty(name)?;
                        return Ok(normalize(self.mem.borrow().read(addr, width_of(ty))?, ty));
                    }
                    Err(anyhow::Error::new(super::UndefinedRead {
                        what: format!("undeclared variable '{name}'"),
                    }))
                }

                fn ty(&self, name: &str) -> Result<&NirType> {
                    self.types
                        .get(name)
                        .or_else(|| self.global_types.and_then(|types| types.get(name)))
                        .ok_or_else(|| {
                            anyhow::anyhow!("interp: no declared type for variable '{name}'")
                        })
                }

                fn set(&mut self, name: &str, v: Value) {
                    if let Some(addr) = self.local_address(name) {
                        let bits = self.types.get(name).map_or(64, width_of);
                        self.mem.borrow_mut().write(addr, bits, v);
                        return;
                    }
                    // Overwrite in place: allocating the name again on every
                    // assignment to a variable that already has a value is
                    // pure overhead.
                    if let Some(slot) = self.values.get_mut(name) {
                        *slot = v;
                        return;
                    }
                    self.values.insert(name.to_string(), v);
                }
            }

            use super::{fp, is_signed, normalize, width_of};
            use fission_emulator::float_ops::FloatBinOp;
            use crate::scalar_semantics::{ShiftKind, shift, sign_extend};

            /// `raw`'s low `bits` bits, as an unsigned value -- used for
            /// unsigned comparisons/shifts/division, where a signed `i64`
            /// reinterpretation would be wrong (e.g. comparing a `u32`
            /// `0xFFFFFFFF` should read as 4294967295, not -1).
            fn unsigned_masked(raw: i64, bits: u32) -> u64 {
                if bits >= 64 {
                    raw as u64
                } else {
                    (raw as u64) & ((1u64 << bits) - 1)
                }
            }

            /// Infer the declared `NirType` of `expr` without evaluating it
            /// -- every supported expr variant carries its own result type
            /// explicitly (`Const(_, ty)`, `Cast{ty,..}`, `Unary{ty,..}`,
            /// `Binary{ty,..}`, `Select{ty,..}`) except `Var`, which is
            /// looked up in the environment's declared param/local types.
            fn infer_ty<'a>(expr: &'a $Expr, env: &'a Env) -> Result<&'a NirType> {
                match expr {
                    $Expr::Var(name) => env.ty(name),
                    $Expr::Const(_, ty)
                    | $Expr::Cast { ty, .. }
                    | $Expr::Unary { ty, .. }
                    | $Expr::Binary { ty, .. }
                    | $Expr::Select { ty, .. }
                    | $Expr::Load { ty, .. }
                    | $Expr::FieldAccess { ty, .. } => Ok(ty),
                    // An address is an address, whatever it points at.
                    $Expr::PtrOffset { .. } => Ok(&PTR_TY),
                    // `p[i]` is the element, as the printer writes it.
                    $Expr::Index { elem_ty, .. } => Ok(elem_ty),
                    $Expr::Call { ty, .. } => Ok(ty),
                    $Expr::AddressOfGlobal(_) | $Expr::AddressOfLocal(_) => Ok(&PTR_TY),
                    other => bail!("interp: cannot infer type of unsupported expr {other:?}"),
                }
            }

            /// The address and width a store targets, or `None` for a plain variable.
            fn eval_store_target<'a>(lhs: &'a $LValue, env: &mut Env) -> Result<Option<(u64, &'a NirType)>> {
                match lhs {
                    $LValue::Var(_) => Ok(None),
                    $LValue::Deref { ptr, ty } => {
                        let addr = eval_address(ptr, env)? as u64;
                        Ok(Some((addr, ty)))
                    }
                    $LValue::Index {
                        base,
                        index,
                        elem_ty,
                    } => {
                        let stride = bytes_for(width_of(elem_ty)) as i64;
                        let i = eval_address(index, env)?;
                        let base_addr = eval_address(base, env)?;
                        let addr = base_addr.wrapping_add(i.wrapping_mul(stride)) as u64;
                        Ok(Some((addr, elem_ty)))
                    }
                    $LValue::FieldAccess { base, offset, ty, .. } => {
                        let base_addr = eval_address(base, env)?;
                        let addr = base_addr.wrapping_add(*offset as i64) as u64;
                        Ok(Some((addr, ty)))
                    }
                }
            }

            fn ensure_float_enabled(ty: &NirType, env: &Env) -> Result<()> {
                anyhow::ensure!(!matches!(ty, NirType::Vector(_)), "interp: vector requires a lane-typed evaluator");
                if fp::is_float(ty) {
                    anyhow::ensure!(env.typed_return.is_some(), "interp: FP requires explicit typed evaluation");
                    fp::format(ty)?;
                } else if env.typed_return.is_some() {
                    anyhow::ensure!(
                        !matches!(ty, NirType::Aggregate { .. } | NirType::Int { bits: 0 | 65.., .. }),
                        "interp: typed scalar evaluator cannot represent {ty:?}"
                    );
                }
                Ok(())
            }

            fn eval_as(expr: &$Expr, to: &NirType, env: &Env) -> Result<Value> {
                ensure_float_enabled(to, env)?;
                let value = eval_expr(expr, env)?;
                match infer_ty(expr, env) {
                    Ok(from) => fp::convert(value, from, to),
                    Err(err) if fp::is_float(to) => Err(err),
                    Err(_) => Ok(normalize(value, to)),
                }
            }

            fn eval_truth(expr: &$Expr, env: &Env) -> Result<bool> {
                let value = eval_expr(expr, env)?;
                match infer_ty(expr, env) {
                    Ok(ty) => fp::truth(value, ty),
                    Err(_) => Ok(value != 0),
                }
            }

            fn eval_address(expr: &$Expr, env: &Env) -> Result<Value> {
                anyhow::ensure!(
                    !infer_ty(expr, env).is_ok_and(fp::is_float),
                    "interp: floating value used as an address or index"
                );
                eval_expr(expr, env)
            }

            fn eval_expr(expr: &$Expr, env: &Env) -> Result<Value> {
                if let Ok(ty) = infer_ty(expr, env) {
                    ensure_float_enabled(ty, env)?;
                }
                match expr {
                    $Expr::Var(name) => env.get(name),
                    $Expr::Const(v, ty) => Ok(normalize(*v, ty)),
                    $Expr::Cast { ty, expr } => eval_as(expr, ty, env),
                    $Expr::Unary { op, expr, ty } => {
                        let v = eval_expr(expr, env)?;
                        if let Ok(from) = infer_ty(expr, env) {
                            if fp::is_float(from) {
                                return match op {
                                    $UnaryOp::Neg => fp::negate(v, from, ty),
                                    $UnaryOp::Not => {
                                        anyhow::ensure!(!fp::is_float(ty), "interp: logical not has floating result");
                                        Ok(normalize(i64::from(!fp::truth(v, from)?), ty))
                                    },
                                    $UnaryOp::BitNot => bail!("interp: bitwise not on a float"),
                                };
                            }
                        }
                        anyhow::ensure!(!fp::is_float(ty), "interp: floating unary result without floating operand");
                        let raw = match op {
                            $UnaryOp::Neg => v.wrapping_neg(),
                            $UnaryOp::Not => {
                                if v == 0 {
                                    1
                                } else {
                                    0
                                }
                            }
                            $UnaryOp::BitNot => !v,
                        };
                        Ok(normalize(raw, ty))
                    }
                    $Expr::Binary { op, lhs, rhs, ty } => eval_binary(op, lhs, rhs, ty, env),
                    $Expr::Select {
                        cond,
                        then_expr,
                        else_expr,
                        ty,
                    } => {
                        if eval_truth(cond, env)? {
                            eval_as(then_expr, ty, env)
                        } else {
                            eval_as(else_expr, ty, env)
                        }
                    }
                    $Expr::Load { ptr, ty } => {
                        let addr = eval_address(ptr, env)? as u64;
                        Ok(normalize(env.mem.borrow().read(addr, width_of(ty))?, ty))
                    }
                    $Expr::PtrOffset { base, offset } => {
                        Ok((eval_address(base, env)?).wrapping_add(*offset))
                    }
                    // `p[i]` and `p->f` read memory: the printer writes them
                    // as C subscript and member access, and that is what the
                    // printed code computes. Taking them as the element's
                    // address made every field read return the pointer.
                    $Expr::Index {
                        base,
                        index,
                        elem_ty,
                    } => {
                        let stride = bytes_for(width_of(elem_ty)) as i64;
                        let i = eval_address(index, env)?;
                        let addr = (eval_address(base, env)?).wrapping_add(i.wrapping_mul(stride));
                        Ok(normalize(env.mem.borrow().read(addr as u64, width_of(elem_ty))?, elem_ty))
                    }
                    $Expr::FieldAccess {
                        base, offset, ty, ..
                    } => {
                        if !matches!(infer_ty(base, env)?, NirType::Ptr(_)) {
                            bail!("interp: member access on a non-pointer base (a struct value)");
                        }
                        let addr = (eval_address(base, env)?).wrapping_add(*offset as i64);
                        Ok(normalize(env.mem.borrow().read(addr as u64, width_of(ty))?, ty))
                    }
                    $Expr::AddressOfGlobal(name) => env.global(name).map(|a| a as i64).ok_or_else(|| {
                        anyhow::anyhow!("interp: no address for global '{name}'")
                    }),
                    $Expr::AddressOfLocal(name) => {
                        env.local_address(name).map(|a| a as i64).ok_or_else(|| {
                            anyhow::anyhow!("interp: no frame address for local '{name}'")
                        })
                    }
                    $Expr::Call {
                        origin,
                        target,
                        args,
                        ty,
                    } => {
                        anyhow::ensure!(
                            !fp::is_float(ty) && !args.iter().any(|arg| infer_ty(arg, env).is_ok_and(fp::is_float)),
                            "interp: typed FP calls require a typed call stub"
                        );
                        if is_modeled_intrinsic(target) {
                            return eval_builtin_call(target, args, ty, env);
                        }
                        let Some(call_return) = env.call_return else {
                            return eval_builtin_call(target, args, ty, env);
                        };
                        // A `__fission_*` name stands for something the
                        // decompiler could not express, not a call the
                        // machine makes.
                        if target.starts_with("__fission_") {
                            bail!("interp: pseudo-call '{target}' has no machine counterpart");
                        }
                        // No call instruction behind it (a user p-code op, an
                        // unmodeled intrinsic): the machine side never stops
                        // there, so stubbing it would only shift every later
                        // call's return value by one.
                        let Some(site) = origin.as_ref().map(|o| o.instruction_address) else {
                            bail!("interp: call to '{target}' has no machine call instruction");
                        };
                        let arg_bits = args
                            .iter()
                            .map(|arg| infer_ty(arg, env).map(width_of).unwrap_or(64))
                            .collect();
                        let args = args
                            .iter()
                            .map(|arg| eval_expr(arg, env))
                            .collect::<Result<Vec<_>>>()?;
                        let mut calls = env.calls.borrow_mut();
                        let n = calls.len();
                        if n >= crate::emu_driver::MAX_STUBBED_CALLS {
                            bail!("interp: more than {n} calls -- the same budget the machine side stops at");
                        }
                        calls.push(CallEvent {
                            site: Some(site),
                            target: target.clone(),
                            args,
                            arg_bits,
                        });
                        if env.no_return_sites.is_some_and(|sites| sites.contains(&site)) {
                            return Err(anyhow::Error::new(super::NoReturnStop));
                        }
                        if let Some(call_writes) = env.call_writes {
                            let raw: Vec<u64> = calls[n].args.iter().map(|a| *a as u64).collect();
                            let mut mem = env.mem.borrow_mut();
                            // The callee's bytes, not the function's stores.
                            for (addr, byte) in call_writes(n, &raw) {
                                mem.put(addr, byte, false);
                            }
                        }
                        Ok(normalize(call_return(n) as i64, ty))
                    }
                    other => bail!(
                        "interp: unsupported expr {other:?} -- no memory/call model at the \
                         concrete tier, see module docs"
                    ),
                }
            }

            /// x86-flag-recovery pseudo-calls (`fission_pcode`'s own
            /// `is_pure_intrinsic_call` list: `__carry`/`__scarry`/
            /// `__sborrow`/`__popcount`) are the *only* `Call` targets
            /// evaluated -- real x86 comparisons almost never survive as a
            /// plain binary-op comparison; they go through this
            /// flag-decomposition machinery instead (`of = __sborrow(a,b);
            /// ... if (zf || xVar) ...`), so without recognizing these
            /// specific four, this tier couldn't verify almost any real
            /// x86 function with a comparison in it. Any other `Call`
            /// target still bails -- a small, fixed, well-known whitelist
            /// of *pure* intrinsics, not general interprocedural support.
            fn is_modeled_intrinsic(target: &str) -> bool {
                crate::scalar_semantics::Intrinsic::from_target(target).is_some()
            }

            /// The pure flag intrinsics, by the shared contract
            /// ([`crate::scalar_semantics::Intrinsic`]): operands at the first
            /// operand's width.
            fn eval_builtin_call(
                target: &str,
                args: &[$Expr],
                ty: &NirType,
                env: &Env,
            ) -> Result<Value> {
                let Some(op) = crate::scalar_semantics::Intrinsic::from_target(target) else {
                    bail!(
                        "interp: unsupported call target '{target}' -- only the pure x86-flag \
                         intrinsics (__carry/__scarry/__sborrow/__popcount) are modeled, see \
                         module docs"
                    );
                };
                anyhow::ensure!(
                    args.len() == op.arity(),
                    "interp: {target} needs {} arg(s)",
                    op.arity()
                );
                let l = eval_expr(&args[0], env)?;
                let r = match args.get(1) {
                    Some(arg) => eval_expr(arg, env)?,
                    None => 0,
                };
                let bits = width_of(infer_ty(&args[0], env)?).clamp(1, 64);
                Ok(normalize(op.apply(l as u64, r as u64, bits) as i64, ty))
            }

            fn sign_extend_i128(raw: i64, bits: u32) -> i128 {
                if bits >= 64 {
                    raw as i128
                } else {
                    let masked = (raw as u64) & ((1u64 << bits) - 1);
                    if masked & (1u64 << (bits - 1)) != 0 {
                        (masked as i128) - (1i128 << bits)
                    } else {
                        masked as i128
                    }
                }
            }

            fn eval_binary(
                op: &$BinaryOp,
                lhs: &$Expr,
                rhs: &$Expr,
                ty: &NirType,
                env: &Env,
            ) -> Result<Value> {
                let l = eval_expr(lhs, env)?;
                // C's `&&` and `||` do not evaluate the right operand once
                // the left decides: it may be a call or a guarded load.
                if matches!(op, $BinaryOp::LogicalAnd | $BinaryOp::LogicalOr) {
                    let left = match infer_ty(lhs, env) {
                        Ok(ty) => fp::truth(l, ty)?,
                        Err(_) => l != 0,
                    };
                    let truth = match op {
                        $BinaryOp::LogicalAnd => left && eval_truth(rhs, env)?,
                        _ => left || eval_truth(rhs, env)?,
                    };
                    anyhow::ensure!(!fp::is_float(ty), "interp: logical operation has floating result");
                    return Ok(normalize(i64::from(truth), ty));
                }
                let r = eval_expr(rhs, env)?;
                let lty = infer_ty(lhs, env)?;
                let rty = infer_ty(rhs, env).ok();
                if fp::is_float(lty) || rty.is_some_and(fp::is_float) || fp::is_float(ty) {
                    let rty = infer_ty(rhs, env)?;
                    let (fop, reverse) = match op {
                        $BinaryOp::Add => (FloatBinOp::Add, false),
                        $BinaryOp::Sub => (FloatBinOp::Sub, false),
                        $BinaryOp::Mul => (FloatBinOp::Mul, false),
                        $BinaryOp::Div => (FloatBinOp::Div, false),
                        $BinaryOp::Eq => (FloatBinOp::Equal, false),
                        $BinaryOp::Ne => (FloatBinOp::NotEqual, false),
                        $BinaryOp::Lt | $BinaryOp::SLt => (FloatBinOp::Less, false),
                        $BinaryOp::Le | $BinaryOp::SLe => (FloatBinOp::LessEqual, false),
                        $BinaryOp::Gt | $BinaryOp::SGt => (FloatBinOp::Less, true),
                        $BinaryOp::Ge | $BinaryOp::SGe => (FloatBinOp::LessEqual, true),
                        _ => bail!("interp: unsupported floating binary operation {op:?}"),
                    };
                    return if reverse {
                        fp::binary(fop, r, rty, l, lty, ty)
                    } else {
                        fp::binary(fop, l, lty, r, rty, ty)
                    };
                }
                // Comparisons need the *operands'* width (to mask correctly
                // for unsigned comparisons); arithmetic/logical ops are
                // normalized to the *result* type `ty` after computing.
                let operand_bits = width_of(lty).clamp(1, 64);
                // Where the two operands meet: C converts both to the wider
                // type before comparing or dividing. Narrowing to the left
                // operand's width instead made `(int)x == 0xFFFFFFFFLL` true
                // at x == -1, a comparison C evaluates as false. Each value is
                // already held extended by its own type's signedness, so
                // masking at the wider width compares what C compares.
                //
                // Only division and comparisons read it. The right operand's
                // type is looked up for nothing else, and a failed lookup
                // only falls back to the left's width, so the other ops skip
                // the lookup without changing any result.
                let reads_common_bits = matches!(
                    op,
                    $BinaryOp::Div
                        | $BinaryOp::Mod
                        | $BinaryOp::Eq
                        | $BinaryOp::Ne
                        | $BinaryOp::Lt
                        | $BinaryOp::Le
                        | $BinaryOp::Gt
                        | $BinaryOp::Ge
                        | $BinaryOp::SLt
                        | $BinaryOp::SLe
                        | $BinaryOp::SGt
                        | $BinaryOp::SGe
                );
                let common_bits = if reads_common_bits {
                    infer_ty(rhs, env)
                        .ok()
                        .map(|ty| width_of(ty).clamp(1, 64))
                        .map_or(operand_bits, |rhs_bits| rhs_bits.max(operand_bits))
                } else {
                    operand_bits
                };

                let raw = match op {
                    $BinaryOp::Add => l.wrapping_add(r),
                    $BinaryOp::Sub => l.wrapping_sub(r),
                    $BinaryOp::Mul => l.wrapping_mul(r),
                    $BinaryOp::Div => {
                        // Zero at the operand width, not only as a whole
                        // value: `x % (uint)0x100000000` divides by zero.
                        if r == 0 || unsigned_masked(r, common_bits) == 0 {
                            bail!("interp: division by zero");
                        }
                        if is_signed(ty) {
                            (sign_extend_i128(l, common_bits)
                                / sign_extend_i128(r, common_bits)) as i64
                        } else {
                            (unsigned_masked(l, common_bits) / unsigned_masked(r, common_bits))
                                as i64
                        }
                    }
                    $BinaryOp::Mod => {
                        // Zero at the operand width, not only as a whole
                        // value: `x % (uint)0x100000000` divides by zero.
                        if r == 0 || unsigned_masked(r, common_bits) == 0 {
                            bail!("interp: modulo by zero");
                        }
                        if is_signed(ty) {
                            (sign_extend_i128(l, common_bits)
                                % sign_extend_i128(r, common_bits)) as i64
                        } else {
                            (unsigned_masked(l, common_bits) % unsigned_masked(r, common_bits))
                                as i64
                        }
                    }
                    $BinaryOp::LogicalAnd => bool_to_raw(l != 0 && r != 0),
                    $BinaryOp::LogicalOr => bool_to_raw(l != 0 || r != 0),
                    $BinaryOp::And => l & r,
                    $BinaryOp::Or => l | r,
                    $BinaryOp::Xor => l ^ r,
                    // The shift contract (`crate::scalar_semantics`): the count
                    // is the right operand's full unsigned value at its own
                    // width, the shift runs at the wider of operand and result
                    // and saturates at or past it. `count & 63` made 64-bit
                    // `1 << 64` equal 1 while the symbolic tier said 0.
                    $BinaryOp::Shl | $BinaryOp::Shr | $BinaryOp::Sar => {
                        let count_bits = width_of(infer_ty(rhs, env)?).clamp(1, 64);
                        let count = unsigned_masked(r, count_bits);
                        let width = operand_bits.max(width_of(ty).clamp(1, 64));
                        let (kind, operand) = match op {
                            // Held extended by the operand's own signedness,
                            // as every other arithmetic operand.
                            $BinaryOp::Shl => (ShiftKind::Left, l as u64),
                            $BinaryOp::Shr => {
                                (ShiftKind::LogicalRight, unsigned_masked(l, operand_bits))
                            }
                            // The sign of an operand is bit `operand_bits - 1`,
                            // not bit 63 of the stored `i64`: an unsigned-typed
                            // 32-bit value is held zero-extended, so
                            // `0x8000_0000` is +2^31 there and only negative
                            // once read at its own width.
                            _ => (
                                ShiftKind::ArithmeticRight,
                                sign_extend(l as u64, operand_bits),
                            ),
                        };
                        shift(kind, operand, width, count) as i64
                    }
                    $BinaryOp::Eq => bool_to_raw(
                        unsigned_masked(l, common_bits) == unsigned_masked(r, common_bits),
                    ),
                    $BinaryOp::Ne => bool_to_raw(
                        unsigned_masked(l, common_bits) != unsigned_masked(r, common_bits),
                    ),
                    $BinaryOp::Lt => bool_to_raw(
                        unsigned_masked(l, common_bits) < unsigned_masked(r, common_bits),
                    ),
                    $BinaryOp::Le => bool_to_raw(
                        unsigned_masked(l, common_bits) <= unsigned_masked(r, common_bits),
                    ),
                    $BinaryOp::Gt => bool_to_raw(
                        unsigned_masked(l, common_bits) > unsigned_masked(r, common_bits),
                    ),
                    $BinaryOp::Ge => bool_to_raw(
                        unsigned_masked(l, common_bits) >= unsigned_masked(r, common_bits),
                    ),
                    $BinaryOp::SLt => bool_to_raw(
                        sign_extend_i128(l, common_bits) < sign_extend_i128(r, common_bits),
                    ),
                    $BinaryOp::SLe => bool_to_raw(
                        sign_extend_i128(l, common_bits) <= sign_extend_i128(r, common_bits),
                    ),
                    $BinaryOp::SGt => bool_to_raw(
                        sign_extend_i128(l, common_bits) > sign_extend_i128(r, common_bits),
                    ),
                    $BinaryOp::SGe => bool_to_raw(
                        sign_extend_i128(l, common_bits) >= sign_extend_i128(r, common_bits),
                    ),
                };
                Ok(normalize(raw, ty))
            }

            fn bool_to_raw(b: bool) -> i64 {
                if b { 1 } else { 0 }
            }

            /// One unit of work. Charged per statement and per loop
            /// iteration: a loop whose body is empty (or only `continue`)
            /// executes no statement, so charging statements alone let
            /// `while (c) {}` run forever.
            fn charge(env: &mut Env) -> Result<()> {
                env.fuel = env.fuel.checked_sub(1).ok_or_else(|| {
                    anyhow::anyhow!(
                        "interp: body did not finish within {STEP_FUEL} statements"
                    )
                })?;
                Ok(())
            }

            fn exec_stmt<'s>(stmt: &'s $Stmt, env: &mut Env) -> Result<Flow<'s>> {
                charge(env)?;
                match stmt {
                    $Stmt::Assign { lhs, rhs, .. } => {
                        // Stores go to memory; only a plain variable falls
                        // through to the environment below.
                        if let Some((addr, ty)) = eval_store_target(lhs, env)? {
                            let v = eval_as(rhs, ty, env)?;
                            env.mem.borrow_mut().write(addr, width_of(ty), v);
                            return Ok(Flow::Normal);
                        }
                        let name = match lhs {
                            $LValue::Var(name) => name,
                            other => bail!(
                                "interp: unsupported assignment target {other:?}"
                            ),
                        };
                        // A real function's declared locals don't
                        // necessarily list every name its body assigns --
                        // e.g. a return-value scaffold slot can be
                        // assigned without a matching binding entry.
                        // Rather than bailing on every such case, infer
                        // the type from the RHS and register it as a
                        // fresh variable the first time it's assigned.
                        //
                        // A name this body already typed keeps that type:
                        // reassigning it changes only the value, so nothing
                        // is cloned or re-inserted. Loops assign the same
                        // few names every iteration, and cloning the name
                        // and its type there was most of a statement's cost.
                        if let Some(ty) = env.types.get(name.as_str()) {
                            let v = eval_as(rhs, ty, env)?;
                            let bits = width_of(ty);
                            if let Some(addr) = env.global(name) {
                                env.mem.borrow_mut().write(addr, bits, v);
                                return Ok(Flow::Normal);
                            }
                            env.set(name, v);
                            return Ok(Flow::Normal);
                        }
                        let ty = match env.ty(name) {
                            Ok(ty) => ty.clone(),
                            Err(_) => infer_ty(rhs, env)?.clone(),
                        };
                        let v = eval_as(rhs, &ty, env)?;
                        if let Some(addr) = env.global(name) {
                            env.mem.borrow_mut().write(addr, width_of(&ty), v);
                            env.types.insert(name.clone(), ty);
                            return Ok(Flow::Normal);
                        }
                        env.types.insert(name.clone(), ty);
                        env.set(name, v);
                        Ok(Flow::Normal)
                    }
                    $Stmt::Expr(e, _) => {
                        eval_expr(e, env)?;
                        Ok(Flow::Normal)
                    }
                    $Stmt::VaStart { .. } => {
                        bail!("interp: variadic functions are not supported at the concrete tier")
                    }
                    $Stmt::Block(stmts) => exec_block(stmts, env),
                    $Stmt::Switch {
                        expr,
                        cases,
                        default, .. } => {
                        anyhow::ensure!(!infer_ty(expr, env).is_ok_and(fp::is_float), "interp: switch on floating operand");
                        let v = eval_expr(expr, env)?;
                        let body = cases
                            .iter()
                            .find(|c| c.values.contains(&v))
                            .map(|c| c.body.as_slice())
                            .unwrap_or(default.as_slice());
                        match exec_block(body, env)? {
                            // `Break` exits the nearest enclosing loop
                            // *or* switch -- consumed here, same as a
                            // loop consumes its own `Break`.
                            Flow::Break => Ok(Flow::Normal),
                            other => Ok(other),
                        }
                    }
                    $Stmt::If {
                        cond,
                        then_body,
                        else_body, .. } => {
                        if eval_truth(cond, env)? {
                            exec_block(then_body, env)
                        } else {
                            exec_block(else_body, env)
                        }
                    }
                    $Stmt::While { cond, body, .. } => loop {
                        charge(env)?;
                        if !eval_truth(cond, env)? {
                            return Ok(Flow::Normal);
                        }
                        match exec_block(body, env)? {
                            Flow::Normal | Flow::Continue => continue,
                            Flow::Break => return Ok(Flow::Normal),
                            other => return Ok(other),
                        }
                    },
                    $Stmt::DoWhile { body, cond, .. } => loop {
                        charge(env)?;
                        match exec_block(body, env)? {
                            Flow::Normal | Flow::Continue => {}
                            Flow::Break => return Ok(Flow::Normal),
                            other => return Ok(other),
                        }
                        if !eval_truth(cond, env)? {
                            return Ok(Flow::Normal);
                        }
                    },
                    $Stmt::For {
                        init,
                        cond,
                        update,
                        body, .. } => {
                        if let Some(init) = init {
                            match exec_stmt(init, env)? {
                                Flow::Normal => {}
                                other => return Ok(other),
                            }
                        }
                        loop {
                            charge(env)?;
                            if let Some(cond) = cond {
                                if !eval_truth(cond, env)? {
                                    return Ok(Flow::Normal);
                                }
                            }
                            match exec_block(body, env)? {
                                Flow::Normal | Flow::Continue => {}
                                Flow::Break => return Ok(Flow::Normal),
                                other => return Ok(other),
                            }
                            if let Some(update) = update {
                                match exec_stmt(update, env)? {
                                    Flow::Normal => {}
                                    other => return Ok(other),
                                }
                            }
                        }
                    }
                    $Stmt::Label(_) => Ok(Flow::Normal),
                    $Stmt::Goto(label) => Ok(Flow::Goto(label.as_str())),
                    $Stmt::Return(expr, _) => match expr {
                        Some(e) if env.discard_return => {
                            // Calls are effects the machine makes whatever
                            // the value is used for; a bare read is not.
                            if expr_has_call(e) {
                                eval_expr(e, env)?;
                            }
                            Ok(Flow::Return(None))
                        }
                        Some(e) => {
                            let value = if let Some(ty) = &env.typed_return {
                                eval_as(e, ty, env)?
                            } else {
                                eval_expr(e, env)?
                            };
                            Ok(Flow::Return(Some(value)))
                        },
                        None => Ok(Flow::Return(None)),
                    },
                    $Stmt::Break => Ok(Flow::Break),
                    $Stmt::Continue => Ok(Flow::Continue),
                }
            }

            /// Execute a statement list, resolving any `Goto` whose target
            /// `Label` is in `stmts` itself (at any position -- forward or
            /// backward) by moving the cursor there; a `Goto` whose label
            /// isn't found here is propagated to the caller, which tries
            /// its own (enclosing) statement list next. This is what lets
            /// a label at function-body scope catch a `goto` issued from
            /// inside a deeply nested `If`/`Block`.
            fn exec_block<'s>(stmts: &'s [$Stmt], env: &mut Env) -> Result<Flow<'s>> {
                let mut idx = 0usize;
                while idx < stmts.len() {
                    match exec_stmt(&stmts[idx], env)? {
                        Flow::Normal => idx += 1,
                        Flow::Goto(label) => match find_label(stmts, label) {
                            Some(target) => idx = target + 1,
                            None => return Ok(Flow::Goto(label)),
                        },
                        other => return Ok(other),
                    }
                }
                Ok(Flow::Normal)
            }

            fn find_label(stmts: &[$Stmt], label: &str) -> Option<usize> {
                stmts
                    .iter()
                    .position(|s| matches!(s, $Stmt::Label(l) if l == label))
            }

            /// Interpret with a preloaded memory image: `(address, bytes)`
            /// placed before execution starts.
            ///
            /// For grounding a function that takes a pointer. The emulator is
            /// given the same bytes at the same address
            /// (`EmulatorHarness::install_scratch`); the two memories agree
            /// only because both were told the same thing, so these must be
            /// kept in step.
            pub fn interpret_with_memory(
                body: &[$Stmt],
                params: &[$Binding],
                locals: &[$Binding],
                args: &[i64],
                image: &[(u64, u8)],
            ) -> Result<Option<Value>> {
                interpret_inner(body, params, locals, args, image, &[])
            }

            /// As [`interpret_with_memory`], plus named values pre-bound in the
            /// environment -- machine registers the body reads without ever
            /// writing, taken from the emulator that is about to run the same
            /// call.
            pub fn interpret_with_state(
                body: &[$Stmt],
                params: &[$Binding],
                locals: &[$Binding],
                args: &[i64],
                image: &[(u64, u8)],
                bound: &[(String, Value)],
            ) -> Result<Option<Value>> {
                interpret_inner(body, params, locals, args, image, bound)
            }

            /// Whether evaluating `e` can make a call.
            fn expr_has_call(e: &$Expr) -> bool {
                match e {
                    $Expr::Call { .. } => true,
                    $Expr::Unary { expr, .. } | $Expr::Cast { expr, .. } => expr_has_call(expr),
                    $Expr::Binary { lhs, rhs, .. } => expr_has_call(lhs) || expr_has_call(rhs),
                    $Expr::Select {
                        cond,
                        then_expr,
                        else_expr,
                        ..
                    } => expr_has_call(cond) || expr_has_call(then_expr) || expr_has_call(else_expr),
                    $Expr::Load { ptr, .. } => expr_has_call(ptr),
                    $Expr::PtrOffset { base, .. } | $Expr::FieldAccess { base, .. } => {
                        expr_has_call(base)
                    }
                    $Expr::Index { base, index, .. } => expr_has_call(base) || expr_has_call(index),
                    $Expr::AggregateCopy { src, .. } => expr_has_call(src),
                    _ => false,
                }
            }

            fn collect_expr_reads(
                expr: &$Expr,
                reads: &mut Vec<String>,
                addressed: &mut Vec<String>,
            ) {
                match expr {
                    $Expr::AddressOfLocal(name) => {
                        if !addressed.contains(name) {
                            addressed.push(name.clone());
                        }
                    }
                    $Expr::Var(name) => {
                        if !name.is_empty() && !reads.contains(name) {
                            reads.push(name.clone());
                        }
                    }
                    $Expr::Unary { expr, .. } | $Expr::Cast { expr, .. } => {
                        collect_expr_reads(expr, reads, addressed);
                    }
                    $Expr::Binary { lhs, rhs, .. } => {
                        collect_expr_reads(lhs, reads, addressed);
                        collect_expr_reads(rhs, reads, addressed);
                    }
                    $Expr::Select {
                        cond,
                        then_expr,
                        else_expr,
                        ..
                    } => {
                        collect_expr_reads(cond, reads, addressed);
                        collect_expr_reads(then_expr, reads, addressed);
                        collect_expr_reads(else_expr, reads, addressed);
                    }
                    $Expr::Call { args, .. } => {
                        for arg in args {
                            collect_expr_reads(arg, reads, addressed);
                        }
                    }
                    $Expr::Load { ptr, .. } => {
                        collect_expr_reads(ptr, reads, addressed);
                    }
                    $Expr::PtrOffset { base, .. } => {
                        collect_expr_reads(base, reads, addressed);
                    }
                    $Expr::Index { base, index, .. } => {
                        collect_expr_reads(base, reads, addressed);
                        collect_expr_reads(index, reads, addressed);
                    }
                    $Expr::FieldAccess { base, .. } => {
                        collect_expr_reads(base, reads, addressed);
                    }
                    $Expr::AggregateCopy { src, .. } => {
                        collect_expr_reads(src, reads, addressed);
                    }
                    _ => {}
                }
            }

            fn collect_stmt_names(
                stmt: &$Stmt,
                reads: &mut Vec<String>,
                assigned: &mut Vec<String>,
                addressed: &mut Vec<String>,
            ) {
                match stmt {
                    $Stmt::Assign { lhs, rhs, .. } => {
                        match lhs {
                            $LValue::Var(name) => {
                                if !name.is_empty() && !assigned.contains(name) {
                                    assigned.push(name.clone());
                                }
                            }
                            $LValue::Deref { ptr, .. } => {
                                collect_expr_reads(ptr, reads, addressed);
                            }
                            $LValue::Index { base, index, .. } => {
                                collect_expr_reads(base, reads, addressed);
                                collect_expr_reads(index, reads, addressed);
                            }
                            $LValue::FieldAccess { base, .. } => {
                                collect_expr_reads(base, reads, addressed);
                            }
                        }
                        collect_expr_reads(rhs, reads, addressed);
                    }
                    $Stmt::Expr(e, _) => {
                        collect_expr_reads(e, reads, addressed);
                    }
                    $Stmt::Block(stmts) => {
                        for s in stmts.iter() {
                            collect_stmt_names(s, reads, assigned, addressed);
                        }
                    }
                    $Stmt::Switch { expr, cases, default, .. } => {
                        collect_expr_reads(expr, reads, addressed);
                        for c in cases {
                            for s in c.body.iter() {
                                collect_stmt_names(s, reads, assigned, addressed);
                            }
                        }
                        for s in default.iter() {
                            collect_stmt_names(s, reads, assigned, addressed);
                        }
                    }
                    $Stmt::If { cond, then_body, else_body, .. } => {
                        collect_expr_reads(cond, reads, addressed);
                        for s in then_body.iter() {
                            collect_stmt_names(s, reads, assigned, addressed);
                        }
                        for s in else_body.iter() {
                            collect_stmt_names(s, reads, assigned, addressed);
                        }
                    }
                    $Stmt::While { cond, body, .. } => {
                        collect_expr_reads(cond, reads, addressed);
                        for s in body.iter() {
                            collect_stmt_names(s, reads, assigned, addressed);
                        }
                    }
                    $Stmt::DoWhile { body, cond, .. } => {
                        for s in body.iter() {
                            collect_stmt_names(s, reads, assigned, addressed);
                        }
                        collect_expr_reads(cond, reads, addressed);
                    }
                    $Stmt::For { init, cond, update, body, .. } => {
                        if let Some(init) = init {
                            collect_stmt_names(init, reads, assigned, addressed);
                        }
                        if let Some(cond) = cond {
                            collect_expr_reads(cond, reads, addressed);
                        }
                        if let Some(update) = update {
                            collect_stmt_names(update, reads, assigned, addressed);
                        }
                        for s in body.iter() {
                            collect_stmt_names(s, reads, assigned, addressed);
                        }
                    }
                    $Stmt::Return(Some(e), _) => {
                        collect_expr_reads(e, reads, addressed);
                    }
                    _ => {}
                }
            }

            /// Every name the body reads that nothing declares or assigns --
            /// the set worth asking the machine about.
            ///
            /// Deliberately over-inclusive: a name already bound is simply
            /// overwritten by the declaration, and one the machine does not
            /// recognise is dropped.
            pub fn free_names(func: &$Function) -> Vec<String> {
                let mut reads: Vec<String> = Vec::new();
                let mut assigned: Vec<String> = Vec::new();
                let mut addressed: Vec<String> = Vec::new();
                for stmt in &func.body {
                    collect_stmt_names(stmt, &mut reads, &mut assigned, &mut addressed);
                }
                reads.retain(|n| {
                    !assigned.contains(n)
                        && !func.params.iter().any(|p| &p.name == n)
                        && !func.locals.iter().any(|l| &l.name == n)
                });
                reads
            }

            /// Every local whose address the body or a local's initializer
            /// takes (`&x`): such a local lives in memory, where a pointer to
            /// it reads and writes the same bytes the name does.
            pub fn addressed_locals(body: &[$Stmt], locals: &[$Binding]) -> Vec<String> {
                let mut reads: Vec<String> = Vec::new();
                let mut assigned: Vec<String> = Vec::new();
                let mut addressed: Vec<String> = Vec::new();
                for stmt in body {
                    collect_stmt_names(stmt, &mut reads, &mut assigned, &mut addressed);
                }
                for init in locals.iter().filter_map(|l| l.initializer.as_ref()) {
                    collect_expr_reads(init, &mut reads, &mut addressed);
                }
                addressed
            }

            /// Every declared local the body reads and nothing assigns or
            /// initializes: its value can only come from outside the tree.
            pub fn read_unassigned_locals(func: &$Function) -> Vec<String> {
                let mut reads: Vec<String> = Vec::new();
                let mut assigned: Vec<String> = Vec::new();
                let mut addressed: Vec<String> = Vec::new();
                for stmt in &func.body {
                    collect_stmt_names(stmt, &mut reads, &mut assigned, &mut addressed);
                }
                for init in func.locals.iter().filter_map(|l| l.initializer.as_ref()) {
                    collect_expr_reads(init, &mut reads, &mut addressed);
                }
                func.locals
                    .iter()
                    .filter(|l| l.initializer.is_none())
                    .map(|l| &l.name)
                    .filter(|name| reads.contains(name) && !assigned.contains(name))
                    .cloned()
                    .collect()
            }

            /// Whether the body uses the address of a local as anything but
            /// the whole of a call argument: added to, indexed, dereferenced,
            /// stored or cast. A pointer so used can reach the frame bytes
            /// beside the local it started from, which the tree then names as
            /// separate locals.
            pub fn local_addresses_reach_frame(body: &[$Stmt], locals: &[$Binding]) -> bool {
                fn expr(e: &$Expr, whole_call_arg: bool) -> bool {
                    match e {
                        $Expr::AddressOfLocal(_) => !whole_call_arg,
                        $Expr::Unary { expr: inner, .. } | $Expr::Cast { expr: inner, .. } => {
                            expr(inner, false)
                        }
                        $Expr::Binary { lhs, rhs, .. } => expr(lhs, false) || expr(rhs, false),
                        $Expr::Select {
                            cond,
                            then_expr,
                            else_expr,
                            ..
                        } => expr(cond, false) || expr(then_expr, false) || expr(else_expr, false),
                        $Expr::Call { args, .. } => args.iter().any(|arg| expr(arg, true)),
                        $Expr::Load { ptr, .. } => expr(ptr, false),
                        $Expr::PtrOffset { base, .. } | $Expr::FieldAccess { base, .. } => {
                            expr(base, false)
                        }
                        $Expr::Index { base, index, .. } => expr(base, false) || expr(index, false),
                        $Expr::AggregateCopy { src, .. } => expr(src, false),
                        _ => false,
                    }
                }
                fn stmts(body: &[$Stmt]) -> bool {
                    body.iter().any(stmt)
                }
                fn stmt(s: &$Stmt) -> bool {
                    match s {
                        $Stmt::Assign { lhs, rhs, .. } => {
                            expr(rhs, false)
                                || match lhs {
                                    $LValue::Var(_) => false,
                                    $LValue::Deref { ptr, .. } => expr(ptr, false),
                                    $LValue::Index { base, index, .. } => {
                                        expr(base, false) || expr(index, false)
                                    }
                                    $LValue::FieldAccess { base, .. } => expr(base, false),
                                }
                        }
                        $Stmt::Expr(e, _) => expr(e, false),
                        $Stmt::Block(inner) => stmts(inner),
                        $Stmt::Switch {
                            expr: scrutinee,
                            cases,
                            default,
                            ..
                        } => {
                            expr(scrutinee, false)
                                || cases.iter().any(|c| stmts(&c.body))
                                || stmts(default)
                        }
                        $Stmt::If {
                            cond,
                            then_body,
                            else_body,
                            ..
                        } => expr(cond, false) || stmts(then_body) || stmts(else_body),
                        $Stmt::While { cond, body, .. } | $Stmt::DoWhile { body, cond, .. } => {
                            expr(cond, false) || stmts(body)
                        }
                        $Stmt::For {
                            init,
                            cond,
                            update,
                            body,
                            ..
                        } => {
                            init.as_deref().is_some_and(stmt)
                                || cond.as_ref().is_some_and(|c| expr(c, false))
                                || update.as_deref().is_some_and(stmt)
                                || stmts(body)
                        }
                        $Stmt::Return(Some(e), _) => expr(e, false),
                        _ => false,
                    }
                }
                stmts(body)
                    || locals
                        .iter()
                        .filter_map(|l| l.initializer.as_ref())
                        .any(|init| expr(init, false))
            }

            /// Every name the body reads or assigns.
            pub fn mentioned_names(func: &$Function) -> Vec<String> {
                let mut reads: Vec<String> = Vec::new();
                let mut assigned: Vec<String> = Vec::new();
                let mut addressed: Vec<String> = Vec::new();
                for stmt in &func.body {
                    collect_stmt_names(stmt, &mut reads, &mut assigned, &mut addressed);
                }
                reads.extend(assigned);
                reads
            }

            /// Interpret `body` with `args` bound to `params` in order and
            /// `locals` seeded from their initializer expression when they
            /// have one -- an uninitialized local stays unbound, so reading it
            /// before assignment is an error rather than a zero -- and return
            /// the function's return value (`None` for
            /// a bare `return;`, or if control fell off the end of the
            /// body without an explicit `Return`).
            pub fn interpret(
                body: &[$Stmt],
                params: &[$Binding],
                locals: &[$Binding],
                args: &[i64],
            ) -> Result<Option<Value>> {
                interpret_inner(body, params, locals, args, &[], &[])
            }

            fn interpret_inner(
                body: &[$Stmt],
                params: &[$Binding],
                locals: &[$Binding],
                args: &[i64],
                image: &[(u64, u8)],
                bound: &[(String, Value)],
            ) -> Result<Option<Value>> {
                let world = World {
                    image,
                    bound,
                    ..World::default()
                };
                Ok(run(body, params, locals, args, &world)?.ret)
            }

            /// Interpret `body` in `world`: what it returns, every call it
            /// makes and every byte it stores.
            pub fn run(
                body: &[$Stmt],
                params: &[$Binding],
                locals: &[$Binding],
                args: &[i64],
                world: &World<'_>,
            ) -> Result<Run> {
                run_observing(body, params, locals, args, world, true, None)
            }

            /// As [`interpret`] for a function whose returned value nobody
            /// observes (declared `void`): what it does, not what it hands
            /// back. Returns `None` when it finishes.
            pub fn interpret_discarding_return(
                body: &[$Stmt],
                params: &[$Binding],
                locals: &[$Binding],
                args: &[i64],
            ) -> Result<Option<Value>> {
                Ok(run_observing(body, params, locals, args, &World::default(), false, None)?.ret)
            }

            /// Explicitly evaluate a scalar typed function. FP inputs and
            /// returns are raw IEEE bits; the function return type drives
            /// C's implicit return conversion. Not an equivalence verdict.
            pub fn run_typed_scalar(func: &$Function, args: &[i64], world: &World<'_>) -> Result<Run> {
                run_observing(&func.body, &func.params, &func.locals, args, world, true, Some(&func.return_type))
            }

            fn run_observing(
                body: &[$Stmt],
                params: &[$Binding],
                locals: &[$Binding],
                args: &[i64],
                world: &World<'_>,
                observe_return: bool,
                typed_return: Option<&NirType>,
            ) -> Result<Run> {
                let image = world.image;
                let bound = world.bound;
                anyhow::ensure!(
                    args.len() == params.len(),
                    "interp: {} args given, function has {} params",
                    args.len(),
                    params.len()
                );
                let mut mem = Memory {
                    backing: world.backing,
                    undefined: world.undefined_frame.cloned(),
                    reads: RefCell::new(typed_return.is_some().then(std::collections::BTreeSet::new)),
                    ..Memory::default()
                };
                for (addr, byte) in image {
                    mem.put(*addr, *byte, false);
                }
                let mut env = Env {
                    values: HashMap::default(),
                    types: HashMap::default(),
                    mem: RefCell::new(mem),
                    call_writes: world.call_writes,
                    globals: world.globals,
                    global_types: world.global_types,
                    call_return: world.call_return,
                    no_return_sites: world.no_return_sites,
                    local_addresses: world.local_addresses,
                    calls: RefCell::new(Vec::new()),
                    discard_return: !observe_return,
                    typed_return: typed_return.cloned(),
                    fuel: STEP_FUEL,
                };
                // Machine state first, so a real declaration below wins.
                for (name, v) in bound {
                    env.types.insert(name.clone(), PTR_TY);
                    env.values.insert(name.clone(), *v);
                }
                if let Some(ty) = typed_return {
                    ensure_float_enabled(ty, &env)?;
                }
                for (p, a) in params.iter().zip(args) {
                    ensure_float_enabled(&p.ty, &env)?;
                    env.types.insert(p.name.clone(), p.ty.clone());
                    env.values.insert(p.name.clone(), normalize(*a, &p.ty));
                }
                for l in locals {
                    ensure_float_enabled(&l.ty, &env)?;
                    env.types.insert(l.name.clone(), l.ty.clone());
                    // Only a local with an initializer gets a value. An
                    // uninitialized one stays unbound, so `Env::get` refuses a
                    // read that reaches it before any assignment -- which is
                    // this tier's whole contract: bail rather than invent.
                    //
                    // Seeding those to 0 made the interpreter answer for
                    // programs it cannot model. `mingw_get_invalid_parameter_handler`
                    // decompiles to `return tmp_140007190;` -- a global read
                    // recovered as an uninitialized temp -- and the zero made
                    // it look like a confident answer that disagreed with the
                    // machine, rather than the "cannot check this" it is. The
                    // same default could equally have made a wrong body agree.
                    if let Some(init) = &l.initializer {
                        let v = eval_as(init, &l.ty, &env)?;
                        env.set(&l.name, v);
                    }
                }
                // A global the body names keeps its declared type for the
                // width of its loads, but never a value of its own.
                if let Some(globals) = world.globals {
                    for name in globals.keys() {
                        env.values.remove(name);
                    }
                }
                let (ret, ended_in_no_return) = match exec_block(body, &mut env) {
                    Ok(Flow::Return(v)) => (v, false),
                    Ok(Flow::Normal) => (None, false),
                    Ok(other) => {
                        bail!("interp: body ended in unexpected control state {other:?}")
                    }
                    Err(err) if err.is::<super::NoReturnStop>() => (None, true),
                    Err(err) => return Err(err),
                };
                let writes = env.mem.borrow().stores();
                let reads = env.mem.into_inner().reads.into_inner().unwrap_or_default();
                Ok(Run {
                    ret,
                    ended_in_no_return,
                    calls: env.calls.into_inner(),
                    writes,
                    reads,
                })
            }

            /// Interpret a whole `$Function`, using its own `params`/
            /// `locals`/`body` -- the usual entry point (see [`interpret`]
            /// for the lower-level, explicit-parts version
            /// `crate::diff::diff_prehir_hir` uses to let PreHIR and HIR share
            /// one differential check even though their `params`/`locals`
            /// come from independently-typed structs).
            #[allow(dead_code)]
            pub fn interpret_function(
                func: &$Function,
                args: &[i64],
            ) -> Result<Option<Value>> {
                anyhow::ensure!(!func.return_type.contains_vector(), "unsupported vector return in scalar evaluator");
                interpret(&func.body, &func.params, &func.locals, args)
            }
        }
    };
}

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
mod tests {
    use super::*;
    use fission_midend_core::ir::{HirBinaryOp, HirExpr, HirLValue, HirStmt, NirBinding, NirType};

    fn u32_const(v: i64) -> HirExpr {
        HirExpr::Const(
            v,
            NirType::Int {
                bits: 32,
                signed: false,
            },
        )
    }

    fn binary(op: HirBinaryOp, l: HirExpr, r: HirExpr, ty: NirType) -> HirExpr {
        HirExpr::Binary {
            op,
            lhs: Box::new(l),
            rhs: Box::new(r),
            ty,
        }
    }

    /// A value is stored zero-extended when its type is unsigned, so a signed
    /// operation on a 32-bit operand must read the sign from bit 31 rather than
    /// from bit 63 of the stored `i64`.
    #[test]
    fn signed_comparisons_use_the_operand_width_not_sixty_four_bits() {
        let boolean = NirType::Bool;
        let int_min = u32_const(0x8000_0000);
        let zero = u32_const(0);
        let eval = |op| {
            interpret_hir(
                &[HirStmt::Return(
                    Some(binary(op, int_min.clone(), zero.clone(), boolean.clone())),
                    Default::default(),
                )],
                &[],
                &[],
                &[],
            )
            .expect("interpret")
        };
        // 0x80000000 as a signed 32-bit value is negative.
        assert_eq!(eval(HirBinaryOp::SLt), Some(1));
        assert_eq!(eval(HirBinaryOp::SLe), Some(1));
        assert_eq!(eval(HirBinaryOp::SGt), Some(0));
        assert_eq!(eval(HirBinaryOp::SGe), Some(0));
        // Positive control: the unsigned comparison of the same bits is the
        // opposite, and a small positive pair is unaffected.
        assert_eq!(eval(HirBinaryOp::Gt), Some(1));
        let small = interpret_hir(
            &[HirStmt::Return(
                Some(binary(
                    HirBinaryOp::SLt,
                    u32_const(1),
                    u32_const(2),
                    boolean,
                )),
                Default::default(),
            )],
            &[],
            &[],
            &[],
        )
        .expect("interpret");
        assert_eq!(small, Some(1));
    }

    #[test]
    fn arithmetic_shift_right_replicates_the_operand_sign_bit() {
        let result_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        // 0x80000000 >> 4 arithmetically, as a 32-bit value, is 0xF8000000.
        let value = interpret_hir(
            &[HirStmt::Return(
                Some(binary(
                    HirBinaryOp::Sar,
                    u32_const(0x8000_0000),
                    u32_const(4),
                    result_ty,
                )),
                Default::default(),
            )],
            &[],
            &[],
            &[],
        )
        .expect("interpret");
        assert_eq!(value, Some(0xF800_0000));
    }

    /// The shift contract (`crate::scalar_semantics`): the count is the
    /// right operand's full unsigned value at its own width, and a count at
    /// or past the shifted width saturates (zero, or the sign for `Sar`).
    /// `& 63` made 64-bit `1 << 64` equal 1 and `1 << 65` equal 2, the
    /// symbolic tier's bit-vector shift says 0 for both, and an UNSAT proof
    /// then certified one semantics while this tier ran another.
    #[test]
    fn shift_counts_at_or_past_the_operand_width_saturate_instead_of_wrapping() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let i64_ty = NirType::Int {
            bits: 64,
            signed: true,
        };
        let i8_ty = NirType::Int {
            bits: 8,
            signed: true,
        };
        let eval = |op, value: HirExpr, count: HirExpr, ty: &NirType| {
            interpret_hir(
                &[HirStmt::Return(
                    Some(binary(op, value, count, ty.clone())),
                    Default::default(),
                )],
                &[],
                &[],
                &[],
            )
            .expect("interpret")
            .expect("value")
        };
        let c64 = |v: i64| HirExpr::Const(v, u64_ty.clone());
        assert_eq!(eval(HirBinaryOp::Shl, c64(1), c64(64), &u64_ty), 0);
        assert_eq!(eval(HirBinaryOp::Shl, c64(1), c64(65), &u64_ty), 0);
        assert_eq!(eval(HirBinaryOp::Shr, c64(-1), c64(64), &u64_ty), 0);
        assert_eq!(eval(HirBinaryOp::Shr, c64(-1), c64(65), &u64_ty), 0);
        // Arithmetic right shift past the width fills with the sign.
        let neg = HirExpr::Const(-8, i64_ty.clone());
        assert_eq!(eval(HirBinaryOp::Sar, neg.clone(), c64(64), &i64_ty), -1);
        assert_eq!(eval(HirBinaryOp::Sar, c64(8), c64(64), &u64_ty), 0);
        // A negative signed count is a huge unsigned count, not `count & 63`.
        let minus_one_i8 = HirExpr::Const(-1, i8_ty.clone());
        assert_eq!(
            eval(HirBinaryOp::Shl, c64(1), minus_one_i8.clone(), &u64_ty),
            0
        );
        // In-range counts are unchanged.
        assert_eq!(eval(HirBinaryOp::Shl, c64(1), c64(63), &u64_ty), i64::MIN);
        assert_eq!(eval(HirBinaryOp::Sar, neg, c64(1), &i64_ty), -4);
    }

    /// A right shift whose result type is narrower than its operand shifts
    /// at the operand width first: 16-bit `0x0100 >> 1` truncated to 8 bits
    /// is `0x80`.
    #[test]
    fn a_narrowing_right_shift_shifts_at_the_operand_width() {
        let u16_ty = NirType::Int {
            bits: 16,
            signed: false,
        };
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let value = interpret_hir(
            &[HirStmt::Return(
                Some(binary(
                    HirBinaryOp::Shr,
                    HirExpr::Const(0x0100, u16_ty.clone()),
                    HirExpr::Const(1, u16_ty),
                    u8_ty,
                )),
                Default::default(),
            )],
            &[],
            &[],
            &[],
        )
        .expect("interpret");
        assert_eq!(value, Some(0x80));
    }

    #[test]
    fn local_initializer_is_normalized_to_declared_type() {
        // A local initialized with 0xff into a signed 8-bit integer must normalize to -1.
        let locals = vec![NirBinding {
            name: "x".to_string(),
            ty: NirType::Int {
                bits: 8,
                signed: true,
            },
            surface_type_name: None,
            origin: None,
            initializer: Some(HirExpr::Const(
                0xff,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
        }];
        let body = vec![HirStmt::Return(
            Some(HirExpr::Var("x".to_string())),
            Default::default(),
        )];
        let val = interpret_hir(&body, &[], &locals, &[]).expect("interpret");
        assert_eq!(val, Some(-1));
    }

    #[test]
    fn store_target_handles_index_lvalue() {
        // Allocate an address (e.g. 0x1000) into a local pointer `base`.
        // Perform `base[2] = 42` (where elem_ty is 32-bit int, stride = 4, target addr = 0x1008).
        // Then read back `base[2]` -- the element, not its address.
        let locals = vec![NirBinding {
            name: "base".to_string(),
            ty: NirType::Ptr(Box::new(NirType::Int {
                bits: 32,
                signed: true,
            })),
            surface_type_name: None,
            origin: None,
            initializer: Some(HirExpr::Const(
                0x1000,
                NirType::Int {
                    bits: 64,
                    signed: false,
                },
            )),
        }];
        let elem_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let body = vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Index {
                    base: Box::new(HirExpr::Var("base".to_string())),
                    index: Box::new(HirExpr::Const(
                        2,
                        NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    )),
                    elem_ty: elem_ty.clone(),
                },
                rhs: HirExpr::Const(42, elem_ty.clone()),
            },
            HirStmt::Return(
                Some(HirExpr::Index {
                    base: Box::new(HirExpr::Var("base".to_string())),
                    index: Box::new(HirExpr::Const(
                        2,
                        NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    )),
                    elem_ty,
                }),
                Default::default(),
            ),
        ];
        let val = interpret_hir(&body, &[], &locals, &[]).expect("interpret");
        assert_eq!(val, Some(42));
    }

    #[test]
    fn store_target_handles_field_access_lvalue() {
        // Allocate address 0x2000 into a local pointer `st`.
        // Perform `st.field = 99` at offset 16 (where ty is 64-bit int, target addr = 0x2010).
        // Then read back `st.field`.
        let locals = vec![NirBinding {
            name: "st".to_string(),
            ty: NirType::Ptr(Box::new(NirType::Unknown)),
            surface_type_name: None,
            origin: None,
            initializer: Some(HirExpr::Const(
                0x2000,
                NirType::Int {
                    bits: 64,
                    signed: false,
                },
            )),
        }];
        let ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let body = vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::FieldAccess {
                    base: Box::new(HirExpr::Var("st".to_string())),
                    field_name: "field".to_string(),
                    offset: 16,
                    ty: ty.clone(),
                },
                rhs: HirExpr::Const(99, ty.clone()),
            },
            HirStmt::Return(
                Some(HirExpr::FieldAccess {
                    base: Box::new(HirExpr::Var("st".to_string())),
                    field_name: "field".to_string(),
                    offset: 16,
                    ty,
                }),
                Default::default(),
            ),
        ];
        let val = interpret_hir(&body, &[], &locals, &[]).expect("interpret");
        assert_eq!(val, Some(99));
    }
}

#[cfg(test)]
mod world_tests {
    use super::*;
    use fission_midend_core::ir::{
        CallOrigin, HirExpr, HirFunction, HirLValue, HirStmt, NirBinding, NirType,
    };

    fn u32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }

    fn local(name: &str) -> NirBinding {
        NirBinding {
            name: name.to_string(),
            ty: u32_ty(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }
    }

    /// `g += 1; return g;` where `g` is the global at 0x5000 holding 41 in
    /// the program image: the read is a load from the image, the assignment
    /// a store this run reports.
    #[test]
    fn a_global_is_memory_read_from_the_image_and_stored_back() {
        let body = vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("g".to_string()),
                rhs: HirExpr::Binary {
                    op: fission_midend_core::ir::HirBinaryOp::Add,
                    lhs: Box::new(HirExpr::Var("g".to_string())),
                    rhs: Box::new(HirExpr::Const(1, u32_ty())),
                    ty: u32_ty(),
                },
            },
            HirStmt::Return(Some(HirExpr::Var("g".to_string())), Default::default()),
        ];
        let image_byte = |addr: u64| (addr == 0x5000).then_some(41u8).or(Some(0));
        let globals: HashMap<String, u64> = [("g".to_string(), 0x5000)].into_iter().collect();
        let world = World {
            backing: Some(&image_byte),
            globals: Some(&globals),
            ..World::default()
        };
        let run = run_hir(&body, &[], &[local("g")], &[], &world).expect("run");
        assert_eq!(run.ret, Some(42));
        assert_eq!(run.writes.get(&0x5000), Some(&42));
        // Control: the same body without the globals map reads an
        // unassigned variable and is refused rather than guessed.
        assert!(run_hir(&body, &[], &[local("g")], &[], &World::default()).is_err());
    }

    fn assign(name: &str, rhs: HirExpr) -> HirStmt {
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var(name.to_string()),
            rhs,
        }
    }

    fn var(name: &str) -> HirExpr {
        HirExpr::Var(name.to_string())
    }

    fn add(lhs: HirExpr, rhs: HirExpr, ty: NirType) -> HirExpr {
        HirExpr::Binary {
            op: fission_midend_core::ir::HirBinaryOp::Add,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty,
        }
    }

    /// A variable assigned again keeps its declared width: `u8 x = 0x1ff`
    /// holds 0xff on the first assignment and on every later one, and a
    /// name the declarations never listed keeps the type its first
    /// assignment inferred, not the next right-hand side's.
    #[test]
    fn reassigning_a_typed_variable_keeps_its_declared_width() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let x = NirBinding {
            ty: u8_ty.clone(),
            ..local("x")
        };
        let body = vec![
            assign("x", HirExpr::Const(0x1ff, u32_ty())),
            assign(
                "x",
                add(var("x"), HirExpr::Const(0x1ff, u32_ty()), u32_ty()),
            ),
            // `t` is undeclared: its first assignment types it u8 ...
            assign("t", HirExpr::Const(0x80, u8_ty.clone())),
            // ... and a 64-bit right-hand side later is still stored as u8.
            assign("t", HirExpr::Const(0x1_0000_0001, u64_ty.clone())),
            HirStmt::Return(
                Some(add(
                    HirExpr::Cast {
                        ty: u64_ty.clone(),
                        expr: Box::new(var("x")),
                    },
                    HirExpr::Cast {
                        ty: u64_ty.clone(),
                        expr: Box::new(var("t")),
                    },
                    u64_ty,
                )),
                Default::default(),
            ),
        ];
        let run = run_hir(&body, &[], &[x], &[], &World::default()).expect("run");
        // x: 0x1ff -> 0xff, then (0xff + 0x1ff) & 0xff = 0xfe; t: 0x01.
        assert_eq!(run.ret, Some(0xfe + 0x01));
    }

    /// A store and a load that straddle a page boundary see the same bytes
    /// as ones inside a page, and a load whose first bytes the body stored
    /// takes the rest from the image.
    #[test]
    fn memory_accesses_that_span_a_page_boundary() {
        let ptr_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let deref = |addr: i64| HirLValue::Deref {
            ptr: Box::new(HirExpr::Const(addr, ptr_ty.clone())),
            ty: u32_ty(),
        };
        let load = |addr: i64| HirExpr::Load {
            ptr: Box::new(HirExpr::Const(addr, ptr_ty.clone())),
            ty: u32_ty(),
        };
        let body = vec![
            // Bytes 0x1ffe..0x2002: two in each page.
            HirStmt::Assign {
                origin: Default::default(),
                lhs: deref(0x1ffe),
                rhs: HirExpr::Const(0x4433_2211, u32_ty()),
            },
            // One byte inside a page, at 0x3fff.
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::Const(0x3fff, ptr_ty.clone())),
                    ty: NirType::Int {
                        bits: 8,
                        signed: false,
                    },
                },
                rhs: HirExpr::Const(0xaa, u32_ty()),
            },
            assign("a", load(0x1ffe)),
            // 0x3fff stored, 0x4000..0x4002 from the image (0xbb each).
            assign("b", load(0x3fff)),
            HirStmt::Return(
                Some(HirExpr::Binary {
                    op: fission_midend_core::ir::HirBinaryOp::Xor,
                    lhs: Box::new(var("a")),
                    rhs: Box::new(var("b")),
                    ty: u32_ty(),
                }),
                Default::default(),
            ),
        ];
        let image_byte = |addr: u64| (0x4000..0x4003).contains(&addr).then_some(0xbbu8);
        let world = World {
            backing: Some(&image_byte),
            ..World::default()
        };
        let run = run_hir(&body, &[], &[local("a"), local("b")], &[], &world).expect("run");
        assert_eq!(run.ret, Some(0x4433_2211 ^ 0xbbbb_bbaa));
        let stored: Vec<(u64, u8)> = run.writes.into_iter().collect();
        assert_eq!(
            stored,
            vec![
                (0x1ffe, 0x11),
                (0x1fff, 0x22),
                (0x2000, 0x33),
                (0x2001, 0x44),
                (0x3fff, 0xaa)
            ]
        );
        // The image ends at 0x4002, so a load reaching 0x4003 is refused.
        let past_end = vec![HirStmt::Return(Some(load(0x4000)), Default::default())];
        assert!(run_hir(&past_end, &[], &[], &[], &world).is_err());
    }

    /// `i = 0; top: i += 1; if (i != 5) goto top; return i;` -- a loop
    /// made of a backward goto -- and a forward goto out of a nested block.
    #[test]
    fn gotos_resolve_backward_forward_and_out_of_nested_blocks() {
        let ne5 = HirExpr::Binary {
            op: fission_midend_core::ir::HirBinaryOp::Ne,
            lhs: Box::new(var("i")),
            rhs: Box::new(HirExpr::Const(5, u32_ty())),
            ty: NirType::Bool,
        };
        let body = vec![
            assign("i", HirExpr::Const(0, u32_ty())),
            HirStmt::Label("top".to_string()),
            assign("i", add(var("i"), HirExpr::Const(1, u32_ty()), u32_ty())),
            HirStmt::If {
                cond: ne5,
                then_body: vec![HirStmt::Block(vec![HirStmt::Goto("top".to_string())])],
                else_body: vec![HirStmt::Goto("out".to_string())],
                origin: Default::default(),
            },
            assign("i", HirExpr::Const(99, u32_ty())),
            HirStmt::Label("out".to_string()),
            HirStmt::Return(Some(var("i")), Default::default()),
        ];
        let run = run_hir(&body, &[], &[local("i")], &[], &World::default()).expect("run");
        assert_eq!(run.ret, Some(5));
        // A goto to a label nowhere in the body is not silently dropped.
        let dangling = vec![HirStmt::Goto("nowhere".to_string())];
        assert!(run_hir(&dangling, &[], &[], &[], &World::default()).is_err());
    }

    /// `while (1) {}`, `do {} while (1);` and `for (;;) {}` execute no
    /// statement per iteration; each must still run out of fuel and be
    /// refused instead of spinning. Run on a thread so a regression fails
    /// the test instead of hanging the suite.
    #[test]
    fn a_loop_with_an_empty_body_runs_out_of_fuel() {
        let one = || HirExpr::Const(1, u32_ty());
        let loops = vec![
            HirStmt::While {
                origin: Default::default(),
                cond: one(),
                body: vec![],
            },
            HirStmt::DoWhile {
                origin: Default::default(),
                body: vec![HirStmt::Continue],
                cond: one(),
            },
            HirStmt::For {
                origin: Default::default(),
                init: None,
                cond: None,
                update: None,
                body: vec![],
            },
        ];
        for stmt in loops {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let body = vec![
                    stmt,
                    HirStmt::Return(Some(HirExpr::Const(0, u32_ty())), Default::default()),
                ];
                let _ = tx.send(run_hir(&body, &[], &[], &[], &World::default()).is_err());
            });
            let refused = rx
                .recv_timeout(std::time::Duration::from_secs(20))
                .expect("an empty-bodied infinite loop must not spin forever");
            assert!(refused, "an infinite loop has no result to report");
        }
    }

    /// A terminating loop that spends several hundred thousand statements
    /// must finish: lowering the fuel below what real scans of lazily
    /// materialized buffers need turns agreeing runs into skipped ones.
    #[test]
    fn a_long_terminating_loop_is_not_refused_for_fuel() {
        use fission_midend_core::ir::HirBinaryOp;
        let i = || HirExpr::Var("i".to_string());
        let body = vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("i".to_string()),
                rhs: HirExpr::Const(0, u32_ty()),
            },
            HirStmt::While {
                origin: Default::default(),
                cond: HirExpr::Binary {
                    op: HirBinaryOp::Lt,
                    lhs: Box::new(i()),
                    rhs: Box::new(HirExpr::Const(300_000, u32_ty())),
                    ty: NirType::Bool,
                },
                body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("i".to_string()),
                    rhs: HirExpr::Binary {
                        op: HirBinaryOp::Add,
                        lhs: Box::new(i()),
                        rhs: Box::new(HirExpr::Const(1, u32_ty())),
                        ty: u32_ty(),
                    },
                }],
            },
            HirStmt::Return(Some(i()), Default::default()),
        ];
        let run = run_hir(&body, &[], &[local("i")], &[], &World::default())
            .expect("a 300k-iteration loop terminates within the step fuel");
        assert_eq!(run.ret, Some(300_000));
    }

    /// `x = f(7); return x + g(x);`: both calls are recorded with their
    /// sites and arguments, and each returns what the world says the nth
    /// call returns.
    #[test]
    fn calls_are_recorded_in_order_and_return_the_stubbed_values() {
        let call = |site: u64, target: &str, arg: HirExpr| HirExpr::Call {
            origin: Some(CallOrigin {
                instruction_address: site,
                pcode_sequence: 0,
            }),
            target: target.to_string(),
            args: vec![arg],
            ty: u32_ty(),
        };
        let body = vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".to_string()),
                rhs: call(0x100, "f", HirExpr::Const(7, u32_ty())),
            },
            HirStmt::Return(
                Some(HirExpr::Binary {
                    op: fission_midend_core::ir::HirBinaryOp::Add,
                    lhs: Box::new(HirExpr::Var("x".to_string())),
                    rhs: Box::new(call(0x108, "g", HirExpr::Var("x".to_string()))),
                    ty: u32_ty(),
                }),
                Default::default(),
            ),
        ];
        let returns = |n: usize| [10u64, 20][n];
        let world = World {
            call_return: Some(&returns),
            ..World::default()
        };
        let run = run_hir(&body, &[], &[local("x")], &[], &world).expect("run");
        assert_eq!(run.ret, Some(30));
        assert_eq!(
            run.calls,
            vec![
                CallEvent {
                    site: Some(0x100),
                    target: "f".to_string(),
                    args: vec![7],
                    arg_bits: vec![32],
                },
                CallEvent {
                    site: Some(0x108),
                    target: "g".to_string(),
                    args: vec![10],
                    arg_bits: vec![32],
                },
            ]
        );
        // Control: without a call model the same body is refused.
        assert!(run_hir(&body, &[], &[local("x")], &[], &World::default()).is_err());
    }

    fn call_at(site: u64, target: &str) -> HirExpr {
        HirExpr::Call {
            origin: Some(CallOrigin {
                instruction_address: site,
                pcode_sequence: 0,
            }),
            target: target.to_string(),
            args: vec![],
            ty: u32_ty(),
        }
    }

    fn binary(op: fission_midend_core::ir::HirBinaryOp, lhs: HirExpr, rhs: HirExpr) -> HirExpr {
        HirExpr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: u32_ty(),
        }
    }

    /// `return 0 && f();` and `return 1 || f();`: the right operand never
    /// runs in C, so the call is not made and does not take a stub result.
    #[test]
    fn logical_operators_short_circuit_before_a_call() {
        use fission_midend_core::ir::HirBinaryOp::{LogicalAnd, LogicalOr};
        let returns = |n: usize| 7 + n as u64;
        let world = World {
            call_return: Some(&returns),
            ..World::default()
        };
        for (op, left, value) in [(LogicalAnd, 0, 0), (LogicalOr, 1, 1)] {
            let body = vec![HirStmt::Return(
                Some(binary(
                    op,
                    HirExpr::Const(left, u32_ty()),
                    call_at(0x100, "f"),
                )),
                Default::default(),
            )];
            let run = run_hir(&body, &[], &[], &[], &world).expect("run");
            assert_eq!(run.ret, Some(value));
            assert!(run.calls.is_empty(), "{op:?}: {:?}", run.calls);
        }
        // Control: when the left operand does not decide, the call runs.
        let body = vec![HirStmt::Return(
            Some(binary(
                LogicalAnd,
                HirExpr::Const(1, u32_ty()),
                call_at(0x100, "f"),
            )),
            Default::default(),
        )];
        assert_eq!(
            run_hir(&body, &[], &[], &[], &world)
                .expect("run")
                .calls
                .len(),
            1
        );
    }

    /// `x % d` where `d` is not zero but is zero at the width the two
    /// operands meet (`0x1_0000_0000` held in a 32-bit `unsigned`): refused,
    /// where it panicked.
    #[test]
    fn a_divisor_that_is_zero_at_the_operand_width_is_refused() {
        for op in [
            fission_midend_core::ir::HirBinaryOp::Mod,
            fission_midend_core::ir::HirBinaryOp::Div,
        ] {
            let body = vec![HirStmt::Return(
                Some(binary(
                    op,
                    HirExpr::Const(5, u32_ty()),
                    HirExpr::Const(0x1_0000_0000, u32_ty()),
                )),
                Default::default(),
            )];
            let outcome = std::panic::catch_unwind(|| {
                run_hir(&body, &[], &[], &[], &World::default()).is_err()
            });
            assert_eq!(outcome.ok(), Some(true), "{op:?}");
        }
    }

    /// A wider divisor is not narrowed to the dividend: C converts both to
    /// the wider type, so `5u % 0x100000000ull` is 5 and `5u / ...` is 0.
    /// Narrowing made it a division by zero; a wider divisor that is not a
    /// multiple of 2^32 would have divided by the wrong number.
    #[test]
    fn a_wider_divisor_divides_at_its_own_width() {
        let wide = NirType::Int {
            bits: 64,
            signed: false,
        };
        for (op, want) in [
            (fission_midend_core::ir::HirBinaryOp::Mod, 5),
            (fission_midend_core::ir::HirBinaryOp::Div, 0),
        ] {
            let body = vec![HirStmt::Return(
                Some(binary(
                    op,
                    HirExpr::Const(5, u32_ty()),
                    HirExpr::Const(0x1_0000_0003, wide.clone()),
                )),
                Default::default(),
            )];
            let got = run_hir(&body, &[], &[], &[], &World::default())
                .expect("run")
                .ret;
            assert_eq!(got, Some(want), "{op:?}");
        }
    }

    /// `return f() == 7;` needs the call's type to compare at; it used to be
    /// refused as an expression whose type cannot be inferred.
    #[test]
    fn a_call_result_has_the_type_the_call_declares() {
        let returns = |_| 7;
        let world = World {
            call_return: Some(&returns),
            ..World::default()
        };
        let body = vec![HirStmt::Return(
            Some(binary(
                fission_midend_core::ir::HirBinaryOp::Eq,
                call_at(0x100, "f"),
                HirExpr::Const(7, u32_ty()),
            )),
            Default::default(),
        )];
        assert_eq!(
            run_hir(&body, &[], &[], &[], &world).expect("run").ret,
            Some(1)
        );
    }

    /// A call with no machine call instruction behind it (a user p-code op)
    /// is refused: the machine never stops there, so stubbing it would shift
    /// every later call's stub result.
    #[test]
    fn a_call_without_a_machine_call_instruction_is_refused() {
        let returns = |_| 0;
        let world = World {
            call_return: Some(&returns),
            ..World::default()
        };
        let pseudo = HirExpr::Call {
            origin: None,
            target: "user_op".to_string(),
            args: vec![],
            ty: u32_ty(),
        };
        assert!(
            run_hir(
                &[HirStmt::Expr(pseudo, Default::default())],
                &[],
                &[],
                &[],
                &world
            )
            .is_err()
        );
        // Control: the same call with an instruction behind it is stubbed.
        assert!(
            run_hir(
                &[HirStmt::Expr(call_at(0x100, "f"), Default::default())],
                &[],
                &[],
                &[],
                &world
            )
            .is_ok()
        );
    }

    /// `if (g) return 1; return 0;` with `g` a 32-bit global holding 0 next to
    /// one holding 1: the read is four bytes, as declared. Reading a global
    /// with no declared type as eight bytes made this branch taken.
    #[test]
    fn a_global_is_read_at_its_declared_width() {
        let image_byte = |addr: u64| Some(if addr == 0x5004 { 1 } else { 0 });
        let globals: HashMap<String, u64> = [("g".to_string(), 0x5000)].into_iter().collect();
        let types: HashMap<String, NirType> = [("g".to_string(), u32_ty())].into_iter().collect();
        let body = vec![
            HirStmt::If {
                origin: Default::default(),
                cond: HirExpr::Var("g".to_string()),
                then_body: vec![HirStmt::Return(
                    Some(HirExpr::Const(1, u32_ty())),
                    Default::default(),
                )],
                else_body: vec![],
            },
            HirStmt::Return(Some(HirExpr::Const(0, u32_ty())), Default::default()),
        ];
        let world = World {
            backing: Some(&image_byte),
            globals: Some(&globals),
            global_types: Some(&types),
            ..World::default()
        };
        assert_eq!(
            run_hir(&body, &[], &[], &[], &world).expect("run").ret,
            Some(0)
        );
        // Control: with no declared type the read is refused, not guessed.
        let untyped = World {
            global_types: None,
            ..world
        };
        assert!(run_hir(&body, &[], &[], &[], &untyped).is_err());
    }

    /// `*p = 1; exit(0); return 5;`: the run stops at the call that does not
    /// return, as the machine's does, and keeps the store made before it.
    #[test]
    fn a_call_that_does_not_return_ends_the_run_and_keeps_earlier_stores() {
        let returns = |_| 0;
        let sites: std::collections::BTreeSet<u64> = [0x200].into_iter().collect();
        let body = vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::Const(0x6000, u32_ty())),
                    ty: u32_ty(),
                },
                rhs: HirExpr::Const(1, u32_ty()),
            },
            HirStmt::Expr(call_at(0x200, "exit"), Default::default()),
            HirStmt::Return(Some(HirExpr::Const(5, u32_ty())), Default::default()),
        ];
        let world = World {
            call_return: Some(&returns),
            no_return_sites: Some(&sites),
            ..World::default()
        };
        let run = run_hir(&body, &[], &[], &[], &world).expect("run");
        assert!(run.ended_in_no_return);
        assert_eq!(run.ret, None);
        assert_eq!(run.writes.get(&0x6000), Some(&1));
        // Control: a call that returns lets the body go on to its return.
        let returning = World {
            no_return_sites: None,
            ..world
        };
        let run = run_hir(&body, &[], &[], &[], &returning).expect("run");
        assert!(!run.ended_in_no_return);
        assert_eq!(run.ret, Some(5));
    }

    #[test]
    fn signed_sub_64_div_mod_and_mixed_sign_eq_ne_use_operand_width() {
        let i32_ty = || NirType::Int {
            bits: 32,
            signed: true,
        };
        let i64_ty = || NirType::Int {
            bits: 64,
            signed: true,
        };
        let eval_one =
            |op: fission_midend_core::ir::HirBinaryOp, l: HirExpr, r: HirExpr, ty: NirType| {
                let body = vec![HirStmt::Return(
                    Some(HirExpr::Binary {
                        op,
                        lhs: Box::new(l),
                        rhs: Box::new(r),
                        ty,
                    }),
                    Default::default(),
                )];
                run_hir(&body, &[], &[], &[], &World::default())
                    .expect("run")
                    .ret
            };

        // Signed 32-bit div/mod when operands come from unsigned-stored u32 bit patterns
        // (`0xFFFF_FFFF` -> `-1` as i32) or trigger 32-bit `i32::MIN / -1` without panicking.
        assert_eq!(
            eval_one(
                fission_midend_core::ir::HirBinaryOp::Div,
                HirExpr::Const(-6, u32_ty()),
                HirExpr::Const(2, u32_ty()),
                i32_ty(),
            ),
            Some(-3)
        );
        assert_eq!(
            eval_one(
                fission_midend_core::ir::HirBinaryOp::Mod,
                HirExpr::Const(-7, u32_ty()),
                HirExpr::Const(4, u32_ty()),
                i32_ty(),
            ),
            Some(-3)
        );
        assert_eq!(
            eval_one(
                fission_midend_core::ir::HirBinaryOp::Div,
                HirExpr::Const(i64::MIN, i64_ty()),
                HirExpr::Const(-1, i64_ty()),
                i64_ty(),
            ),
            Some(i64::MIN)
        );

        // A wider right operand: C converts both to it, so `(int)-1` is
        // `-1LL`, not `0xFFFFFFFFLL`, and the comparison is false. Masking
        // to the left operand's width called it true.
        assert_eq!(
            eval_one(
                fission_midend_core::ir::HirBinaryOp::Eq,
                HirExpr::Const(-1, i32_ty()),
                HirExpr::Const(0xFFFF_FFFF, i64_ty()),
                NirType::Bool,
            ),
            Some(0)
        );
        assert_eq!(
            eval_one(
                fission_midend_core::ir::HirBinaryOp::Lt,
                HirExpr::Const(0xFFFF_FFFFu32 as i64, u32_ty()),
                HirExpr::Const(
                    0x1_0000_0000,
                    NirType::Int {
                        bits: 64,
                        signed: false
                    }
                ),
                NirType::Bool,
            ),
            Some(1),
            "0xFFFFFFFFu < 0x100000000ull"
        );
        assert_eq!(
            eval_one(
                fission_midend_core::ir::HirBinaryOp::SLt,
                HirExpr::Const(5, i32_ty()),
                HirExpr::Const(0x1_0000_0000, i64_ty()),
                NirType::Bool,
            ),
            Some(1),
            "5 < 0x100000000LL"
        );

        // Mixed signed/unsigned 32-bit equality compares masked 32-bit values (`-1_i32 == 0xFFFF_FFFF_u32`).
        assert_eq!(
            eval_one(
                fission_midend_core::ir::HirBinaryOp::Eq,
                HirExpr::Const(-1, i32_ty()),
                HirExpr::Const(0xFFFF_FFFFu32 as i64, u32_ty()),
                NirType::Bool,
            ),
            Some(1)
        );
        assert_eq!(
            eval_one(
                fission_midend_core::ir::HirBinaryOp::Ne,
                HirExpr::Const(-1, i32_ty()),
                HirExpr::Const(0xFFFF_FFFFu32 as i64, u32_ty()),
                NirType::Bool,
            ),
            Some(0)
        );
    }

    /// `bump(&x)` hands a callee the whole object; `*(&x + i)` can name any
    /// byte beside it. Only the second makes the locals around `x` part of
    /// the frame the tree reads.
    #[test]
    fn an_address_that_is_not_a_whole_call_argument_reaches_the_frame() {
        let addr = || HirExpr::AddressOfLocal("x".to_string());
        let call = HirStmt::Expr(
            HirExpr::Call {
                origin: None,
                target: "bump".to_string(),
                args: vec![addr()],
                ty: u32_ty(),
            },
            Default::default(),
        );
        assert!(!hir_local_addresses_reach_frame(&[call], &[local("x")]));

        let indexed = HirStmt::Return(
            Some(HirExpr::Load {
                ptr: Box::new(add(addr(), var("i"), u32_ty())),
                ty: u32_ty(),
            }),
            Default::default(),
        );
        assert!(hir_local_addresses_reach_frame(&[indexed], &[local("x")]));

        let stored = assign("p", addr());
        assert!(hir_local_addresses_reach_frame(&[stored], &[local("x")]));
    }

    /// A declared local the body reads and never assigns holds a value from
    /// outside the tree; one it assigns first, or declares with a value, does
    /// not.
    #[test]
    fn a_local_only_read_is_read_unassigned() {
        let func = HirFunction {
            name: "f".to_string(),
            params: vec![],
            locals: vec![local("never"), local("first")],
            body: vec![
                assign("first", HirExpr::Const(1, u32_ty())),
                HirStmt::Return(
                    Some(add(var("never"), var("first"), u32_ty())),
                    Default::default(),
                ),
            ],
            ..HirFunction::default()
        };
        assert_eq!(hir_read_unassigned_locals(&func), vec!["never".to_string()]);
    }

    /// `return rax;` in a function nobody reads a result from: the register
    /// is not evaluated, so one nothing bound is no error; a call in the
    /// returned expression still happens.
    #[test]
    fn a_returned_value_nobody_observes_is_not_evaluated() {
        let read = [HirStmt::Return(Some(var("rax")), Default::default())];
        assert!(interpret_hir(&read, &[], &[], &[]).is_err());
        assert_eq!(
            interpret_hir_discarding_return(&read, &[], &[], &[]).expect("value is discarded"),
            None
        );

        let call = [HirStmt::Return(
            Some(HirExpr::Call {
                origin: None,
                target: "user_op".to_string(),
                args: vec![],
                ty: u32_ty(),
            }),
            Default::default(),
        )];
        assert!(
            interpret_hir_discarding_return(&call, &[], &[], &[]).is_err(),
            "the call is still made, and a stub-less call is refused"
        );
    }
}

#[cfg(test)]
mod free_names_tests {
    use super::*;
    use fission_midend_core::ir::{HirExpr, HirFunction, HirLValue, HirStmt, NirType};

    #[test]
    fn test_free_names_typed_ast_visitor() {
        let func = HirFunction {
            body: vec![
                // Assigned local temporary: should NOT be in free_names
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("uVar1".to_string()),
                    rhs: HirExpr::Const(
                        10,
                        NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    ),
                },
                // Read of free variable "RBX" (e.g. caller saved register)
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("uVar2".to_string()),
                    rhs: HirExpr::Var("RBX".to_string()),
                },
                HirStmt::Return(Some(HirExpr::Var("uVar1".to_string())), Default::default()),
            ],
            params: Vec::new(),
            locals: Vec::new(),
            ..Default::default()
        };

        let free = hir_free_names(&func);
        assert_eq!(free, vec!["RBX".to_string()]);
    }
}

#[cfg(test)]
mod typed_fp_expression_tests {
    use super::*;
    use fission_midend_core::ir::{HirBinaryOp, HirExpr, HirFunction, HirStmt, NirBinding};
    use fission_midend_prehir::{
        PreHirBinaryOp, PreHirBinding, PreHirExpr, PreHirFunction, PreHirStmt,
    };

    #[test]
    fn both_tree_interpreters_use_fp_multiplication_and_numeric_return_cast() {
        let int = NirType::Int {
            bits: 32,
            signed: true,
        };
        let float = NirType::Float { bits: 32 };
        let hir = HirFunction {
            params: vec![NirBinding {
                name: "x".into(),
                ty: int.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            return_type: int.clone(),
            body: vec![HirStmt::Return(
                Some(HirExpr::Binary {
                    op: HirBinaryOp::Mul,
                    lhs: Box::new(HirExpr::Cast {
                        ty: float.clone(),
                        expr: Box::new(HirExpr::Var("x".into())),
                    }),
                    rhs: Box::new(HirExpr::Const(1.5f32.to_bits() as i64, float.clone())),
                    ty: float.clone(),
                }),
                Default::default(),
            )],
            ..HirFunction::default()
        };
        let pre = PreHirFunction {
            params: vec![PreHirBinding {
                name: "x".into(),
                ty: int.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            return_type: int,
            body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Mul,
                    lhs: Box::new(PreHirExpr::Cast {
                        ty: float.clone(),
                        expr: Box::new(PreHirExpr::Var("x".into())),
                    }),
                    rhs: Box::new(PreHirExpr::Const(1.5f32.to_bits() as i64, float.clone())),
                    ty: float,
                }),
                Default::default(),
            )],
            ..PreHirFunction::default()
        };
        let world = World::default();
        assert_eq!(
            hir::run_typed_scalar(&hir, &[-300], &world).unwrap().ret,
            Some(-450)
        );
        assert_eq!(
            prehir::run_typed_scalar(&pre, &[-300], &world).unwrap().ret,
            Some(-450)
        );
        assert!(run_hir(&hir.body, &hir.params, &hir.locals, &[-300], &world).is_err());
        assert!(run_prehir(&pre.body, &pre.params, &pre.locals, &[-300], &world).is_err());
    }

    #[test]
    fn typed_tree_records_zero_valued_load_bytes_without_writes() {
        let fp = NirType::Float { bits: 32 };
        let ptr = NirType::Ptr(Box::new(fp.clone()));
        let hir = HirFunction {
            return_type: fp.clone(),
            params: vec![NirBinding {
                name: "p".into(),
                ty: ptr,
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            body: vec![HirStmt::Return(
                Some(HirExpr::Load {
                    ptr: Box::new(HirExpr::Var("p".into())),
                    ty: fp,
                }),
                Default::default(),
            )],
            ..HirFunction::default()
        };
        let image = [(0x1000, 0), (0x1001, 0), (0x1002, 0), (0x1003, 0)];
        let world = World {
            image: &image,
            ..World::default()
        };
        let run = hir::run_typed_scalar(&hir, &[0x1000], &world).unwrap();
        assert_eq!(run.ret, Some(0));
        assert!(run.writes.is_empty());
        assert_eq!(
            run.reads.into_iter().collect::<Vec<_>>(),
            [0x1000, 0x1001, 0x1002, 0x1003]
        );
    }

    #[test]
    fn float_negative_zero_does_not_take_the_true_branch() {
        let float = NirType::Float { bits: 32 };
        let int = NirType::Int {
            bits: 32,
            signed: true,
        };
        let hir = HirFunction {
            return_type: int.clone(),
            body: vec![HirStmt::Return(
                Some(HirExpr::Select {
                    cond: Box::new(HirExpr::Const((-0.0f32).to_bits() as i64, float)),
                    then_expr: Box::new(HirExpr::Const(1, int.clone())),
                    else_expr: Box::new(HirExpr::Const(2, int.clone())),
                    ty: int,
                }),
                Default::default(),
            )],
            ..HirFunction::default()
        };
        assert_eq!(
            hir::run_typed_scalar(&hir, &[], &World::default())
                .unwrap()
                .ret,
            Some(2)
        );
    }
}

#[cfg(test)]
mod explicit_vector_admission_tests {
    use super::*;
    use fission_midend_core::ir::{HirExpr, HirFunction, HirStmt};
    use fission_midend_core::vector::{LaneType, VectorType};

    #[test]
    fn scalar_evaluator_refuses_vector_type_even_if_it_fits_in_i64() {
        let ty = NirType::Vector(VectorType::new(LaneType::I8, 8).unwrap());
        let function = HirFunction {
            return_type: ty.clone(),
            body: vec![HirStmt::Return(
                Some(HirExpr::Const(0, ty)),
                Default::default(),
            )],
            ..Default::default()
        };
        assert!(hir::run_typed_scalar(&function, &[], &World::default()).is_err());
        assert!(hir::interpret_function(&function, &[]).is_err());
    }
}
