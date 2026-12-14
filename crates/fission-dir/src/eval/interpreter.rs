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
                address_bits: Option<u32>,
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
                    let addr = if self.address_bits == Some(32) {
                        u64::from(addr as u32)
                    } else {
                        addr
                    };
                    let n = bytes_for(bits);
                    // The typed tier reports a read footprint; one that wraps
                    // the address space has no meaningful footprint. The
                    // integer tiers keep their wrapping reads.
                    if self.reads.borrow().is_some() {
                        addr.checked_add(u64::from(n)).ok_or_else(|| anyhow::anyhow!("interp: memory read wraps address space"))?;
                    }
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
                        reads.extend((0..n).map(|i| addr.wrapping_add(u64::from(i))));
                    }
                    Ok(raw as i64)
                }

                fn write(&mut self, addr: u64, bits: u32, value: Value) {
                    let addr = if self.address_bits == Some(32) {
                        u64::from(addr as u32)
                    } else {
                        addr
                    };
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

                fn read_bytes(&self, addr: u64, count: usize) -> Result<Vec<u8>> {
                    let mut out = Vec::with_capacity(count);
                    let mut offset = 0usize;
                    while offset < count {
                        let chunk = (count - offset).min(8);
                        let raw =
                            self.read(addr.wrapping_add(offset as u64), (chunk * 8) as u32)? as u64;
                        out.extend_from_slice(&raw.to_le_bytes()[..chunk]);
                        offset += chunk;
                    }
                    Ok(out)
                }

                fn write_bytes(&mut self, addr: u64, bytes: &[u8]) {
                    let mut offset = 0usize;
                    while offset < bytes.len() {
                        let chunk = (bytes.len() - offset).min(8);
                        let mut buf = [0u8; 8];
                        buf[..chunk].copy_from_slice(&bytes[offset..offset + chunk]);
                        self.write(
                            addr.wrapping_add(offset as u64),
                            (chunk * 8) as u32,
                            u64::from_le_bytes(buf) as i64,
                        );
                        offset += chunk;
                    }
                }
            }

            /// Bytes a value of `bits` occupies, rounded up and capped at 8.
            fn bytes_for(bits: u32) -> u32 {
                bits.div_ceil(8).clamp(1, 8)
            }

            /// Total bytes occupied by a value of `bits` (unclamped, for wide objects).
            fn wide_bytes_for(bits: u32) -> usize {
                bits.div_ceil(8).max(1) as usize
            }

            struct Env<'w> {
                values: HashMap<String, Value>,
                wide_values: HashMap<String, Vec<u8>>,
                ptr_ty: NirType,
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
                fn width(&self, ty: &NirType) -> u32 {
                    width_of(if matches!(ty, NirType::Ptr(_)) {
                        &self.ptr_ty
                    } else {
                        ty
                    })
                }

                /// Full storage bit width of `ty` for memory copy operations,
                /// honoring multi-word `Aggregate { size, .. }` and `> 64`-bit
                /// integer types (whereas scalar arithmetic still uses [`width`]).
                fn storage_bits(&self, ty: &NirType) -> u32 {
                    match ty {
                        NirType::Aggregate { size, .. } if *size > 0 => {
                            size.saturating_mul(8)
                        }
                        _ => self.width(ty),
                    }
                }

                fn normalize(&self, raw: Value, ty: &NirType) -> Value {
                    normalize(
                        raw,
                        if matches!(ty, NirType::Ptr(_)) {
                            &self.ptr_ty
                        } else {
                            ty
                        },
                    )
                }

                fn address(&self, raw: Value) -> Value {
                    normalize(raw, &self.ptr_ty)
                }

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
                        return Ok(self.normalize(
                            self.mem.borrow().read(addr, self.width(ty))?,
                            ty,
                        ));
                    }
                    if let Some(v) = self.values.get(name) {
                        return Ok(*v);
                    }
                    if let Some(addr) = self.global(name) {
                        // Its declaration's width: guessing eight bytes for a
                        // 32-bit global read its neighbour into the value.
                        let ty = self.ty(name)?;
                        return Ok(self.normalize(
                            self.mem.borrow().read(addr, self.width(ty))?,
                            ty,
                        ));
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
                        let bits = self.types.get(name).map_or(64, |ty| self.width(ty));
                        self.mem.borrow_mut().write(addr, bits, v);
                        return;
                    }
                    // Overwrite in place: allocating the name again on every
                    // assignment to a variable that already has a value is
                    // pure overhead.
                    if let Some(slot) = self.values.get_mut(name) {
                        *slot = v;
                        self.wide_values.remove(name);
                        return;
                    }
                    self.wide_values.remove(name);
                    self.values.insert(name.to_string(), v);
                }

                fn set_wide(&mut self, name: &str, bytes: &[u8]) {
                    if let Some(addr) = self.local_address(name) {
                        self.mem.borrow_mut().write_bytes(addr, bytes);
                        return;
                    }
                    let mut low = [0u8; 8];
                    let chunk = bytes.len().min(8);
                    low[..chunk].copy_from_slice(&bytes[..chunk]);
                    self.values
                        .insert(name.to_string(), u64::from_le_bytes(low) as i64);
                    self.wide_values.insert(name.to_string(), bytes.to_vec());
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
                    $Expr::PtrOffset { .. } => Ok(&env.ptr_ty),
                    // `p[i]` is the element, as the printer writes it.
                    $Expr::Index { elem_ty, .. } => Ok(elem_ty),
                    $Expr::Call { ty, .. } => Ok(ty),
                    $Expr::AddressOfGlobal(_) | $Expr::AddressOfLocal(_) => Ok(&env.ptr_ty),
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
                        let stride = wide_bytes_for(env.storage_bits(elem_ty)) as i64;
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

            /// `expr` converted to `to` as C converts a value: numerically
            /// when either side is floating, by the target's width (and the
            /// guest pointer width) otherwise.
            fn eval_as(expr: &$Expr, to: &NirType, env: &Env) -> Result<Value> {
                // The integer tier rejected every floating tree statically
                // (`reject_float_tree`); keep its conversion a plain
                // normalization instead of re-deriving operand types.
                if env.typed_return.is_none() {
                    return Ok(env.normalize(eval_expr(expr, env)?, to));
                }
                ensure_float_enabled(to, env)?;
                let value = eval_expr(expr, env)?;
                match infer_ty(expr, env) {
                    Ok(from) if fp::is_float(from) || fp::is_float(to) => fp::convert(value, from, to),
                    Ok(_) => Ok(env.normalize(value, to)),
                    Err(err) if fp::is_float(to) => Err(err),
                    Err(_) => Ok(env.normalize(value, to)),
                }
            }

            fn eval_truth(expr: &$Expr, env: &Env) -> Result<bool> {
                let value = eval_expr(expr, env)?;
                if env.typed_return.is_none() {
                    return Ok(value != 0);
                }
                match infer_ty(expr, env) {
                    Ok(ty) => fp::truth(value, ty),
                    Err(_) => Ok(value != 0),
                }
            }

            fn eval_address(expr: &$Expr, env: &Env) -> Result<Value> {
                anyhow::ensure!(
                    env.typed_return.is_none() || !infer_ty(expr, env).is_ok_and(fp::is_float),
                    "interp: floating value used as an address or index"
                );
                eval_expr(expr, env)
            }

            fn eval_expr(expr: &$Expr, env: &Env) -> Result<Value> {
                // Per-node type checks belong to the typed tier only: the
                // integer tier refused floating trees before running, and
                // re-inferring every node's type doubled its cost.
                if env.typed_return.is_some()
                    && let Ok(ty) = infer_ty(expr, env)
                {
                    ensure_float_enabled(ty, env)?;
                }
                match expr {
                    $Expr::Var(name) => env.get(name),
                    $Expr::Const(v, ty) => Ok(env.normalize(*v, ty)),
                    $Expr::Cast { ty, expr } => eval_as(expr, ty, env),
                    $Expr::Unary { op, expr, ty } => {
                        let v = eval_expr(expr, env)?;
                        if env.typed_return.is_some()
                            && let Ok(from) = infer_ty(expr, env)
                        {
                            if fp::is_float(from) {
                                return match op {
                                    $UnaryOp::Neg => fp::negate(v, from, ty),
                                    $UnaryOp::Not => {
                                        anyhow::ensure!(!fp::is_float(ty), "interp: logical not has floating result");
                                        Ok(env.normalize(i64::from(!fp::truth(v, from)?), ty))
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
                        Ok(env.normalize(raw, ty))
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
                        Ok(env.normalize(env.mem.borrow().read(addr, env.width(ty))?, ty))
                    }
                    $Expr::PtrOffset { base, offset } => {
                        Ok(env.address(eval_address(base, env)?.wrapping_add(*offset)))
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
                        let stride = wide_bytes_for(env.storage_bits(elem_ty)) as i64;
                        let i = eval_address(index, env)?;
                        let addr = (eval_address(base, env)?).wrapping_add(i.wrapping_mul(stride));
                        Ok(env.normalize(
                            env.mem.borrow().read(addr as u64, env.width(elem_ty))?,
                            elem_ty,
                        ))
                    }
                    $Expr::FieldAccess {
                        base, offset, ty, ..
                    } => {
                        if !matches!(infer_ty(base, env)?, NirType::Ptr(_)) {
                            bail!("interp: member access on a non-pointer base (a struct value)");
                        }
                        let addr = (eval_address(base, env)?).wrapping_add(*offset as i64);
                        Ok(env.normalize(env.mem.borrow().read(addr as u64, env.width(ty))?, ty))
                    }
                    $Expr::AddressOfGlobal(name) => env.global(name).map(|a| env.address(a as i64)).ok_or_else(|| {
                        anyhow::anyhow!("interp: no address for global '{name}'")
                    }),
                    $Expr::AddressOfLocal(name) => {
                        env.local_address(name).map(|a| env.address(a as i64)).ok_or_else(|| {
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
                            env.typed_return.is_none()
                                || (!fp::is_float(ty) && !args.iter().any(|arg| infer_ty(arg, env).is_ok_and(fp::is_float))),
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
                            .map(|arg| infer_ty(arg, env).map(|ty| env.width(ty)).unwrap_or(64))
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
                        Ok(env.normalize(call_return(n) as i64, ty))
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
                let bits = env.width(infer_ty(&args[0], env)?).clamp(1, 64);
                Ok(env.normalize(op.apply(l as u64, r as u64, bits) as i64, ty))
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
                    let left = match env.typed_return.as_ref().map(|_| infer_ty(lhs, env)) {
                        Some(Ok(ty)) => fp::truth(l, ty)?,
                        _ => l != 0,
                    };
                    let truth = match op {
                        $BinaryOp::LogicalAnd => left && eval_truth(rhs, env)?,
                        _ => left || eval_truth(rhs, env)?,
                    };
                    anyhow::ensure!(!fp::is_float(ty), "interp: logical operation has floating result");
                    return Ok(env.normalize(i64::from(truth), ty));
                }
                let r = eval_expr(rhs, env)?;
                let lty = infer_ty(lhs, env)?;
                let typed = env.typed_return.is_some();
                if typed
                    && (fp::is_float(lty)
                        || infer_ty(rhs, env).is_ok_and(fp::is_float)
                        || fp::is_float(ty))
                {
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
                let operand_bits = env.width(lty).clamp(1, 64);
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
                        .map(|ty| env.width(ty).clamp(1, 64))
                        .map_or(operand_bits, |rhs_bits| rhs_bits.max(operand_bits))
                } else {
                    operand_bits
                };

                // An IR result type is not a C operand cast. Where C's usual
                // arithmetic conversions would give another quotient or
                // remainder than this node's signedness does, this run cannot
                // vouch for the printed code.
                if matches!(op, $BinaryOp::Div | $BinaryOp::Mod) {
                    // A constant prints as a bare decimal (the printer drops a
                    // cast to the constant's own type), so C reads and types it
                    // by its value, not by the IR type it carries.
                    fn printed_literal(expr: &$Expr) -> Option<i64> {
                        match expr {
                            $Expr::Const(value, ty @ NirType::Int { .. }) => {
                                Some(super::printed_const(*value, ty))
                            }
                            $Expr::Cast { ty, expr } => match &**expr {
                                $Expr::Const(_, inner) if inner == ty => printed_literal(expr),
                                _ => None,
                            },
                            _ => None,
                        }
                    }
                    let (lhs_literal, rhs_literal) = (printed_literal(lhs), printed_literal(rhs));
                    let c_type = |expr: &$Expr, literal: Option<i64>| -> Result<NirType> {
                        Ok(match literal {
                            Some(value) => super::printed_const_type(value),
                            None => infer_ty(expr, env)?.clone(),
                        })
                    };
                    let (bits, signed) = super::divmod_operand_type(
                        &c_type(lhs, lhs_literal)?,
                        &c_type(rhs, rhs_literal)?,
                    )
                    .ok_or_else(|| anyhow::anyhow!("interp: unsupported division operand type"))?;
                    if !matches!(ty, NirType::Int { .. }) {
                        bail!("interp: unsupported division result type");
                    }
                    // `None` for a zero divisor, which the division reports.
                    let apply = |a: i64, b: i64, bits: u32, signed: bool| -> Option<i64> {
                        if unsigned_masked(b, bits) == 0 {
                            return None;
                        }
                        let (x, y) = if signed {
                            (sign_extend_i128(a, bits), sign_extend_i128(b, bits))
                        } else {
                            (
                                unsigned_masked(a, bits) as i128,
                                unsigned_masked(b, bits) as i128,
                            )
                        };
                        let value = if matches!(op, $BinaryOp::Div) {
                            x / y
                        } else {
                            x % y
                        };
                        Some(normalize(value as i64, ty))
                    };
                    if let Some(held) = apply(l, r, common_bits, is_signed(ty))
                        && apply(
                            lhs_literal.unwrap_or(l),
                            rhs_literal.unwrap_or(r),
                            bits,
                            signed,
                        ) != Some(held)
                    {
                        bail!("interp: division/remainder signedness disagrees with C operand conversions");
                    }
                }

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
                        let count_bits = env.width(infer_ty(rhs, env)?).clamp(1, 64);
                        let count = unsigned_masked(r, count_bits);
                        let width = operand_bits.max(env.width(ty).clamp(1, 64));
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
                Ok(env.normalize(raw, ty))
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

            fn eval_wide_bytes(
                expr: &$Expr,
                byte_count: usize,
                env: &Env,
            ) -> Result<Option<Vec<u8>>> {
                match expr {
                    $Expr::Load { ptr, ty }
                        if wide_bytes_for(env.storage_bits(ty)) >= byte_count =>
                    {
                        let addr = eval_expr(ptr, env)? as u64;
                        Ok(Some(env.mem.borrow().read_bytes(addr, byte_count)?))
                    }
                    $Expr::Index {
                        base,
                        index,
                        elem_ty,
                    } if wide_bytes_for(env.storage_bits(elem_ty)) >= byte_count => {
                        let stride = wide_bytes_for(env.storage_bits(elem_ty)) as i64;
                        let i = eval_expr(index, env)?;
                        let addr = (eval_expr(base, env)?).wrapping_add(i.wrapping_mul(stride));
                        Ok(Some(env.mem.borrow().read_bytes(addr as u64, byte_count)?))
                    }
                    $Expr::FieldAccess { base, offset, ty, .. }
                        if wide_bytes_for(env.storage_bits(ty)) >= byte_count =>
                    {
                        if !matches!(infer_ty(base, env)?, NirType::Ptr(_)) {
                            bail!("interp: member access on a non-pointer base (a struct value)");
                        }
                        let addr = (eval_expr(base, env)?).wrapping_add(*offset as i64);
                        Ok(Some(env.mem.borrow().read_bytes(addr as u64, byte_count)?))
                    }
                    $Expr::AggregateCopy { src, .. } => {
                        let addr = eval_expr(src, env)? as u64;
                        Ok(Some(env.mem.borrow().read_bytes(addr, byte_count)?))
                    }
                    $Expr::Var(name) => {
                        if let Some(addr) = env.local_address(name) {
                            return Ok(Some(env.mem.borrow().read_bytes(addr, byte_count)?));
                        }
                        if let Some(buf) = env.wide_values.get(name)
                            && buf.len() >= byte_count
                        {
                            return Ok(Some(buf[..byte_count].to_vec()));
                        }
                        if let Some(addr) = env.global(name) {
                            return Ok(Some(env.mem.borrow().read_bytes(addr, byte_count)?));
                        }
                        Ok(None)
                    }
                    $Expr::Cast { ty, expr }
                        if wide_bytes_for(env.storage_bits(ty)) >= byte_count =>
                    {
                        eval_wide_bytes(expr, byte_count, env)
                    }
                    $Expr::Select {
                        cond,
                        then_expr,
                        else_expr,
                        ty,
                    } if wide_bytes_for(env.storage_bits(ty)) >= byte_count => {
                        if eval_expr(cond, env)? != 0 {
                            eval_wide_bytes(then_expr, byte_count, env)
                        } else {
                            eval_wide_bytes(else_expr, byte_count, env)
                        }
                    }
                    _ => Ok(None),
                }
            }

            fn exec_stmt<'s>(stmt: &'s $Stmt, env: &mut Env) -> Result<Flow<'s>> {
                charge(env)?;
                match stmt {
                    $Stmt::Assign { lhs, rhs, .. } => {
                        // Stores go to memory; only a plain variable falls
                        // through to the environment below.
                        if let Some((addr, ty)) = eval_store_target(lhs, env)? {
                            let bits = env.storage_bits(ty);
                            if bits > 64
                                && let Some(bytes) =
                                    eval_wide_bytes(rhs, wide_bytes_for(bits), env)?
                            {
                                env.mem.borrow_mut().write_bytes(addr, &bytes);
                                return Ok(Flow::Normal);
                            }
                            let v = eval_as(rhs, ty, env)?;
                            env.mem.borrow_mut().write(addr, env.width(ty), v);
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
                        if let Some(ty) = env.types.get(name.as_str()).cloned() {
                            let bits = env.storage_bits(&ty);
                            if bits > 64
                                && let Some(bytes) =
                                    eval_wide_bytes(rhs, wide_bytes_for(bits), env)?
                            {
                                if let Some(addr) = env.global(name) {
                                    env.mem.borrow_mut().write_bytes(addr, &bytes);
                                } else {
                                    env.set_wide(name, &bytes);
                                }
                                return Ok(Flow::Normal);
                            }
                            let v = eval_as(rhs, &ty, env)?;
                            if let Some(addr) = env.global(name) {
                                env.mem.borrow_mut().write(addr, env.width(&ty), v);
                                return Ok(Flow::Normal);
                            }
                            env.set(name, v);
                            return Ok(Flow::Normal);
                        }
                        let ty = match env.ty(name) {
                            Ok(ty) => ty.clone(),
                            Err(_) => infer_ty(rhs, env)?.clone(),
                        };
                        let bits = env.storage_bits(&ty);
                        if bits > 64
                            && let Some(bytes) = eval_wide_bytes(rhs, wide_bytes_for(bits), env)?
                        {
                            if let Some(addr) = env.global(name) {
                                env.mem.borrow_mut().write_bytes(addr, &bytes);
                                env.types.insert(name.clone(), ty);
                                return Ok(Flow::Normal);
                            }
                            env.types.insert(name.clone(), ty);
                            env.set_wide(name, &bytes);
                            return Ok(Flow::Normal);
                        }
                        let v = eval_as(rhs, &ty, env)?;
                        if let Some(addr) = env.global(name) {
                            env.mem.borrow_mut().write(addr, env.width(&ty), v);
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

            // Vector lanes are refused here too: the integer tier would
            // otherwise carry them as one i64 (the typed tier refuses them
            // where reached).
            // A static check, not a reached-expression check: sampled integer
            // inputs may never take a branch with an FP operation. Reporting
            // those samples as equivalent would be just as misleading as
            // interpreting the FP operation as an integer (#2091).
            fn reject_float_tree(
                body: &[$Stmt],
                params: &[$Binding],
                locals: &[$Binding],
                global_types: Option<&std::collections::HashMap<String, NirType>>,
            ) -> Result<()> {
                let is_float = |ty: &NirType| matches!(ty, NirType::Float { .. } | NirType::Vector(_));
                if params.iter().chain(locals).any(|b| is_float(&b.ty)) {
                    bail!("interp: floating-point value (or vector lanes) is unsupported");
                }
                let float_global = |name: &str| {
                    global_types
                        .and_then(|types| types.get(name))
                        .is_some_and(is_float)
                        && !params.iter().chain(locals).any(|b| b.name == name)
                };
                if params.iter().chain(locals).any(|binding| {
                    binding.initializer.as_ref().is_some_and(|expr| {
                        expr_has_float(expr, &float_global)
                    })
                }) || body.iter().any(|stmt| stmt_has_float(stmt, &float_global))
                {
                    bail!("interp: floating-point expression (or vector lanes) is unsupported");
                }
                Ok(())
            }

            fn expr_has_float(expr: &$Expr, float_global: &impl Fn(&str) -> bool) -> bool {
                let is_float = |ty: &NirType| matches!(ty, NirType::Float { .. } | NirType::Vector(_));
                let child = |e: &$Expr| expr_has_float(e, float_global);
                match expr {
                    $Expr::Var(name) => float_global(name),
                    $Expr::Const(_, ty) => is_float(ty),
                    $Expr::Cast { ty, expr } | $Expr::Unary { ty, expr, .. } => {
                        is_float(ty) || child(expr)
                    }
                    $Expr::Binary { lhs, rhs, ty, .. } => {
                        is_float(ty) || child(lhs) || child(rhs)
                    }
                    $Expr::Select { cond, then_expr, else_expr, ty } => {
                        is_float(ty) || child(cond) || child(then_expr) || child(else_expr)
                    }
                    $Expr::Call { args, ty, .. } => is_float(ty) || args.iter().any(child),
                    $Expr::Load { ptr, ty } => is_float(ty) || child(ptr),
                    $Expr::FieldAccess { base, ty, .. } => is_float(ty) || child(base),
                    $Expr::Index { base, index, elem_ty } => {
                        is_float(elem_ty) || child(base) || child(index)
                    }
                    $Expr::PtrOffset { base, .. } => child(base),
                    $Expr::AggregateCopy { src, .. } => child(src),
                    $Expr::AddressOfGlobal(_) | $Expr::AddressOfLocal(_) => false,
                }
            }

            fn stmt_has_float(stmt: &$Stmt, float_global: &impl Fn(&str) -> bool) -> bool {
                let is_float = |ty: &NirType| matches!(ty, NirType::Float { .. } | NirType::Vector(_));
                let expr = |e: &$Expr| expr_has_float(e, float_global);
                let body_has_float = |body: &[$Stmt]| {
                    body.iter().any(|s| stmt_has_float(s, float_global))
                };
                match stmt {
                    $Stmt::Assign { lhs, rhs, .. } => {
                        let lhs_float = match lhs {
                            $LValue::Var(name) => float_global(name),
                            $LValue::Deref { ptr, ty } => is_float(ty) || expr(ptr),
                            $LValue::FieldAccess { base, ty, .. } => is_float(ty) || expr(base),
                            $LValue::Index { base, index, elem_ty } => {
                                is_float(elem_ty) || expr(base) || expr(index)
                            }
                        };
                        lhs_float || expr(rhs)
                    }
                    $Stmt::Expr(e, _) | $Stmt::VaStart { va_list: e, .. } => expr(e),
                    $Stmt::Return(e, _) => e.as_ref().is_some_and(expr),
                    $Stmt::Block(body) => body_has_float(body),
                    $Stmt::Switch { expr: e, cases, default, .. } => {
                        expr(e) || cases.iter().any(|c| body_has_float(&c.body))
                            || body_has_float(default)
                    }
                    $Stmt::If { cond, then_body, else_body, .. } => {
                        expr(cond) || body_has_float(then_body) || body_has_float(else_body)
                    }
                    $Stmt::While { cond, body, .. } | $Stmt::DoWhile { cond, body, .. } => {
                        expr(cond) || body_has_float(body)
                    }
                    $Stmt::For { init, cond, update, body, .. } => {
                        init.as_ref().is_some_and(|s| stmt_has_float(s, float_global))
                            || cond.as_ref().is_some_and(expr)
                            || update.as_ref().is_some_and(|s| stmt_has_float(s, float_global))
                            || body_has_float(body)
                    }
                    $Stmt::Label(_) | $Stmt::Goto(_) | $Stmt::Break | $Stmt::Continue => false,
                }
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
                // The typed entry point models scalar IEEE values and refuses
                // what it cannot model where it is reached; only the integer
                // tier needs the static refusal (#2091).
                if typed_return.is_none() {
                    reject_float_tree(body, params, locals, world.global_types)?;
                }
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
                    address_bits: world.address_bits,
                    undefined: world.undefined_frame.cloned(),
                    reads: RefCell::new(typed_return.is_some().then(std::collections::BTreeSet::new)),
                    ..Memory::default()
                };
                for (addr, byte) in image {
                    mem.put(*addr, *byte, false);
                }
                let mut env = Env {
                    values: HashMap::default(),
                    wide_values: HashMap::default(),
                    ptr_ty: if world.address_bits == Some(32) {
                        NirType::Int {
                            bits: 32,
                            signed: false,
                        }
                    } else {
                        PTR_TY
                    },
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
                    env.types.insert(name.clone(), env.ptr_ty.clone());
                    let value = env.address(*v);
                    env.values.insert(name.clone(), value);
                }
                if let Some(ty) = typed_return {
                    ensure_float_enabled(ty, &env)?;
                }
                for (p, a) in params.iter().zip(args) {
                    ensure_float_enabled(&p.ty, &env)?;
                    env.types.insert(p.name.clone(), p.ty.clone());
                    let value = env.normalize(*a, &p.ty);
                    env.values.insert(p.name.clone(), value);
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
                let reads = env.mem.borrow_mut().reads.take().unwrap_or_default();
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

pub(super) use define_interp;
