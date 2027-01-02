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

            fn aggregate_or_scalar_stride(ty: &NirType, env: &SymEnv) -> LowerResult<u64> {
                match ty {
                    NirType::Aggregate { size, .. } => {
                        if *size == 0 {
                            return Err(LowerSymError::UnsupportedConstruct(
                                "lower_sym: zero-sized aggregate element stride".to_string(),
                            ));
                        }
                        Ok(u64::from(*size))
                    }
                    _ => Ok(u64::from(checked_width(ty, env)?.div_ceil(8).clamp(1, 8))),
                }
            }

            fn eval_field_base_address(
                base: &$Expr,
                env: &SymEnv,
                guard: &SymExpr,
                memory: &SharedMemory,
            ) -> LowerResult<SymExpr> {
                if matches!(infer_ty(base, env)?, NirType::Ptr(_)) {
                    return eval_address(base, env, guard, memory);
                }
                match base {
                    $Expr::Index {
                        base: arr_base,
                        index,
                        elem_ty,
                    } => {
                        let address = eval_address(arr_base, env, guard, memory)?;
                        let (i, i_ty) = eval_typed(index, env, guard)?;
                        let i = convert(i, &i_ty, &address_ty(memory), env)?;
                        let stride = aggregate_or_scalar_stride(elem_ty, env)?;
                        let scaled = SymExpr::Mul(
                            Box::new(i),
                            Box::new(SymExpr::Const {
                                val: stride,
                                size: memory.pointer_bits(),
                            }),
                        );
                        Ok(SymExpr::new_add(address, scaled))
                    }
                    $Expr::Load { ptr, .. } => eval_address(ptr, env, guard, memory),
                    $Expr::FieldAccess {
                        base: inner,
                        offset,
                        ..
                    } => {
                        let address = eval_field_base_address(inner, env, guard, memory)?;
                        Ok(offset_address(address, *offset as i64, memory))
                    }
                    _ => Err(LowerSymError::UnsupportedConstruct(
                        "lower_sym: member access on a non-pointer base (a struct value)"
                            .to_string(),
                    )),
                }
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
                        let address = eval_field_base_address(base, env, guard, memory)?;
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
                        let signed_op = is_signed(ty);
                        let common_bits = cmp_bits;
                        // The divisor must be a literal that is neither zero
                        // nor (for a signed operation) minus one. The concrete
                        // tier traps on a zero divisor and the solver's
                        // division is total, and `MIN / -1` overflows; with a
                        // literal neither can occur, so the two agree on
                        // every input. Anything else is refused, as before.
                        let divisor = printed_literal(rhs)
                            .and_then(|_| {
                                held_literal(&r, env, &r_ty, r_signed, common_bits)
                            })
                            .ok_or_else(|| {
                                LowerSymError::UnsupportedConstruct(
                                    "lower_sym: Div/Mod by a value that is not a literal -- the \
                                     concrete tier traps on a zero divisor and the solver's \
                                     division is total, see crate::scalar_semantics"
                                        .to_string(),
                                )
                            })?;
                        let all_ones = crate::scalar_semantics::mask(common_bits);
                        if divisor == 0 || (signed_op && divisor == all_ones) {
                            return Err(LowerSymError::UnsupportedConstruct(
                                "lower_sym: Div/Mod by a literal zero (a trap) or, signed, minus \
                                 one (an overflow) -- refused"
                                    .to_string(),
                            ));
                        }
                        // The node's (width, signedness) must be the one C's
                        // usual arithmetic conversions give the printed
                        // operands; otherwise the printed code does not mean
                        // this node, and the concrete tier refuses it too.
                        let c_type = |expr: &$Expr, ty: &NirType| match printed_literal(expr) {
                            Some(value) => crate::eval::printed_const_type(value),
                            None => ty.clone(),
                        };
                        // A literal the printer writes with another value than
                        // the node holds (a sign bit alone in an odd width, a
                        // value read through a narrower type) divides by
                        // something else in the printed code.
                        let reads_as_held = |expr: &$Expr, lowered: &SymExpr, ty: &NirType, signed: bool| {
                            match printed_literal(expr) {
                                None => true,
                                Some(printed) => held_literal(lowered, env, ty, signed, common_bits)
                                    .is_some_and(|held| {
                                        (printed as u64 & crate::scalar_semantics::mask(common_bits))
                                            == held
                                    }),
                            }
                        };
                        if !reads_as_held(lhs, &l, &l_ty, l_signed)
                            || !reads_as_held(rhs, &r, &r_ty, r_signed)
                        {
                            return Err(LowerSymError::UnsupportedConstruct(
                                "lower_sym: Div/Mod by a literal the printer writes with a \
                                 different value than the node holds -- refused"
                                    .to_string(),
                            ));
                        }
                        let c_conversion = crate::eval::divmod_operand_type(
                            &c_type(lhs, &l_ty),
                            &c_type(rhs, &r_ty),
                        );
                        if c_conversion != Some((common_bits, signed_op)) || !matches!(ty, NirType::Int { .. }) {
                            return Err(LowerSymError::UnsupportedConstruct(
                                "lower_sym: Div/Mod whose printed operand conversions differ \
                                 from the node's width and signedness -- refused"
                                    .to_string(),
                            ));
                        }
                        // Both operands meet at `common_bits`, each extended
                        // by its own signedness; the operation is signed or
                        // unsigned as the *result* type says (the contract
                        // the concrete interpreter implements); the quotient
                        // or remainder is then converted to the result type.
                        let a = cmp(l, l_signed, l_bits)?;
                        let b = SymExpr::Const { val: divisor, size: common_bits };
                        let out = match (op, signed_op) {
                            ($BinaryOp::Div, false) => SymExpr::Udiv(Box::new(a), Box::new(b)),
                            ($BinaryOp::Div, true) => SymExpr::Sdiv(Box::new(a), Box::new(b)),
                            (_, false) => SymExpr::Urem(Box::new(a), Box::new(b)),
                            (_, true) => SymExpr::Srem(Box::new(a), Box::new(b)),
                        };
                        convert_bits(out, common_bits, signed_op, ty, env)?
                    }
                })
            }

            /// The literal `expr` as the printer reads it, if it is one: a
            /// constant, or a cast of a constant to its own type.
            fn printed_literal(expr: &$Expr) -> Option<i64> {
                match expr {
                    $Expr::Const(value, ty @ NirType::Int { .. }) => {
                        Some(crate::eval::printed_const(*value, ty))
                    }
                    $Expr::Cast { ty, expr } => match &**expr {
                        $Expr::Const(_, inner) if inner == ty => printed_literal(expr),
                        _ => None,
                    },
                    _ => None,
                }
            }

            /// The value of the constant `lowered` at `common_bits`, extended
            /// by its own signedness as the concrete tier holds it, or `None`
            /// when it is not a plain constant of `ty`'s width.
            fn held_literal(
                lowered: &SymExpr,
                env: &SymEnv,
                ty: &NirType,
                signed: bool,
                common_bits: u32,
            ) -> Option<u64> {
                let SymExpr::Const { val, size } = lowered else {
                    return None;
                };
                let own_bits = checked_ty(ty, env).ok()?.0;
                if *size != own_bits || *size > common_bits {
                    return None;
                }
                let own_mask = crate::scalar_semantics::mask(*size);
                let raw = *val & own_mask;
                let negative = signed && raw & (1u64 << (*size - 1)) != 0;
                Some(if negative {
                    raw | (crate::scalar_semantics::mask(common_bits) & !own_mask)
                } else {
                    raw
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

pub(super) use define_lower_sym;
