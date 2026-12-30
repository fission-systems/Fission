//! Context-aware expression and lvalue printing (struct field access, cast
//! elision, compound assignment).

use super::*;

/// HIR-only: drop identity / pure widening casts that add noise without helping
/// humans. NIR profile never calls this.
///
/// The result stands for the cast: it carries the cast's signedness, so a
/// consumer that needs more than the bare operand says still casts.
fn try_elide_hir_cast(
    ty: &NirType,
    expr: &HirExpr,
    depth: usize,
    ctx: &PrintCtx<'_>,
) -> Option<Printed> {
    let signed = match ty {
        NirType::Int { signed, .. } => Some(*signed),
        _ => None,
    };
    let bits = match ty {
        NirType::Int { bits, .. } => Some(*bits),
        _ => None,
    };
    // A declaration narrower than the cast keeps its own extension: the cast
    // never asked for one at that width.
    let as_cast = |mut printed: Printed| {
        if let (Some(value), Some(signed)) = (&mut printed.scalar, signed)
            && Some(value.width) == bits
        {
            value.sign = Some(signed);
        }
        printed
    };
    // (T)x where x already has type T (via var decl) → print x
    if let HirExpr::Var(name) = expr {
        if let Some(vt) = ctx.var_types.get(name.as_str()) {
            if *vt == ty {
                return Some(as_cast(print_typed(expr, depth + 1, ctx)));
            }
        }
    }
    // `(int)` over a 32-bit operation the IR tags unsigned, when C computes it
    // as `int` already: the conversion changes nothing.
    if matches!(
        ty,
        NirType::Int {
            bits: 32,
            signed: true
        }
    ) && matches!(
        expr,
        HirExpr::Binary {
            ty: NirType::Int {
                bits: 32,
                signed: false
            },
            ..
        } | HirExpr::Unary {
            ty: NirType::Int {
                bits: 32,
                signed: false
            },
            ..
        } | HirExpr::Select {
            ty: NirType::Int {
                bits: 32,
                signed: false
            },
            ..
        }
    ) {
        let printed = print_typed(expr, depth + 1, ctx);
        if printed.scalar.is_some_and(|value| value.c == CInt::INT) {
            return Some(printed.with(ctx.node_scalar(ty)));
        }
    }
    // (T)const when const already typed as T
    if let HirExpr::Const(_, cty) = expr {
        if cty == ty {
            return Some(print_typed(expr, depth + 1, ctx));
        }
    }
    // (T)(T)x → peel one layer
    if let HirExpr::Cast {
        ty: inner_ty,
        expr: inner,
    } = expr
    {
        if inner_ty == ty {
            return try_elide_hir_cast(ty, inner, depth, ctx).or_else(|| {
                Some(print_typed(
                    &HirExpr::Cast {
                        ty: ty.clone(),
                        expr: inner.clone(),
                    },
                    depth,
                    ctx,
                ))
            });
        }
    }
    // (ulonglong)(uint)x / nested same-family integer casts → drop the inner
    // cast when outer is wider unsigned and inner is already an integer
    // cast/var. The outer cast stays: it sets the width the surrounding
    // operator works in, and `(unsigned __int128)(ulonglong)x * k` printed
    // as `x * k` is a 64-bit multiply.
    if let (
        NirType::Int {
            bits: outer_bits,
            signed: false,
        },
        HirExpr::Cast {
            ty:
                NirType::Int {
                    bits: inner_bits,
                    signed: false,
                },
            expr: inner,
        },
    ) = (ty, expr)
    {
        // Eliding both casts is safe only when the source is already
        // unsigned and no wider than the inner cast.  For a signed source,
        // `(u64)(u32)x` performs a required zero-extension at 32 bits;
        // printing just `x` would sign-extend a negative lane when it is
        // widened to 64 bits.  For a wider source the inner cast truncates.
        if *outer_bits >= *inner_bits
            && expr_unsigned_integer_width(inner, ctx).is_some_and(|bits| bits <= *inner_bits)
        {
            if *outer_bits == *inner_bits {
                let mut printed = print_typed(inner, depth + 1, ctx);
                if let Some(value) = &mut printed.scalar
                    && value.width < *outer_bits
                    && value.as_unsigned
                {
                    value.width = *outer_bits;
                    value.as_signed = true;
                }
                return Some(as_cast(printed));
            }
            return Some(print_typed(
                &HirExpr::Cast {
                    ty: ty.clone(),
                    expr: inner.clone(),
                },
                depth + 1,
                ctx,
            ));
        }
    }
    None
}

/// The width of `expr` when it is an unsigned integer, `None` otherwise.
pub(super) fn expr_unsigned_integer_width(expr: &HirExpr, ctx: &PrintCtx<'_>) -> Option<u32> {
    let ty = match expr {
        HirExpr::Var(name) => ctx.var_types.get(name.as_str()).copied(),
        HirExpr::Const(_, ty)
        | HirExpr::Cast { ty, .. }
        | HirExpr::Unary { ty, .. }
        | HirExpr::Binary { ty, .. }
        | HirExpr::Call { ty, .. }
        | HirExpr::Load { ty, .. }
        | HirExpr::FieldAccess { ty, .. }
        | HirExpr::Select { ty, .. } => Some(ty),
        HirExpr::Index { elem_ty, .. } => Some(elem_ty),
        HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::PtrOffset { .. }
        | HirExpr::AggregateCopy { .. } => None,
    }?;
    match ty {
        NirType::Int {
            bits,
            signed: false,
        } => Some(*bits),
        _ => None,
    }
}

pub(super) fn print_expr_with_ctx(expr: &HirExpr, ctx: &PrintCtx<'_>) -> String {
    print_expr_prec_ctx(expr, 0, 0, ctx)
}

pub(super) fn print_expr_prec_ctx(
    expr: &HirExpr,
    parent_prec: u8,
    depth: usize,
    ctx: &PrintCtx<'_>,
) -> String {
    print_typed(expr, depth, ctx).into_at(parent_prec)
}

/// An expression tested against zero: an `if`, a loop test or a `switch`.
pub(super) fn print_tested_expr(expr: &HirExpr, ctx: &PrintCtx<'_>) -> String {
    print_typed(expr, 0, ctx).for_value().into_at(0)
}

/// An address or a subscript: C extends it to pointer width by its own type.
fn for_address(printed: Printed, ctx: &PrintCtx<'_>) -> Printed {
    let pointer_bits = ctx.target.pointer_bits.unwrap_or(64);
    match printed.scalar {
        Some(value) if value.width < pointer_bits => printed.for_widening(),
        _ => printed.for_value(),
    }
}

/// The object of `.` or `->`, which bind tighter than a cast.
fn print_member_base(base: &HirExpr, depth: usize, ctx: &PrintCtx<'_>) -> String {
    let printed = print_typed(base, depth, ctx);
    let converted = printed.bytes.is_some();
    let text = printed.into_at(110);
    // A cast the printer elided (the variable is already declared with that
    // type) leaves a bare name, which needs no parentheses.
    let cast =
        matches!(base, HirExpr::Cast { .. }) && !crate::render::globals::is_c_identifier(&text);
    if converted || cast {
        format!("({text})")
    } else {
        text
    }
}

/// A pointer operand, printed the same way for a load and a store. The access
/// names its own pointer type, so a byte-stepped address needs no other.
pub(super) fn print_address(expr: &HirExpr, depth: usize, ctx: &PrintCtx<'_>) -> String {
    for_address(print_typed(expr, depth, ctx).unconverted(), ctx).into_at(0)
}

/// A subscript, printed the same way for a load and a store. It has to be an
/// integer, whatever the value was recovered as.
pub(super) fn print_subscript(index: &HirExpr, depth: usize, ctx: &PrintCtx<'_>) -> String {
    let printed = for_address(print_typed(index, depth, ctx), ctx);
    let declared = ctx.operand_prints_as_pointer(index);
    if let Some(bytes) = &printed.bytes {
        format!("(unsigned long long){}", bytes.at(110))
    } else if !declared && printed.pointer.is_some() {
        format!("(unsigned long long){}", printed.at(110))
    } else {
        let text = printed.into_at(0);
        if declared {
            format!("(unsigned long long){text}")
        } else {
            text
        }
    }
}

fn print_typed(expr: &HirExpr, depth: usize, ctx: &PrintCtx<'_>) -> Printed {
    print_demanded(expr, None, depth, ctx)
}

/// [`print_typed`] for a consumer that reads only the low `demand` bits.
fn print_demanded(
    expr: &HirExpr,
    demand: Option<u32>,
    depth: usize,
    ctx: &PrintCtx<'_>,
) -> Printed {
    if depth > MAX_PRINT_EXPR_DEPTH {
        return Printed::new(
            "0 /* [FISSION] RECURSION TOO DEEP (expression printer guard) */",
            u8::MAX,
        );
    }
    match expr {
        HirExpr::AddressOfLocal(name) => {
            Printed::new(format!("&{name}"), 110).pointing(Some(ctx.address_pointer(name)))
        }
        HirExpr::PtrOffset { base, offset } => {
            let base = print_typed(base, depth + 1, ctx);
            if *offset == 0 {
                Printed {
                    prec: 60,
                    scalar: None,
                    ..base
                }
            } else {
                let sign = if *offset > 0 { '+' } else { '-' };
                let text = format!(
                    "(uint8_t *)({}) {sign} {}",
                    base.into_at(0),
                    offset.unsigned_abs()
                );
                Printed::new(text, 60).pointing(Some(CPointer::bytes()))
            }
        }
        HirExpr::FieldAccess {
            base,
            field_name,
            ty,
            ..
        } => {
            let inner = print_member_base(base, depth + 1, ctx);
            let is_ptr = ctx.expr_is_pointer(base);
            let op = if is_ptr { "->" } else { "." };
            Printed::new(format!("{inner}{op}{field_name}"), 110)
                .with(ctx.node_scalar(ty))
                .pointing(type_pointer(ty))
        }
        HirExpr::AddressOfGlobal(name) => {
            if fission_midend_core::ir::is_string_literal_name(name) {
                Printed::new(print_literal_name(name), 120).pointing(literal_pointer(name))
            } else {
                Printed::new(format!("&{name}"), 110).pointing(Some(ctx.address_pointer(name)))
            }
        }
        HirExpr::Var(name) => Printed::new(print_literal_name(name), 120)
            .with(ctx.var_scalar(name))
            .pointing(ctx.var_pointer(name)),
        HirExpr::Const(value, ty) => {
            if !matches!(ty, NirType::Float { .. })
                && let Some(name) = ctx.constant_name(*value)
            {
                Printed::new(print_literal_name(name), 120).pointing(ctx.var_pointer(name))
            } else {
                let text = ctx
                    .address_constant_text(*value, ty)
                    .unwrap_or_else(|| print_const(*value, ty));
                let scalar = literal_scalar(&text, *value, ty);
                Printed::new(text, 120)
                    .with(scalar)
                    .pointing(type_pointer(ty))
            }
        }
        HirExpr::Cast { ty, expr } => {
            if let Some(pointer_diff) = print_pointer_diff_cast(ty, expr, depth, ctx) {
                return Printed::new(pointer_diff, u8::MAX).with(ctx.node_scalar(ty));
            }
            // HIR presentation: elide no-op / same-family widening casts when safe.
            if matches!(ctx.profile, PrintProfile::Hir) {
                if let Some(elided) = try_elide_hir_cast(ty, expr, depth, ctx) {
                    return elided;
                }
            }
            if matches!(ty, NirType::Ptr(_))
                && let HirExpr::Const(value, source_ty) = expr.as_ref()
                && source_ty == ty
            {
                let inner = ctx
                    .constant_name(*value)
                    .map(|name| print_literal_name(name).into_owned())
                    .unwrap_or_else(|| format!("0x{:x}", *value as u64));
                return Printed::new(format!("({}){inner}", print_type(ty)), 110)
                    .pointing(type_pointer(ty));
            }
            // If casting from a pointer type to a non-pointer integer type (e.g. (uint)ptr),
            // insert an intermediate (ulonglong) cast to avoid invalid C (pointer-to-int truncation
            // without going through a pointer-sized integer is UB/error in strict C11).
            let expr_is_ptr = ctx.expr_is_pointer(expr);
            let target_is_int = !matches!(ty, NirType::Ptr(_));
            let inner = widened_constant_literal(ty, expr).unwrap_or_else(|| {
                let demand = match ty {
                    NirType::Int { bits, .. } => Some(*bits),
                    _ => None,
                };
                let mut inner = print_demanded(expr, demand, depth + 1, ctx);
                // Converting a byte-stepped result again needs only its bytes.
                if !matches!(ty, NirType::Ptr(_)) {
                    inner = inner.unconverted();
                }
                // How a pointer widens past its own size is the compiler's
                // choice: a node typed as an integer says how.
                if inner.pointer.is_some()
                    && let NirType::Int { bits, .. } = ty
                    && *bits > ctx.target.pointer_bits.unwrap_or(64)
                    && let NirType::Int { signed, .. } = crate::render::expr_type(expr)
                {
                    inner = ctx.pointer_integer(inner, signed);
                }
                let inner = inner.extended_by(expr);
                // A widening, or a conversion to a float or a pointer, reads
                // the operand by its C type.
                let inner = match (ty, inner.scalar) {
                    (NirType::Int { bits, .. }, Some(_)) => inner.for_target(*bits),
                    (NirType::Bool, _) => inner.for_value(),
                    (NirType::Float { .. }, _) => inner.for_float(),
                    (NirType::Ptr(_), _) => for_address(inner, ctx),
                    _ => inner,
                };
                inner.into_at(110)
            });
            let spelled = if matches!(
                ty,
                NirType::Int {
                    bits: 8,
                    signed: true
                }
            ) && ctx.target.char_signed == Some(false)
            {
                "signed char".to_string()
            } else {
                print_type(ty)
            };
            let scalar = match ty {
                NirType::Int {
                    bits: 8,
                    signed: true,
                } if ctx.target.char_signed == Some(false) => Some(Scalar::held(
                    CInt {
                        bits: 8,
                        signed: Some(true),
                    },
                    8,
                    Some(true),
                )),
                _ => ctx.node_scalar(ty),
            };
            let text = if expr_is_ptr && target_is_int {
                format!("({spelled})(unsigned long long){inner}")
            } else {
                format!("({spelled}){inner}")
            };
            Printed::new(text, 110)
                .with(scalar)
                .pointing(type_pointer(ty))
        }
        HirExpr::Unary { op, expr, ty } => {
            let symbol = match op {
                HirUnaryOp::Neg => "-",
                HirUnaryOp::Not => "!",
                HirUnaryOp::BitNot => "~",
            };
            let (operand, scalar) = match op {
                HirUnaryOp::Not => (
                    print_typed(expr, depth + 1, ctx).for_value(),
                    Some(Scalar::flag_of(ty)),
                ),
                HirUnaryOp::Neg | HirUnaryOp::BitNot => negation(
                    *op,
                    ty,
                    demand,
                    print_demanded(expr, demand, depth + 1, ctx),
                ),
            };
            // C has no `-p` or `~p`.
            let pointer = matches!(op, HirUnaryOp::Neg | HirUnaryOp::BitNot)
                && (operand.pointer.is_some() || ctx.expr_is_pointer(expr));
            let operand = if pointer {
                operand.unconverted()
            } else {
                operand
            };
            let inner = separate_unary_minus(symbol, operand.into_at(110));
            if pointer {
                Printed::new(format!("{symbol}(unsigned long long){inner}"), 110)
            } else {
                Printed::new(format!("{symbol}{inner}"), 110).with(scalar)
            }
        }
        HirExpr::Binary { op, lhs, rhs, ty } => {
            print_binary_ctx(*op, lhs, rhs, ty, demand, depth, ctx).printed
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ty,
        } => {
            let prec = 20;
            // The conditional operator is right-associative: its condition
            // cannot itself be an unparenthesized conditional expression.
            let cond = print_typed(cond, depth + 1, ctx)
                .for_value()
                .into_at(prec + 1);
            let then_expr = print_typed(then_expr, depth + 1, ctx);
            let else_expr = print_typed(else_expr, depth + 1, ctx);
            let (then_expr, else_expr, scalar) = selection(ty, then_expr, else_expr);
            let pointer = match (&then_expr.pointer, &else_expr.pointer) {
                (Some(then), Some(other)) if then != other => Some(CPointer::unknown()),
                (then, other) => then.clone().or_else(|| other.clone()),
            };
            Printed::new(
                format!(
                    "{cond} ? {} : {}",
                    then_expr.into_at(prec),
                    else_expr.into_at(prec)
                ),
                prec,
            )
            .with(scalar)
            .pointing(pointer)
        }
        HirExpr::Call {
            target, args, ty, ..
        } => {
            let print_argument =
                |arg: &HirExpr| print_typed(arg, depth + 1, ctx).for_value().into_at(0);
            if is_printed_as_pointer_call(target, ctx.profile) && !args.is_empty() {
                let fn_ptr = print_expr_prec_ctx(&args[0], 0, depth + 1, ctx);
                // `args[0]` is the callee, so the real arguments start at 1 and
                // their parameter positions are shifted by one.
                let callee = callind_target_symbol(&args[0]);
                let remaining_args = args[1..]
                    .iter()
                    .enumerate()
                    .map(|(index, arg)| {
                        let printed = print_argument(arg);
                        match callee.as_deref() {
                            Some(callee) => annotate_enum_argument(callee, index, arg, printed),
                            None => printed,
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let ret_ty = match ty {
                    NirType::Unknown => "unsigned long long".to_string(),
                    other => {
                        let printed = print_type(other);
                        if printed.is_empty() || printed == "void" {
                            "unsigned long long".to_string()
                        } else {
                            printed
                        }
                    }
                };
                // An empty function-pointer parameter list is a C11
                // non-prototype type, so the call keeps its observed args
                // without asserting a signature that was not recovered.
                Printed::new(
                    format!("(({ret_ty} (*)())({fn_ptr}))({remaining_args})"),
                    120,
                )
                .with(ctx.node_scalar(ty))
                .pointing(type_pointer(ty))
            } else {
                let callee = target.clone();
                let target = print_callable_target(target, args, ty, Some(ctx));
                let args = args
                    .iter()
                    .enumerate()
                    .map(|(index, arg)| {
                        let printed = print_argument(arg);
                        annotate_enum_argument(&callee, index, arg, printed)
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                Printed::new(format!("{target}({args})"), 120)
                    .with(ctx.node_scalar(ty))
                    .pointing(type_pointer(ty))
            }
        }
        HirExpr::Load { ptr, ty } => {
            if let Some(name) = ctx.address_access_name(ptr, ty) {
                Printed::new(name, 120)
                    .with(ctx.object_scalar(name, ty))
                    .pointing(ctx.var_pointer(name))
            } else if ctx.simple_deref_target_matches_access(ptr, ty)
                && let Some(target) = peel_simple_deref_target(ptr)
            {
                Printed::new(format!("*{}", print_literal_name(target)), 110)
                    .with(ctx.pointee_scalar(target, ty))
                    .pointing(ctx.element_pointer(target))
            } else {
                let inner = print_address(ptr, depth + 1, ctx);
                Printed::new(format!("*({} *)({inner})", print_type(ty)), 110)
                    .with(ctx.node_scalar(ty))
                    .pointing(type_pointer(ty))
            }
        }
        HirExpr::Index {
            base,
            index,
            elem_ty,
        } => {
            let inner = print_expr_prec_ctx(base, 0, depth + 1, ctx);
            let index = print_subscript(index, depth + 1, ctx);
            let mut scalar = ctx.node_scalar(elem_ty);
            let mut pointer = type_pointer(elem_ty);
            let text = if matches!(elem_ty, NirType::Aggregate { .. }) {
                format!("(({} *)({inner}))[{index}]", print_type(elem_ty))
            } else {
                match base.as_ref() {
                    HirExpr::Var(name)
                        if !ctx.direct_var_has_aggregate_access_mismatch(name, elem_ty)
                            && !ctx.direct_var_has_scalar_access_width_mismatch(name, elem_ty)
                            && !ctx.float_access_through_integer_pointee(name, elem_ty) =>
                    {
                        scalar = ctx.pointee_scalar(name, elem_ty);
                        pointer = ctx.element_pointer(name);
                        format!("{}[{index}]", print_literal_name(name))
                    }
                    HirExpr::AddressOfGlobal(name) => {
                        pointer = ctx.element_pointer(name);
                        format!("{}[{index}]", print_literal_name(name))
                    }
                    _ => format!("(({} *)({inner}))[{index}]", print_type(elem_ty)),
                }
            };
            Printed::new(text, 120).with(scalar).pointing(pointer)
        }
        HirExpr::AggregateCopy { src, size } => {
            let inner = print_expr_prec_ctx(src, 0, depth + 1, ctx);
            Printed::new(
                format!("*({} *)({inner})", aggregate_type_name(*size, false)),
                110,
            )
        }
    }
}

/// How C reads the literal `text` printed for a constant of type `ty`.
fn literal_scalar(text: &str, value: i64, ty: &NirType) -> Option<Scalar> {
    match ty {
        NirType::Int { bits, signed } => Scalar::literal(text, value, *bits, *signed),
        NirType::Bool if matches!(value, 0 | 1) => Some(Scalar {
            literal: true,
            ..Scalar::flag()
        }),
        _ => None,
    }
}

/// A binary operator as printed, with the parts the compound form is built
/// from.
pub(super) struct BinaryPrint {
    pub(super) printed: Printed,
    pub(super) lhs: Printed,
    pub(super) rhs: Printed,
    /// The value before any narrowing wrap.
    pub(super) value: Option<Scalar>,
    /// The node is computed in bytes, which no compound form says.
    pub(super) in_bytes: bool,
}

fn print_binary_ctx(
    op: HirBinaryOp,
    lhs: &HirExpr,
    rhs: &HirExpr,
    ty: &NirType,
    demand: Option<u32>,
    depth: usize,
    ctx: &PrintCtx<'_>,
) -> BinaryPrint {
    let prec = binary_precedence(op);
    let rhs_parent_prec = binary_rhs_parent_precedence(op, rhs, prec + 1);
    let binding_ty = |name: &str| ctx.var_types.get(name).copied();
    let shift_binding_ty = |name: &str| {
        ctx.decl_int_types
            .get(name)
            .or_else(|| ctx.var_types.get(name).copied())
    };
    let operand_ty = |operand: &HirExpr| compare_operand_type(operand, binding_ty);
    // The operators whose low bits come from their operands' low bits pass the
    // demand on.
    let low_bits_only = matches!(
        op,
        HirBinaryOp::Add
            | HirBinaryOp::Sub
            | HirBinaryOp::Mul
            | HirBinaryOp::And
            | HirBinaryOp::Or
            | HirBinaryOp::Xor
            | HirBinaryOp::Shl
    );
    let demand = demand.filter(|_| low_bits_only);
    let print_operand = |operand: &HirExpr, demand: Option<u32>| {
        if rejects_pointer_operands(op)
            && let Some(numeric) = numeric_constant_text(operand, ctx)
        {
            let scalar = match operand {
                HirExpr::Const(value, ty) => literal_scalar(&numeric, *value, ty),
                HirExpr::Cast { ty, .. } => ctx.node_scalar(ty),
                _ => None,
            };
            return Printed::new(numeric, 110).with(scalar);
        }
        print_demanded(operand, demand, depth + 1, ctx)
    };
    let mut left = print_operand(lhs, demand);
    // A shift count is read whole.
    let mut right = print_operand(rhs, demand.filter(|_| op != HirBinaryOp::Shl));
    // The casts the node types alone call for, used where C's reading of an
    // operand is unknown.
    let by_node_type = || {
        let lhs_ty = if matches!(op, HirBinaryOp::Shl | HirBinaryOp::Shr) {
            shift_operand_type(lhs, shift_binding_ty)
        } else {
            operand_ty(lhs)
        };
        operand_casts(op, ty, [(lhs, &lhs_ty), (rhs, &operand_ty(rhs))])
    };
    let cast = |printed: Printed, name: Option<&str>| match name {
        Some(name) => printed.named_cast(name, ctx.target),
        None => printed,
    };
    // C takes no pointer for these, or reads one unsigned.
    let signed_read = match op {
        HirBinaryOp::Sar
        | HirBinaryOp::SLt
        | HirBinaryOp::SLe
        | HirBinaryOp::SGt
        | HirBinaryOp::SGe => Some(true),
        HirBinaryOp::Div | HirBinaryOp::Mod => {
            Some(matches!(ty, NirType::Int { signed: true, .. }))
        }
        HirBinaryOp::Mul
        | HirBinaryOp::And
        | HirBinaryOp::Or
        | HirBinaryOp::Xor
        | HirBinaryOp::Shl
        | HirBinaryOp::Shr => Some(false),
        _ => None,
    };
    if let Some(signed) = signed_read {
        let refused = rejects_pointer_operands(op);
        left = ctx.integer_operand(lhs, left, refused, signed);
        right = ctx.integer_operand(rhs, right, refused, signed);
    }
    // Pointer plus pointer, and pointer minus pointer of unrelated
    // types, are both things C will not do. One side becomes an
    // integer and the operation keeps the meaning the machine gave it.
    // C subtracts an integer from a pointer and one pointer from
    // another, but never a pointer from an integer -- so a pointer on
    // the right of `-` always has to become one. Addition is
    // commutative and only pointer *plus pointer* is out of bounds.
    let mut rhs_cast = ctx.operand_prints_as_pointer(rhs)
        && (matches!(op, HirBinaryOp::Sub)
            || (matches!(op, HirBinaryOp::Add) && ctx.operand_prints_as_pointer(lhs)));
    // A right side that is an integer in the result is converted here, before
    // the node is typed, so that the operator above reads the type C gives the
    // node: the pointer of `integer - pointer`, and a node narrower than a
    // pointer added to or taken from one.
    let integer_side = matches!(ty, NirType::Int { .. })
        && right.pointer.is_some()
        && match op {
            HirBinaryOp::Sub if left.pointer.is_none() => true,
            HirBinaryOp::Add | HirBinaryOp::Sub => {
                left.pointer.is_some() && ctx.narrow_node(rhs).is_some()
            }
            _ => false,
        };
    if integer_side || rhs_cast && left.pointer.is_none() {
        right = ctx.operand_integer(rhs, right, false);
        if let NirType::Int { bits, .. } = ty {
            right = widen_operand(right, *bits);
        }
        rhs_cast = false;
    }
    let value = match op {
        HirBinaryOp::Add
        | HirBinaryOp::Sub
        | HirBinaryOp::Mul
        | HirBinaryOp::And
        | HirBinaryOp::Or
        | HirBinaryOp::Xor => {
            let ([l, r], value) = arithmetic(op, ty, demand, [left, right]);
            (left, right) = (l, r);
            value
        }
        HirBinaryOp::Div | HirBinaryOp::Mod => {
            let (l, r, value) = division(ty, left, right);
            (left, right) = (l, r);
            value
        }
        HirBinaryOp::Shl => {
            let [name, _] = by_node_type();
            // The node types' cast names a wider type to shift in. The operand
            // is extended to its own width first, as the IR does.
            if let Some(wider) = name.and_then(|name| ctx.target.declared_int(name))
                && left.scalar.is_some_and(|value| value.width < wider.bits)
            {
                left = left.for_widening();
            }
            // A count that may reach the demanded bits needs the whole width.
            let demand = demand.filter(|_| count_below(rhs, 32));
            left = left_shifted(ty, demand, cast(left, name));
            right = right.for_value();
            left_shift_value(ty, demand, left.scalar)
        }
        HirBinaryOp::Shr | HirBinaryOp::Sar => {
            right = right.for_value();
            if left.scalar.is_some() {
                let (l, value) = right_shifted(op, ty, left, rhs);
                left = l;
                value
            } else {
                let [name, _] = by_node_type();
                left = cast(left, name);
                None
            }
        }
        HirBinaryOp::LogicalAnd | HirBinaryOp::LogicalOr => {
            left = left.for_value();
            right = right.for_value();
            Some(Scalar::flag_of(ty))
        }
        HirBinaryOp::Eq
        | HirBinaryOp::Ne
        | HirBinaryOp::Lt
        | HirBinaryOp::Le
        | HirBinaryOp::Gt
        | HirBinaryOp::Ge
        | HirBinaryOp::SLt
        | HirBinaryOp::SLe
        | HirBinaryOp::SGt
        | HirBinaryOp::SGe => {
            untyped_constant_takes_width(lhs, &mut left, &right);
            untyped_constant_takes_width(rhs, &mut right, &left);
            if left.scalar.is_some() && right.scalar.is_some() {
                (left, right) = comparison(op, left.extended_by(lhs), right.extended_by(rhs));
            } else {
                let [lhs_name, rhs_name] = by_node_type();
                left = cast(left, lhs_name);
                right = cast(right, rhs_name);
            }
            Some(Scalar::flag_of(ty))
        }
    };

    let mut lhs_str = left.at(prec);
    let mut rhs_str = right.at(rhs_parent_prec);

    // `if (local_4 == 258)` where local_4 holds WaitForSingleObject's
    // result: name the literal after the group that return carries.
    // Only equality, because a group member is a distinct value rather
    // than a threshold -- `< WAIT_TIMEOUT` would read as an ordering
    // the constants do not have.
    if matches!(op, HirBinaryOp::Eq | HirBinaryOp::Ne) {
        if let Some(named) = ctx.name_compared_constant(lhs, rhs) {
            rhs_str = format!("{rhs_str} /* {named} */");
        } else if let Some(named) = ctx.name_compared_constant(rhs, lhs) {
            lhs_str = format!("{lhs_str} /* {named} */");
        }
    }

    if rhs_cast {
        rhs_str = format!("(unsigned long long){rhs_str}");
    }
    let mut pointer = None;
    // Address arithmetic on a global or local is in bytes, while C
    // steps `&g` / `&v` by the declared size of the variable (a whole
    // array can print as one wide scalar). A declared pointer is stepped
    // by `byte_step`.
    if matches!(op, HirBinaryOp::Add | HirBinaryOp::Sub) {
        match ctx.byte_step(op, ty, (lhs, &left), (rhs, &right), rhs_cast) {
            Step::Bytes(printed) => {
                return BinaryPrint {
                    printed,
                    lhs: left,
                    rhs: right,
                    value: None,
                    in_bytes: true,
                };
            }
            Step::Keep(kept) => pointer = kept,
        }
        lhs_str = as_byte_address(lhs, lhs_str);
        rhs_str = as_byte_address(rhs, rhs_str);
    }

    let printed = if matches!(op, HirBinaryOp::Shr | HirBinaryOp::Shl) {
        let (rendered, precedence) = if let Some(count) = width_minus_shift_count(rhs) {
            let count_str = print_expr_prec_ctx(count, 60, depth + 1, ctx);
            (
                format!(
                    "{count_str} == 0 ? 0 : {lhs_str} {} {rhs_str}",
                    print_binary_op(op)
                ),
                20,
            )
        } else {
            (format!("{lhs_str} {} {rhs_str}", print_binary_op(op)), prec)
        };
        if op == HirBinaryOp::Shl {
            let narrow = matches!(ty, NirType::Int { bits, .. } if *bits > 0 && *bits < 32);
            let (rendered, precedence) = wrap_narrow_shift_left(rendered, ty, precedence);
            let scalar = if narrow { ctx.node_scalar(ty) } else { value };
            Printed::new(rendered, precedence).with(scalar)
        } else {
            Printed::new(rendered, precedence).with(value)
        }
    } else {
        Printed::new(format!("{lhs_str} {} {rhs_str}", print_binary_op(op)), prec)
            .with(value)
            .pointing(pointer)
    };
    BinaryPrint {
        printed,
        lhs: left,
        rhs: right,
        value,
        in_bytes: false,
    }
}

/// A constant the builder left untyped (the zero of a sign test) has no width
/// of its own: it takes the other operand's.
fn untyped_constant_takes_width(expr: &HirExpr, printed: &mut Printed, other: &Printed) {
    if printed.scalar.is_none()
        && let HirExpr::Const(value, NirType::Unknown) = expr
        && let Some(other) = other.scalar
    {
        printed.scalar = Scalar::literal(&printed.text, *value, other.width, true);
    }
}

/// `printed`, stepping by bytes when it is the address of a global or local.
/// A string literal is already a `char` array, and an operand that was turned
/// into an integer no longer starts with `&`.
pub(super) fn as_byte_address(expr: &HirExpr, printed: String) -> String {
    match expr {
        HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_) if printed.starts_with('&') => {
            format!("(uint8_t *){printed}")
        }
        _ => printed,
    }
}

pub(super) fn print_pointer_diff_cast(
    cast_ty: &NirType,
    expr: &HirExpr,
    depth: usize,
    ctx: &PrintCtx<'_>,
) -> Option<String> {
    if !matches!(cast_ty, NirType::Int { .. } | NirType::Bool) {
        return None;
    }
    let HirExpr::Binary {
        op: HirBinaryOp::Sub,
        lhs,
        rhs,
        ..
    } = expr
    else {
        return None;
    };
    if !ctx.expr_is_pointer(lhs) || !ctx.expr_is_pointer(rhs) {
        return None;
    }
    let lhs = print_expr_prec_ctx(lhs, 0, depth + 1, ctx);
    let rhs = print_expr_prec_ctx(rhs, 0, depth + 1, ctx);
    Some(format!(
        "({})((uint8_t *)({lhs}) - (uint8_t *)({rhs}))",
        print_type(cast_ty)
    ))
}

pub(super) fn print_lvalue_ctx(lhs: &HirLValue, depth: usize, ctx: &PrintCtx<'_>) -> String {
    if depth > MAX_PRINT_EXPR_DEPTH {
        return "/* [FISSION] RECURSION TOO DEEP */".to_string();
    }
    match lhs {
        HirLValue::Var(name) => name.clone(),
        HirLValue::FieldAccess {
            base, field_name, ..
        } => {
            let inner = print_member_base(base, depth + 1, ctx);
            let is_ptr = ctx.expr_is_pointer(base);
            let op = if is_ptr { "->" } else { "." };
            format!("{inner}{op}{field_name}")
        }
        HirLValue::Deref { ptr, ty } => {
            if let Some(name) = ctx.address_access_name(ptr, ty) {
                name.to_string()
            } else if ctx.simple_deref_target_matches_access(ptr, ty)
                && let Some(target) = peel_simple_deref_target(ptr)
            {
                format!("*{}", print_literal_name(target))
            } else {
                format!(
                    "*({} *)({})",
                    print_type(ty),
                    print_address(ptr, depth + 1, ctx)
                )
            }
        }
        HirLValue::Index {
            base,
            index,
            elem_ty,
        } => {
            let inner = print_expr_prec_ctx(base, 0, depth + 1, ctx);
            let index = print_subscript(index, depth + 1, ctx);
            if matches!(elem_ty, NirType::Aggregate { .. }) {
                format!("(({} *)({inner}))[{index}]", print_type(elem_ty))
            } else {
                match base.as_ref() {
                    HirExpr::Var(name)
                        if !ctx.direct_var_has_aggregate_access_mismatch(name, elem_ty)
                            && !ctx.direct_var_has_scalar_access_width_mismatch(name, elem_ty)
                            && !ctx.float_access_through_integer_pointee(name, elem_ty) =>
                    {
                        format!("{}[{index}]", print_literal_name(name))
                    }
                    HirExpr::AddressOfGlobal(name) => {
                        format!("{}[{index}]", print_literal_name(name))
                    }
                    _ => format!("(({} *)({inner}))[{index}]", print_type(elem_ty)),
                }
            }
        }
    }
}

pub(super) fn is_integer_bitop(op: HirBinaryOp) -> bool {
    matches!(
        op,
        HirBinaryOp::And
            | HirBinaryOp::Or
            | HirBinaryOp::Xor
            | HirBinaryOp::Shl
            | HirBinaryOp::Shr
            | HirBinaryOp::Sar
    )
}

/// Whether `expr` prints as a pointer using only what the node itself says.
///
/// The ctx-free printer has no declarations to consult, so this sees less than
/// [`PrintCtx::operand_prints_as_pointer`] -- but `&global` and a cast to a
/// pointer type are unambiguous without one, and those are what reach a bitop
/// or a subtraction in practice.
pub(super) fn expr_prints_as_pointer_ctx_free(expr: &HirExpr) -> bool {
    match expr {
        HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_) => true,
        HirExpr::Cast { ty, .. } => matches!(ty, NirType::Ptr(_)),
        HirExpr::Load { ty, .. } | HirExpr::Index { elem_ty: ty, .. } => {
            matches!(ty, NirType::Ptr(_))
        }
        HirExpr::Binary {
            op: HirBinaryOp::Add,
            lhs,
            rhs,
            ..
        } => expr_prints_as_pointer_ctx_free(lhs) || expr_prints_as_pointer_ctx_free(rhs),
        HirExpr::Binary {
            op: HirBinaryOp::Sub,
            lhs,
            rhs,
            ..
        } => expr_prints_as_pointer_ctx_free(lhs) && !expr_prints_as_pointer_ctx_free(rhs),
        _ => false,
    }
}

/// Operators C refuses a pointer operand for outright.
///
/// `+` and `-` are not here: pointer plus integer is exactly what they are
/// for. Only pointer *and* pointer is the illegal shape, handled separately.
pub(super) fn rejects_pointer_operands(op: HirBinaryOp) -> bool {
    is_integer_bitop(op) || matches!(op, HirBinaryOp::Mul | HirBinaryOp::Div | HirBinaryOp::Mod)
}

/// Format an integer constant (optionally wrapped in non-pointer casts) as a
/// plain number, suppressing `global_names` substitution inside arithmetic
/// and bitwise operators where a symbol name would be nonsensical (e.g.
/// `a / &_init` instead of `a / 4096`). Returns `None` when the constant has
/// no colliding symbol name so callers keep `widened_constant_literal` and
/// cast-elision behavior unchanged.
fn numeric_constant_text(expr: &HirExpr, ctx: &PrintCtx<'_>) -> Option<String> {
    if !has_symbol_named_const(expr, ctx) {
        return None;
    }
    match expr {
        HirExpr::Const(value, ty) if !matches!(ty, NirType::Ptr(_) | NirType::Float { .. }) => {
            Some(print_const(*value, ty))
        }
        HirExpr::Cast { ty, expr: inner } if !matches!(ty, NirType::Ptr(_)) => {
            let num = numeric_constant_text(inner, ctx)?;
            Some(format!("({}){num}", print_type(ty)))
        }
        _ => None,
    }
}

fn has_symbol_named_const(expr: &HirExpr, ctx: &PrintCtx<'_>) -> bool {
    match expr {
        HirExpr::Const(value, ty) if !matches!(ty, NirType::Ptr(_) | NirType::Float { .. }) => {
            ctx.constant_name(*value).is_some()
        }
        HirExpr::Cast { ty, expr: inner } if !matches!(ty, NirType::Ptr(_)) => {
            has_symbol_named_const(inner, ctx)
        }
        _ => false,
    }
}

pub(super) fn printed_operand_is_pointer_var(operand: &str, ctx: &PrintCtx<'_>) -> bool {
    ctx.var_types
        .get(operand)
        .is_some_and(|ty| matches!(ty, NirType::Ptr(_)))
}

pub(super) fn try_compound_assignment(
    lhs: &HirLValue,
    rhs: &HirExpr,
    ctx: &PrintCtx<'_>,
) -> Option<String> {
    let HirLValue::Var(var_name) = lhs else {
        return None;
    };
    let HirExpr::Binary {
        op,
        lhs: lhs_expr,
        rhs: rhs_expr,
        ty,
    } = rhs
    else {
        return None;
    };
    let HirExpr::Var(lhs_name) = lhs_expr.as_ref() else {
        return None;
    };
    if var_name != lhs_name {
        return None;
    }

    // If the LHS variable is a pointer type and the operation is scalar-only,
    // we cannot emit `ptr *= val` / `ptr &= val` (invalid C). Keep the same
    // surface variable but force the arithmetic through a pointer-sized scalar.
    let var_is_ptr = ctx.pointer_decl_names.contains(var_name.as_str());
    if var_is_ptr && rejects_pointer_operands(*op) {
        let ptr_ty = ctx
            .decl_type_text
            .get(var_name.as_str())
            .cloned()
            .unwrap_or_else(|| "void *".to_string());
        let binary = print_binary_ctx(*op, lhs_expr, rhs_expr, ty, None, 0, ctx);
        return Some(format!("{var_name} = ({ptr_ty})({});", binary.printed.text));
    }

    // The compound form is `x = x op y` computed from `x` as declared, so it
    // stands for the expression only when `x` needs no cast on either side.
    let target_bits = ctx.var_scalar(var_name).map(stored_bits);
    if target_bits == Some(1) {
        return None;
    }
    let binary = print_binary_ctx(*op, lhs_expr, rhs_expr, ty, target_bits, 0, ctx);
    if binary.in_bytes {
        return None;
    }
    if binary.lhs.scalar.is_some() && binary.lhs.text != print_literal_name(var_name) {
        return None;
    }
    if let (Some(value), Some(bits)) = (binary.value, target_bits) {
        let stored = Printed::new(String::new(), 0)
            .with(Some(value))
            .for_target(bits);
        if !stored.text.is_empty() {
            return None;
        }
    }

    if matches!(op, HirBinaryOp::Add) && matches!(rhs_expr.as_ref(), HirExpr::Const(1, _)) {
        return Some(format!("{}++;", var_name));
    }
    if matches!(op, HirBinaryOp::Sub) && matches!(rhs_expr.as_ref(), HirExpr::Const(1, _)) {
        return Some(format!("{}--;", var_name));
    }
    let op_str = match op {
        HirBinaryOp::Add => "+=",
        HirBinaryOp::Sub => "-=",
        HirBinaryOp::Mul => "*=",
        HirBinaryOp::Div => "/=",
        HirBinaryOp::Mod => "%=",
        HirBinaryOp::And => "&=",
        HirBinaryOp::Or => "|=",
        HirBinaryOp::Xor => "^=",
        HirBinaryOp::Shl => "<<=",
        HirBinaryOp::Shr => ">>=",
        _ => return None,
    };

    let mut rhs_str = binary.rhs.text;
    // The compound form hides an operand, but C still reads it: `x += p` is
    // pointer plus pointer when x is one too. An integer operator's operand
    // is already an integer.
    if ctx.operand_prints_as_pointer(rhs_expr)
        && matches!(op, HirBinaryOp::Add | HirBinaryOp::Sub)
        && ctx.operand_prints_as_pointer(lhs_expr)
        && binary.lhs.pointer.is_some()
    {
        rhs_str = format!("(unsigned long long){rhs_str}");
    }

    Some(format!("{} {} {};", var_name, op_str, rhs_str))
}

/// `expr` as the initial or assigned value of an object of `bits` bits: C
/// converts it by its own type, which has to widen it as the IR does.
/// `integer`: C declares the object an integer.
pub(super) fn print_stored_expr(
    expr: &HirExpr,
    bits: Option<u32>,
    integer: bool,
    ctx: &PrintCtx<'_>,
) -> String {
    let value = stored_value(expr, bits, integer, ctx);
    match integer_address(&value).filter(|_| integer) {
        Some(address) => address,
        None => value.into_at(0),
    }
}

fn stored_value(expr: &HirExpr, bits: Option<u32>, integer: bool, ctx: &PrintCtx<'_>) -> Printed {
    let value = |demand| {
        let printed = print_demanded(expr, demand, 0, ctx);
        if integer {
            integer_form(printed)
        } else {
            printed
        }
    };
    match bits {
        // Conversion to `_Bool` tests every bit of the value C has.
        Some(1) => value(None).for_value(),
        Some(bits) => value(Some(bits)).for_target(bits),
        None => value(None),
    }
}

/// Whether `value` was converted back to exactly the type `ty` prints as, so a
/// cast to it would be the second.
fn already_converted_to(value: &Printed, ty: &NirType) -> bool {
    value.bytes.is_some()
        && value
            .pointer
            .as_ref()
            .is_some_and(|pointer| pointer.name == print_type(ty))
}

/// The bits an object read as `object` keeps of what is stored in it.
pub(super) fn stored_bits(object: Scalar) -> u32 {
    if object.width == 1 { 1 } else { object.c.bits }
}

/// The width of the object `lhs` stores into, when it is an integer.
fn lvalue_bits(lhs: &HirLValue, ctx: &PrintCtx<'_>) -> Option<u32> {
    let scalar = match lhs {
        HirLValue::Var(name) => ctx.var_scalar(name),
        HirLValue::Deref { ty, .. } | HirLValue::FieldAccess { ty, .. } => ctx.node_scalar(ty),
        HirLValue::Index { elem_ty, .. } => ctx.node_scalar(elem_ty),
    };
    scalar.map(stored_bits)
}

pub(super) fn print_assignment_rhs(lhs: &HirLValue, rhs: &HirExpr, ctx: &PrintCtx<'_>) -> String {
    let bits = lvalue_bits(lhs, ctx);
    let HirLValue::Var(var_name) = lhs else {
        // `bits` is the store's own type. Only `*(T *)address` declares the
        // target with it; a bare name is whatever it was declared.
        let casts = matches!(lhs, HirLValue::Deref { ptr, ty }
            if ctx.address_access_name(ptr, ty).is_none()
                && !(ctx.simple_deref_target_matches_access(ptr, ty)
                    && peel_simple_deref_target(ptr).is_some()));
        return print_stored_expr(rhs, bits, casts && bits.is_some(), ctx);
    };
    let integer = ctx.var_scalar(var_name).is_some();
    let Some(lhs_ty) = ctx.var_types.get(var_name.as_str()) else {
        return print_stored_expr(rhs, bits, integer, ctx);
    };
    let mut converted = false;
    let mut address = false;
    let rhs_str = ctx.bit_preserving_read(rhs, lhs_ty).unwrap_or_else(|| {
        let value = stored_value(rhs, bits, integer, ctx);
        converted = already_converted_to(&value, lhs_ty);
        match integer_address(&value).filter(|_| integer) {
            Some(text) => {
                address = true;
                text
            }
            None => value.into_at(0),
        }
    });
    match lhs_ty {
        NirType::Ptr(_) => {
            if !converted && !ctx.expr_has_pointer_like_result(rhs) {
                format!("({})({rhs_str})", print_type(lhs_ty))
            } else if ctx.pointer_assignment_needs_decl_cast(var_name, rhs) {
                if let Some(declaration) = ctx.decl_type_text.get(var_name.as_str()) {
                    format!("({declaration})({rhs_str})")
                } else {
                    rhs_str
                }
            } else {
                rhs_str
            }
        }
        NirType::Int { .. } if !address && ctx.expr_has_pointer_like_result(rhs) => {
            format!("({})(unsigned long long)({rhs_str})", print_type(lhs_ty))
        }
        _ => rhs_str,
    }
}

/// Whether the signature declares an integer result.
fn returns_integer(ctx: &PrintCtx<'_>) -> bool {
    ctx.return_bits().is_some() && !ctx.return_text.contains('*')
}

/// `expr` as the signature returns it. DWARF may declare more bits than the
/// HIR converts the value to. When the HIR's type is one C computes in (`int`
/// or wider: a narrower one takes a cast that cuts the result) and everything
/// `expr` is computed from fits it, a wider node only spells what that
/// conversion truncates (an x86 `lea`), so no more than it keeps is computed.
fn returned_value(expr: &HirExpr, ctx: &PrintCtx<'_>) -> Printed {
    let integer = returns_integer(ctx);
    match ctx.return_bits() {
        Some(bits) if bits > 1 => {
            // A recovered type narrower than an operand is not one to cut by.
            let body = int_width(ctx.return_type).filter(|&body| {
                (CInt::INT.bits..bits).contains(&body) && operands_fit(expr, body, ctx)
            });
            let printed = print_demanded(expr, Some(body.unwrap_or(bits)), 0, ctx);
            let printed = if integer {
                integer_form(printed)
            } else {
                printed
            };
            printed.for_target(bits)
        }
        bits => stored_value(expr, bits, integer, ctx),
    }
}

/// Whether every value `expr` is computed from has at most `bits` bits, as the
/// function declares and types it.
fn operands_fit(expr: &HirExpr, bits: u32, ctx: &PrintCtx<'_>) -> bool {
    let fits = |ty: &NirType| {
        matches!(ty, NirType::Bool) || int_width(ty).is_some_and(|width| width <= bits)
    };
    match expr {
        HirExpr::Var(name) => ctx
            .var_scalar(name)
            .is_some_and(|value| value.c.bits <= bits && value.width <= bits),
        HirExpr::Const(value, _) => {
            bits >= 64 || (-(1_i64 << (bits - 1))..1_i64 << bits).contains(value)
        }
        HirExpr::Cast { ty, .. }
        | HirExpr::Call { ty, .. }
        | HirExpr::Load { ty, .. }
        | HirExpr::FieldAccess { ty, .. }
        | HirExpr::Index { elem_ty: ty, .. } => fits(ty),
        HirExpr::Unary { expr, .. } => operands_fit(expr, bits, ctx),
        HirExpr::Binary { op, lhs, rhs, ty } => {
            // A comparison yields a flag whatever it compares, and a shift
            // count does not widen the value shifted.
            matches!(ty, NirType::Bool)
                || operands_fit(lhs, bits, ctx)
                    && (matches!(op, HirBinaryOp::Shl | HirBinaryOp::Shr | HirBinaryOp::Sar)
                        || operands_fit(rhs, bits, ctx))
        }
        HirExpr::Select {
            then_expr,
            else_expr,
            ..
        } => operands_fit(then_expr, bits, ctx) && operands_fit(else_expr, bits, ctx),
        _ => false,
    }
}

pub(super) fn print_return_expr(expr: &HirExpr, ctx: &PrintCtx<'_>) -> String {
    let mut converted = false;
    let mut address = false;
    let expr_str = ctx
        .bit_preserving_read(expr, ctx.return_type)
        .unwrap_or_else(|| {
            let value = returned_value(expr, ctx);
            converted = already_converted_to(&value, ctx.return_type);
            match integer_address(&value).filter(|_| returns_integer(ctx)) {
                Some(text) => {
                    address = true;
                    text
                }
                None => value.into_at(0),
            }
        });
    match ctx.return_type {
        NirType::Ptr(_) if !converted && !ctx.expr_has_pointer_like_result(expr) => {
            format!("({})({expr_str})", print_type(ctx.return_type))
        }
        NirType::Int { .. } if !address && ctx.expr_has_pointer_like_result(expr) => {
            format!(
                "({})(unsigned long long)({expr_str})",
                print_type(ctx.return_type)
            )
        }
        _ => expr_str,
    }
}
