use crate::HashMap;
use crate::analysis::defuse::is_wider_than_constant;
use crate::prelude::*;

/// Optimizes redundant bit-widths, casts, and bitmasks in HIR expressions.
/// Drawn from Ghidra's `subflow.cc` active bit analysis and bitstream pruning.
pub fn apply_subflow_pruning(func: &mut PreHirFunction) -> bool {
    let mut type_map = HashMap::default();
    for binding in func.params.iter().chain(func.locals.iter()) {
        type_map.insert(binding.name.clone(), binding.ty.clone());
    }

    let mut changed = false;
    let mut round = 0;
    // Walk the HIR tree to a fixed point (typically 1 or 2 rounds).
    while round < 3 {
        let nz_masks = crate::global_opt::compute_nz_masks(func);
        let round_changed = optimize_stmts(&mut func.body, &type_map, &nz_masks);
        if !round_changed {
            break;
        }
        changed = true;
        round += 1;
    }
    changed
}

/// Recursively evaluates the conservative mask of possible active bits for an expression.
/// If a bit is 0 in the returned mask, it is guaranteed to be 0 at runtime.
fn active_bits(
    expr: &PreHirExpr,
    type_map: &HashMap<String, NirType>,
    nz_masks: &HashMap<String, u64>,
) -> u64 {
    match expr {
        PreHirExpr::Const(val, _) => *val as u64,
        PreHirExpr::Var(name) => {
            if let Some(mask) = nz_masks.get(name) {
                *mask
            } else if let Some(ty) = type_map.get(name) {
                type_mask(ty)
            } else {
                u64::MAX
            }
        }
        PreHirExpr::Cast { ty, expr } => {
            let outer_mask = type_mask(ty);
            let inner_ty = get_expr_type(expr, type_map);
            if let NirType::Int {
                bits: inner_bits,
                signed: true,
            } = inner_ty
            {
                if let NirType::Int {
                    bits: outer_bits, ..
                } = ty
                {
                    if *outer_bits > inner_bits {
                        let inner_active = active_bits(expr, type_map, nz_masks);
                        let sign_bit = 1u64 << (inner_bits - 1);
                        if (inner_active & sign_bit) != 0 {
                            return inner_active | (outer_mask & !type_mask(&inner_ty));
                        }
                    }
                }
            }
            let inner_active = active_bits(expr, type_map, nz_masks);
            inner_active & outer_mask
        }
        PreHirExpr::Binary { op, lhs, rhs, ty } => match op {
            PreHirBinaryOp::And => {
                active_bits(lhs, type_map, nz_masks) & active_bits(rhs, type_map, nz_masks)
            }
            PreHirBinaryOp::Or | PreHirBinaryOp::Xor => {
                active_bits(lhs, type_map, nz_masks) | active_bits(rhs, type_map, nz_masks)
            }
            PreHirBinaryOp::Shr | PreHirBinaryOp::Sar => {
                if let PreHirExpr::Const(shift, _) = &**rhs {
                    if *shift >= 0 && *shift < 64 {
                        let left = active_bits(lhs, type_map, nz_masks);
                        if *op == PreHirBinaryOp::Sar {
                            let shifted = left >> shift;
                            let bits = match ty {
                                NirType::Bool => 1,
                                NirType::Int { bits, .. } => *bits,
                                _ => 64,
                            };
                            if bits > 0 {
                                let sign_bit_val = 1u64 << (bits - 1);
                                if (left & sign_bit_val) != 0 {
                                    let mask = type_mask(ty);
                                    (shifted | (mask & !(mask >> shift))) & mask
                                } else {
                                    shifted
                                }
                            } else {
                                shifted
                            }
                        } else {
                            left >> shift
                        }
                    } else {
                        type_mask(ty)
                    }
                } else {
                    type_mask(ty)
                }
            }
            PreHirBinaryOp::Shl => {
                if let PreHirExpr::Const(shift, _) = &**rhs {
                    if *shift >= 0 && *shift < 64 {
                        let inner = active_bits(lhs, type_map, nz_masks);
                        let mask = type_mask(ty);
                        (inner << shift) & mask
                    } else {
                        type_mask(ty)
                    }
                } else {
                    type_mask(ty)
                }
            }
            _ => type_mask(ty),
        },
        _ => {
            let ty = expr_type(expr);
            type_mask(&ty)
        }
    }
}

/// Returns the maximum possible bitmask for a given NirType.
fn type_mask(ty: &NirType) -> u64 {
    match ty {
        NirType::Bool => 1,
        NirType::Int { bits, .. } => {
            if *bits >= 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            }
        }
        _ => u64::MAX,
    }
}

/// Helper to get the type of an expression, checking the local/parameter binding map for variables.
fn get_expr_type(expr: &PreHirExpr, type_map: &HashMap<String, NirType>) -> NirType {
    match expr {
        PreHirExpr::Var(name) => type_map.get(name).cloned().unwrap_or(NirType::Unknown),
        _ => expr_type(expr),
    }
}

/// Returns the scalar bit-width of integer and boolean types.
fn scalar_bit_width(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Bool => Some(1),
        NirType::Int { bits, .. } => Some(*bits),
        _ => None,
    }
}

/// Recursively optimizes expressions in HIR statements.
fn optimize_stmts(
    stmts: &mut [PreHirStmt],
    type_map: &HashMap<String, NirType>,
    nz_masks: &HashMap<String, u64>,
) -> bool {
    let mut changed = false;
    for stmt in stmts.iter_mut() {
        changed |= optimize_stmt(stmt, type_map, nz_masks);
    }
    changed
}

fn optimize_stmt(
    stmt: &mut PreHirStmt,
    type_map: &HashMap<String, NirType>,
    nz_masks: &HashMap<String, u64>,
) -> bool {
    let mut changed = false;
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            changed |= optimize_lvalue(lhs, type_map, nz_masks);
            changed |= optimize_expr(rhs, type_map, nz_masks);
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            changed |= optimize_expr(expr, type_map, nz_masks);
        }
        PreHirStmt::VaStart { va_list, .. } => {
            changed |= optimize_expr(va_list, type_map, nz_masks);
        }
        PreHirStmt::Block(body) => {
            changed |= optimize_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                type_map,
                nz_masks,
            );
        }
        PreHirStmt::While { cond, body, .. } => {
            changed |= optimize_expr(cond, type_map, nz_masks);
            changed |= optimize_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                type_map,
                nz_masks,
            );
        }
        PreHirStmt::DoWhile { body, cond, .. } => {
            changed |= optimize_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                type_map,
                nz_masks,
            );
            changed |= optimize_expr(cond, type_map, nz_masks);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(i) = init {
                changed |= optimize_stmt(i.as_mut(), type_map, nz_masks);
            }
            if let Some(c) = cond {
                changed |= optimize_expr(c, type_map, nz_masks);
            }
            if let Some(u) = update {
                changed |= optimize_stmt(u.as_mut(), type_map, nz_masks);
            }
            changed |= optimize_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                type_map,
                nz_masks,
            );
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            changed |= optimize_expr(cond, type_map, nz_masks);
            changed |= optimize_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                type_map,
                nz_masks,
            );
            changed |= optimize_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                type_map,
                nz_masks,
            );
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            changed |= optimize_expr(expr, type_map, nz_masks);
            for case in cases {
                changed |= optimize_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    type_map,
                    nz_masks,
                );
            }
            changed |= optimize_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                type_map,
                nz_masks,
            );
        }
        PreHirStmt::Return(None, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
    changed
}

fn optimize_lvalue(
    lhs: &mut PreHirLValue,
    type_map: &HashMap<String, NirType>,
    nz_masks: &HashMap<String, u64>,
) -> bool {
    let mut changed = false;
    match lhs {
        PreHirLValue::Var(_) => {}
        PreHirLValue::Deref { ptr, .. } => {
            changed |= optimize_expr(ptr, type_map, nz_masks);
        }
        PreHirLValue::Index { base, index, .. } => {
            changed |= optimize_expr(base, type_map, nz_masks);
            changed |= optimize_expr(index, type_map, nz_masks);
        }
        PreHirLValue::FieldAccess { base, .. } => {
            changed |= optimize_expr(base, type_map, nz_masks);
        }
    }
    changed
}

fn optimize_expr(
    expr: &mut PreHirExpr,
    type_map: &HashMap<String, NirType>,
    nz_masks: &HashMap<String, u64>,
) -> bool {
    optimize_expr_with_context(expr, type_map, nz_masks, false)
}

fn optimize_expr_with_context(
    expr: &mut PreHirExpr,
    type_map: &HashMap<String, NirType>,
    nz_masks: &HashMap<String, u64>,
    preserve_integer_view: bool,
) -> bool {
    let mut changed = false;

    // 1. Optimize children first (bottom-up)
    match expr {
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            changed |= optimize_expr(inner, type_map, nz_masks);
        }
        PreHirExpr::Binary { op, lhs, rhs, .. } => {
            let operand_view = matches!(
                op,
                PreHirBinaryOp::Div
                    | PreHirBinaryOp::Mod
                    | PreHirBinaryOp::Shr
                    | PreHirBinaryOp::Sar
            );
            changed |= optimize_expr_with_context(lhs, type_map, nz_masks, operand_view);
            changed |= optimize_expr_with_context(rhs, type_map, nz_masks, operand_view);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                changed |= optimize_expr(arg, type_map, nz_masks);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            changed |= optimize_expr(base, type_map, nz_masks);
            changed |= optimize_expr(index, type_map, nz_masks);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            changed |= optimize_expr(cond, type_map, nz_masks);
            changed |= optimize_expr(then_expr, type_map, nz_masks);
            changed |= optimize_expr(else_expr, type_map, nz_masks);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }

    // 2. Apply current-level optimizations
    // (A) Constant folding of Cast: (T)0x1234 -> 0x1234 (with T)
    // A negative constant of a type wider than the `i64` that holds it would read
    // as sign-extended; such a cast stays, and `analysis::defuse` folds what it can.
    if let PreHirExpr::Cast { ty, expr: inner } = expr {
        if let PreHirExpr::Const(val, _) = &**inner
            && (*val >= 0 || !is_wider_than_constant(ty))
        {
            let mask = type_mask(ty);
            let raw_val = *val & (mask as i64);
            let folded_val = match ty {
                NirType::Int { bits, signed: true } if *bits > 0 && *bits < 64 => {
                    let sign_bit = 1i64 << (*bits - 1);
                    if (raw_val & sign_bit) != 0 {
                        raw_val | !(mask as i64)
                    } else {
                        raw_val
                    }
                }
                _ => raw_val,
            };
            *expr = PreHirExpr::Const(folded_val, ty.clone());
            return true;
        }
    }

    // (B) Redundant double casts: (T_outer)(T_inner)val -> (T_outer)val
    if let PreHirExpr::Cast {
        ty: outer_ty,
        expr: inner_cast,
    } = expr
    {
        if let PreHirExpr::Cast {
            ty: inner_ty,
            expr: val,
        } = &mut **inner_cast
        {
            if let (Some(outer_bits), Some(inner_bits)) =
                (scalar_bit_width(outer_ty), scalar_bit_width(inner_ty))
            {
                let val_ty = get_expr_type(val, type_map);
                // An unknown width is taken for a register's. An aggregate
                // states its own, which can be wider: `(int256)(u64)x` with a
                // 256-bit `x` truncates it.
                let val_bits = match &val_ty {
                    NirType::Aggregate { size, .. } => size.saturating_mul(8).max(64),
                    _ => scalar_bit_width(&val_ty).unwrap_or(64),
                };
                let signedness_preserved = match (&val_ty, &*inner_ty) {
                    (
                        NirType::Int {
                            signed: value_signed,
                            ..
                        },
                        NirType::Int {
                            signed: inner_signed,
                            ..
                        },
                    ) => value_signed == inner_signed,
                    // A pointer has no signedness of its own, and C leaves
                    // its extension past its width to the compiler. The
                    // inner cast is what says how `(u128)(u64)p` extends,
                    // also for the value that later stands in for `p`.
                    (NirType::Ptr(_), NirType::Int { .. }) => false,
                    _ => true,
                };
                // A widening cast extends by its destination's signedness
                // (`canonicalize_extension_binding_casts`). Removing an inner
                // cast that extends with the other signedness changes which
                // extension the value gets: `(int)(uint)(ushort)x` is a zero
                // extension, `(int)(ushort)x` read that way a sign extension
                // (#1985). The outer cast then has to stay a view of the
                // inner one, unless it does not widen past the value at all.
                let extension_kept = match (&*outer_ty, &*inner_ty) {
                    (
                        NirType::Int {
                            signed: outer_signed,
                            ..
                        },
                        NirType::Int {
                            signed: inner_signed,
                            ..
                        },
                    ) => {
                        outer_signed == inner_signed
                            || inner_bits <= val_bits
                            || outer_bits <= val_bits
                    }
                    _ => true,
                };
                // A cast of a floating-point value converts it, and the inner
                // conversion decides what a negative or large value becomes:
                // `(uint)(int)d` is `0xffffffff` for `-1.0`, and `(uint)d` is
                // not defined for it. Converting straight to the outer type
                // agrees only where the inner one holds every outer value.
                let conversion_kept = !matches!(val_ty, NirType::Float { .. })
                    || match (&*outer_ty, &*inner_ty) {
                        (
                            NirType::Int {
                                bits: outer_bits,
                                signed: outer_signed,
                            },
                            NirType::Int {
                                bits: inner_bits,
                                signed: inner_signed,
                            },
                        ) => {
                            if outer_signed == inner_signed {
                                outer_bits <= inner_bits
                            } else {
                                *inner_signed && outer_bits < inner_bits
                            }
                        }
                        _ => outer_ty == inner_ty,
                    };
                if extension_kept
                    && conversion_kept
                    && (outer_bits <= inner_bits
                        || (val_bits <= inner_bits && signedness_preserved))
                {
                    *expr = PreHirExpr::Cast {
                        ty: outer_ty.clone(),
                        expr: Box::new((**val).clone()),
                    };
                    return true;
                }
            }
        }
    }

    // (C) A same-type cast is only redundant outside an integer operation
    // boundary. Later carrier/alias refinement can change a variable's type;
    // retain the explicit view that determines division/remainder/shift semantics.
    if let PreHirExpr::Cast { ty, expr: inner } = expr {
        let inner_ty = get_expr_type(inner, type_map);
        if *ty == inner_ty && !(preserve_integer_view && matches!(ty, NirType::Int { .. })) {
            *expr = (**inner).clone();
            return true;
        }
    }

    // (D) Redundant bitmask: lhs & Const(mask) -> lhs
    if let PreHirExpr::Binary {
        op: PreHirBinaryOp::And,
        lhs,
        rhs,
        ty,
    } = expr
    {
        if let PreHirExpr::Const(mask, _) = &**rhs {
            if can_drop_redundant_and_mask(lhs, *mask, ty, type_map, nz_masks) {
                *expr = (**lhs).clone();
                return true;
            }
        } else if let PreHirExpr::Const(mask, _) = &**lhs {
            if can_drop_redundant_and_mask(rhs, *mask, ty, type_map, nz_masks) {
                *expr = (**rhs).clone();
                return true;
            }
        }
    }

    changed
}

fn can_drop_redundant_and_mask(
    operand: &PreHirExpr,
    mask: i64,
    and_ty: &NirType,
    type_map: &HashMap<String, NirType>,
    nz_masks: &HashMap<String, u64>,
) -> bool {
    let active = active_bits(operand, type_map, nz_masks);
    if (active & !(mask as u64)) != 0 {
        return false;
    }
    if let NirType::Int {
        bits: op_bits,
        signed: true,
    } = get_expr_type(operand, type_map)
    {
        let and_bits = scalar_bit_width(and_ty).unwrap_or(64);
        // Narrow signed operands sign-extend under C integer promotion (`int` = 32 bits)
        // or when widened to the `&` result width; `& mask` zeroes those upper sign bits.
        if op_bits > 0 && op_bits < and_bits.max(32) {
            let sign_bit = 1u64 << (op_bits - 1);
            if (active & sign_bit) != 0 {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    // prelude via parent

    fn u8_ty() -> NirType {
        NirType::Int {
            bits: 8,
            signed: false,
        }
    }

    fn u32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }

    fn u64_ty() -> NirType {
        NirType::Int {
            bits: 64,
            signed: false,
        }
    }

    #[test]
    fn test_redundant_bitmask_pruning() {
        let mut type_map = HashMap::default();
        type_map.insert("x".to_string(), u8_ty());

        // x & 0xff where x is u8
        let mut expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(PreHirExpr::Var("x".to_string())),
            rhs: Box::new(PreHirExpr::Const(0xff, u8_ty())),
            ty: u8_ty(),
        };

        let nz_masks = HashMap::default();
        assert!(optimize_expr(&mut expr, &type_map, &nz_masks));
        assert_eq!(expr, PreHirExpr::Var("x".to_string()));
    }

    #[test]
    fn test_redundant_double_cast() {
        let mut type_map = HashMap::default();
        type_map.insert("x".to_string(), u8_ty());

        // (u64)(u32)x where x is u8
        let mut expr = PreHirExpr::Cast {
            ty: u64_ty(),
            expr: Box::new(PreHirExpr::Cast {
                ty: u32_ty(),
                expr: Box::new(PreHirExpr::Var("x".to_string())),
            }),
        };

        let nz_masks = HashMap::default();
        assert!(optimize_expr(&mut expr, &type_map, &nz_masks));
        assert_eq!(
            expr,
            PreHirExpr::Cast {
                ty: u64_ty(),
                expr: Box::new(PreHirExpr::Var("x".to_string())),
            }
        );
    }

    /// #1985: `(int)(uint)x` over a 16-bit unsigned `x` zero-extends in the
    /// inner cast. Collapsing it to `(int)x` makes the signed cast the
    /// widening one, which the IR reads as a sign extension.
    #[test]
    fn double_cast_keeps_an_inner_extension_of_the_other_signedness() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let mut type_map = HashMap::default();
        type_map.insert(
            "x".to_string(),
            NirType::Int {
                bits: 16,
                signed: false,
            },
        );
        let original = PreHirExpr::Cast {
            ty: i32_ty.clone(),
            expr: Box::new(PreHirExpr::Cast {
                ty: u32_ty(),
                expr: Box::new(PreHirExpr::Var("x".to_string())),
            }),
        };
        let mut expr = original.clone();
        assert!(!optimize_expr(&mut expr, &type_map, &HashMap::default()));
        assert_eq!(expr, original);

        // Negative control: when the value already has the full width the
        // inner cast extends nothing, and the views still collapse.
        type_map.insert("x".to_string(), u32_ty());
        assert!(optimize_expr(&mut expr, &type_map, &HashMap::default()));
        assert_eq!(
            expr,
            PreHirExpr::Cast {
                ty: i32_ty,
                expr: Box::new(PreHirExpr::Var("x".to_string())),
            }
        );
    }

    /// `(u128)(u64)p` zero-extends whatever the register typed as a pointer
    /// holds. Without the inner cast the extension is that of the value a
    /// later pass puts in the place of `p`, which can be a signed one.
    #[test]
    fn double_cast_past_a_pointer_keeps_the_view_that_extends_it() {
        let uint = |bits| NirType::Int {
            bits,
            signed: false,
        };
        let cast_twice = |outer| PreHirExpr::Cast {
            ty: outer,
            expr: Box::new(PreHirExpr::Cast {
                ty: uint(64),
                expr: Box::new(PreHirExpr::Var("p".to_string())),
            }),
        };
        let mut type_map = HashMap::default();
        type_map.insert("p".to_string(), NirType::Ptr(Box::new(uint(8))));

        let mut expr = cast_twice(uint(128));
        assert!(!optimize_expr(&mut expr, &type_map, &HashMap::default()));
        assert_eq!(expr, cast_twice(uint(128)));

        // Negative control: a cast that does not go past the inner one
        // extends nothing, and the views still collapse.
        let mut expr = cast_twice(uint(32));
        assert!(optimize_expr(&mut expr, &type_map, &HashMap::default()));
        assert_eq!(
            expr,
            PreHirExpr::Cast {
                ty: uint(32),
                expr: Box::new(PreHirExpr::Var("p".to_string())),
            }
        );
    }

    #[test]
    fn a_float_keeps_the_integer_type_it_is_converted_to() {
        let int = |bits, signed| NirType::Int { bits, signed };
        let type_map = [("d".to_string(), NirType::Float { bits: 64 })]
            .into_iter()
            .collect();
        let cast = |ty: NirType, expr| PreHirExpr::Cast {
            ty,
            expr: Box::new(expr),
        };
        let d = || PreHirExpr::Var("d".to_string());

        // `(uint)(int)d` and `(int)(uint)d` take different values from `(uint)d`
        // and `(int)d` where the inner type cannot hold the outer one's.
        for (outer, inner) in [
            (int(32, false), int(32, true)),
            (int(32, true), int(32, false)),
            (int(64, true), int(32, true)),
        ] {
            let original = cast(outer, cast(inner, d()));
            let mut expr = original.clone();
            optimize_expr(&mut expr, &type_map, &HashMap::default());
            assert_eq!(expr, original);
        }

        // `(uint)(long long)d` is how a 64-bit target converts to `uint`.
        for (outer, inner) in [
            (int(32, false), int(64, true)),
            (int(32, true), int(64, true)),
        ] {
            let mut expr = cast(outer.clone(), cast(inner, d()));
            assert!(optimize_expr(&mut expr, &type_map, &HashMap::default()));
            assert_eq!(expr, cast(outer, d()));
        }
    }

    #[test]
    fn test_double_cast_preserves_signedness_changing_intermediate() {
        let mut type_map = HashMap::default();
        type_map.insert(
            "x".to_string(),
            NirType::Int {
                bits: 32,
                signed: true,
            },
        );

        // (u64)(u32)x is not equivalent to (u64)x when x is signed: a
        // negative x must be zero-extended at 32 bits before widening.
        let mut expr = PreHirExpr::Cast {
            ty: u64_ty(),
            expr: Box::new(PreHirExpr::Cast {
                ty: u32_ty(),
                expr: Box::new(PreHirExpr::Var("x".to_string())),
            }),
        };

        let nz_masks = HashMap::default();
        assert!(!optimize_expr(&mut expr, &type_map, &nz_masks));
        assert!(matches!(
            expr,
            PreHirExpr::Cast {
                ty: NirType::Int {
                    bits: 64,
                    signed: false
                },
                expr
            } if matches!(expr.as_ref(), PreHirExpr::Cast {
                ty: NirType::Int {
                    bits: 32,
                    signed: false
                },
                ..
            })
        ));
    }

    #[test]
    fn test_integer_operation_retains_explicit_view_across_carrier_refinement() {
        for signed in [false, true] {
            let view = NirType::Int { bits: 64, signed };
            for op in [
                PreHirBinaryOp::Div,
                PreHirBinaryOp::Mod,
                PreHirBinaryOp::Shr,
                PreHirBinaryOp::Sar,
            ] {
                let mut type_map = HashMap::default();
                type_map.insert("carrier".to_string(), view.clone());
                let mut expr = PreHirExpr::Binary {
                    op,
                    lhs: Box::new(PreHirExpr::Cast {
                        ty: view.clone(),
                        expr: Box::new(PreHirExpr::Var("carrier".to_string())),
                    }),
                    rhs: Box::new(PreHirExpr::Const(8, u32_ty())),
                    ty: view.clone(),
                };
                let original = expr.clone();
                let nz_masks = HashMap::default();
                assert!(!optimize_expr(&mut expr, &type_map, &nz_masks));
                assert_eq!(expr, original);
                type_map.insert(
                    "carrier".to_string(),
                    NirType::Int {
                        bits: 32,
                        signed: !signed,
                    },
                );
                assert!(!optimize_expr(&mut expr, &type_map, &nz_masks));
                assert_eq!(expr, original);
            }
        }
    }

    #[test]
    fn test_standalone_identity_cast_is_still_removed() {
        let mut type_map = HashMap::default();
        type_map.insert("carrier".to_string(), u64_ty());
        let mut expr = PreHirExpr::Cast {
            ty: u64_ty(),
            expr: Box::new(PreHirExpr::Var("carrier".to_string())),
        };
        assert!(optimize_expr(&mut expr, &type_map, &HashMap::default()));
        assert_eq!(expr, PreHirExpr::Var("carrier".to_string()));
    }

    #[test]
    fn test_signed_constant_cast_folds_with_sign_extension() {
        let i8_ty = NirType::Int {
            bits: 8,
            signed: true,
        };
        let mut expr = PreHirExpr::Cast {
            ty: i8_ty.clone(),
            expr: Box::new(PreHirExpr::Const(
                0xFF,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
        };
        assert!(optimize_expr(
            &mut expr,
            &HashMap::default(),
            &HashMap::default()
        ));
        assert_eq!(expr, PreHirExpr::Const(-1, i8_ty));
    }

    #[test]
    fn test_active_bits_negative_shift_safe() {
        let expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(PreHirExpr::Const(16, u32_ty())),
            rhs: Box::new(PreHirExpr::Const(-1, u32_ty())),
            ty: u32_ty(),
        };
        let mask = active_bits(&expr, &HashMap::default(), &HashMap::default());
        assert_eq!(mask, type_mask(&u32_ty()));
    }

    #[test]
    fn test_optimizes_while_condition() {
        let mut func = PreHirFunction {
            name: "while_test".into(),
            body: vec![PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Cast {
                    ty: u64_ty(),
                    expr: Box::new(PreHirExpr::Const(42, u32_ty())),
                },
                body: vec![PreHirStmt::Break].into(),
            }],
            ..Default::default()
        };
        assert!(apply_subflow_pruning(&mut func));
        let PreHirStmt::While { cond, .. } = &func.body[0] else {
            panic!()
        };
        assert_eq!(*cond, PreHirExpr::Const(42, u64_ty()));
    }

    #[test]
    fn does_not_drop_mask_on_signed_narrow_var_widened_by_and() {
        let i8_ty = NirType::Int {
            bits: 8,
            signed: true,
        };
        let mut type_map = HashMap::default();
        type_map.insert("x".to_string(), i8_ty);

        let mut nz_masks = HashMap::default();
        nz_masks.insert("x".to_string(), 0xff);

        for and_ty in [
            u32_ty(),
            NirType::Int {
                bits: 32,
                signed: true,
            },
        ] {
            let mut expr = PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs: Box::new(PreHirExpr::Var("x".to_string())),
                rhs: Box::new(PreHirExpr::Const(0xff, and_ty.clone())),
                ty: and_ty,
            };
            let orig = expr.clone();
            assert!(!optimize_expr(&mut expr, &type_map, &nz_masks));
            assert_eq!(expr, orig);
        }
    }

    #[test]
    fn drops_mask_on_signed_narrow_var_when_sign_bit_known_zero() {
        let i8_ty = NirType::Int {
            bits: 8,
            signed: true,
        };
        let mut type_map = HashMap::default();
        type_map.insert("x".to_string(), i8_ty);

        let mut nz_masks = HashMap::default();
        nz_masks.insert("x".to_string(), 0x7f);

        let mut expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(PreHirExpr::Var("x".to_string())),
            rhs: Box::new(PreHirExpr::Const(0xff, u32_ty())),
            ty: u32_ty(),
        };
        assert!(optimize_expr(&mut expr, &type_map, &nz_masks));
        assert_eq!(expr, PreHirExpr::Var("x".to_string()));
    }

    /// A 256-bit value is wider than the cast to 64 bits, so that cast is the
    /// lane `xvpickve.d` takes, not a redundant step of the widening.
    #[test]
    fn keeps_the_truncation_of_a_wide_aggregate_before_widening() {
        let mut type_map = HashMap::default();
        type_map.insert(
            "x".to_string(),
            NirType::Aggregate {
                size: 32,
                fields: Vec::new(),
            },
        );
        let lane = PreHirExpr::Cast {
            ty: u64_ty(),
            expr: Box::new(PreHirExpr::Var("x".to_string())),
        };
        let widened = PreHirExpr::Cast {
            ty: NirType::Int {
                bits: 256,
                signed: true,
            },
            expr: Box::new(lane),
        };

        let mut expr = widened.clone();
        assert!(!optimize_expr(&mut expr, &type_map, &HashMap::default()));
        assert_eq!(expr, widened);
    }

    /// Folding the widening of the 64-bit constant `0xffff_ffff_ffff_ffff` gave a
    /// 128-bit `-1`, which is all ones.
    #[test]
    fn a_negative_constant_is_not_folded_into_a_wider_type() {
        let u128_ty = NirType::Int {
            bits: 128,
            signed: false,
        };
        let yword = NirType::Aggregate {
            size: 32,
            fields: Vec::new(),
        };
        for wide in [u128_ty, yword] {
            let cast = |value| PreHirExpr::Cast {
                ty: wide.clone(),
                expr: Box::new(PreHirExpr::Const(value, u64_ty())),
            };
            let (type_map, nz_masks) = (HashMap::default(), HashMap::default());
            let mut expr = cast(-1);
            assert!(!optimize_expr(&mut expr, &type_map, &nz_masks));
            assert_eq!(expr, cast(-1));
            let mut expr = cast(5);
            assert!(optimize_expr(&mut expr, &type_map, &nz_masks));
            assert_eq!(expr, PreHirExpr::Const(5, wide));
        }
    }
}
