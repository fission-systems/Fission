use crate::prelude::*;
use fission_midend_prehir::util::expr_type;

/// Access context describing the parent operation and siblings of a field access.
#[derive(Debug, Clone)]
enum AccessContext {
    Binary {
        op: PreHirBinaryOp,
        ty: NirType,
        is_float_op: bool,
    },
    Call {
        target: String,
        arg_idx: usize,
    },
    Cast {
        target_ty: NirType,
    },
    StoreRhs {
        rhs_ty: NirType,
    },
    LoadParent,
}

struct AccessInfo {
    access_ty: NirType,
    contexts: Vec<AccessContext>,
}

/// A Fission-native Union/Alias datatype resolution pass (equivalent to Ghidra's UnionResolve/ScoreUnionFields).
/// Identifies structure field offsets accessed as multiple overlapping types and applies
/// bidirectional context-sensitive scoring to resolve and establish the single most accurate type.
pub fn apply_union_resolve_pass(func: &mut PreHirFunction) -> bool {
    let mut changed = false;

    // 1. Identify bindings with Ptr(Aggregate { .. }) type
    let mut struct_bindings = Vec::new();
    for binding in func.locals.iter().chain(func.params.iter()) {
        if let NirType::Ptr(inner) = &binding.ty {
            if let NirType::Aggregate { fields, .. } = inner.as_ref() {
                if !fields.is_empty() {
                    struct_bindings.push(binding.name.clone());
                }
            }
        }
    }

    if struct_bindings.is_empty() {
        return false;
    }

    // 2. For each structural binding, collect access info for each field offset
    for binding_name in &struct_bindings {
        // Retrieve current fields
        let mut fields = Vec::new();
        for binding in func.locals.iter().chain(func.params.iter()) {
            if binding.name == *binding_name {
                if let NirType::Ptr(inner) = &binding.ty {
                    if let NirType::Aggregate { fields: f, .. } = inner.as_ref() {
                        fields = f.clone();
                    }
                }
                break;
            }
        }

        let mut fields_updated = false;

        for field in &mut fields {
            let offset = field.offset;
            let mut accesses = Vec::new();

            // Collect accesses to binding_name at offset
            collect_accesses_in_stmts(&func.body, binding_name, offset as i64, &mut accesses);

            if accesses.is_empty() {
                continue;
            }

            // Gather candidate types. Seed with the current type and observed access types
            let mut candidates: Vec<NirType> = Vec::new();
            candidates.push(field.ty.clone());
            for access in &accesses {
                if access.access_ty != NirType::Unknown && !candidates.contains(&access.access_ty) {
                    candidates.push(access.access_ty.clone());
                }
            }

            if candidates.len() <= 1 {
                continue;
            }

            // Score each candidate type
            let mut best_ty = field.ty.clone();
            let mut best_score = i32::MIN;

            for candidate in &candidates {
                let score = score_candidate_type(candidate, &accesses);
                if score > best_score {
                    best_score = score;
                    best_ty = candidate.clone();
                }
            }

            if best_ty != field.ty {
                field.ty = best_ty;
                fields_updated = true;
                changed = true;
            }
        }

        if fields_updated {
            // Update the binding's aggregate fields
            for binding in func.locals.iter_mut().chain(func.params.iter_mut()) {
                if binding.name == *binding_name {
                    if let NirType::Ptr(inner) = &mut binding.ty {
                        if let NirType::Aggregate { fields: f, .. } = inner.as_mut() {
                            *f = fields;
                        }
                    }
                    break;
                }
            }
        }
    }

    changed
}

fn is_target_access(expr: &PreHirExpr, binding_name: &str, target_offset: i64) -> bool {
    match expr {
        PreHirExpr::Var(name) => name == binding_name && target_offset == 0,
        PreHirExpr::PtrOffset { base, offset } => {
            if let PreHirExpr::Var(name) = base.as_ref() {
                name == binding_name && *offset == target_offset
            } else {
                false
            }
        }
        PreHirExpr::Cast { expr, .. } => is_target_access(expr, binding_name, target_offset),
        _ => false,
    }
}

fn is_target_base(expr: &PreHirExpr, binding_name: &str) -> bool {
    match expr {
        PreHirExpr::Var(name) => name == binding_name,
        PreHirExpr::Cast { expr, .. } => is_target_base(expr, binding_name),
        _ => false,
    }
}

fn collect_accesses_in_stmts(
    stmts: &[PreHirStmt],
    binding_name: &str,
    target_offset: i64,
    out: &mut Vec<AccessInfo>,
) {
    for stmt in stmts {
        collect_accesses_in_stmt(stmt, binding_name, target_offset, out);
    }
}

fn collect_accesses_in_stmt(
    stmt: &PreHirStmt,
    binding_name: &str,
    target_offset: i64,
    out: &mut Vec<AccessInfo>,
) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            match lhs {
                PreHirLValue::Deref { ptr, ty } => {
                    if is_target_access(ptr, binding_name, target_offset) {
                        let mut contexts = Vec::new();
                        contexts.push(AccessContext::StoreRhs {
                            rhs_ty: expr_type(rhs),
                        });
                        out.push(AccessInfo {
                            access_ty: ty.clone(),
                            contexts,
                        });
                    }
                    collect_accesses_in_expr(ptr, binding_name, target_offset, out, &[]);
                }
                PreHirLValue::FieldAccess {
                    base, offset, ty, ..
                } => {
                    if is_target_base(base, binding_name) && i64::from(*offset) == target_offset {
                        let mut contexts = Vec::new();
                        contexts.push(AccessContext::StoreRhs {
                            rhs_ty: expr_type(rhs),
                        });
                        out.push(AccessInfo {
                            access_ty: ty.clone(),
                            contexts,
                        });
                    }
                    collect_accesses_in_expr(base, binding_name, target_offset, out, &[]);
                }
                PreHirLValue::Index { base, index, .. } => {
                    collect_accesses_in_expr(base, binding_name, target_offset, out, &[]);
                    collect_accesses_in_expr(index, binding_name, target_offset, out, &[]);
                }
                _ => {}
            }
            collect_accesses_in_expr(rhs, binding_name, target_offset, out, &[]);
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            collect_accesses_in_expr(expr, binding_name, target_offset, out, &[]);
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            collect_accesses_in_expr(cond, binding_name, target_offset, out, &[]);
            collect_accesses_in_stmts(then_body, binding_name, target_offset, out);
            collect_accesses_in_stmts(else_body, binding_name, target_offset, out);
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            collect_accesses_in_expr(cond, binding_name, target_offset, out, &[]);
            collect_accesses_in_stmts(body, binding_name, target_offset, out);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                collect_accesses_in_stmt(init, binding_name, target_offset, out);
            }
            if let Some(cond) = cond {
                collect_accesses_in_expr(cond, binding_name, target_offset, out, &[]);
            }
            if let Some(update) = update {
                collect_accesses_in_stmt(update, binding_name, target_offset, out);
            }
            collect_accesses_in_stmts(body, binding_name, target_offset, out);
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            collect_accesses_in_expr(expr, binding_name, target_offset, out, &[]);
            for case in cases {
                collect_accesses_in_stmts(&case.body, binding_name, target_offset, out);
            }
            collect_accesses_in_stmts(default, binding_name, target_offset, out);
        }
        PreHirStmt::Block(body) => {
            collect_accesses_in_stmts(body, binding_name, target_offset, out);
        }
        _ => {}
    }
}

fn collect_accesses_in_expr(
    expr: &PreHirExpr,
    binding_name: &str,
    target_offset: i64,
    out: &mut Vec<AccessInfo>,
    parent_contexts: &[AccessContext],
) {
    match expr {
        PreHirExpr::Load { ptr, ty } => {
            if is_target_access(ptr, binding_name, target_offset) {
                let mut contexts = parent_contexts.to_vec();
                contexts.push(AccessContext::LoadParent);
                out.push(AccessInfo {
                    access_ty: ty.clone(),
                    contexts,
                });
            }
            collect_accesses_in_expr(ptr, binding_name, target_offset, out, &[]);
        }
        PreHirExpr::Cast { ty, expr: inner } => {
            let mut next_contexts = parent_contexts.to_vec();
            next_contexts.push(AccessContext::Cast {
                target_ty: ty.clone(),
            });
            collect_accesses_in_expr(inner, binding_name, target_offset, out, &next_contexts);
        }
        PreHirExpr::Unary { expr: inner, .. } => {
            collect_accesses_in_expr(inner, binding_name, target_offset, out, &[]);
        }
        PreHirExpr::Binary { op, lhs, rhs, ty } => {
            let is_float_op = matches!(ty, NirType::Float { .. });
            let mut next_contexts = parent_contexts.to_vec();
            next_contexts.push(AccessContext::Binary {
                op: *op,
                ty: ty.clone(),
                is_float_op,
            });
            collect_accesses_in_expr(lhs, binding_name, target_offset, out, &next_contexts);
            collect_accesses_in_expr(rhs, binding_name, target_offset, out, &next_contexts);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_accesses_in_expr(cond, binding_name, target_offset, out, &[]);
            collect_accesses_in_expr(then_expr, binding_name, target_offset, out, parent_contexts);
            collect_accesses_in_expr(else_expr, binding_name, target_offset, out, parent_contexts);
        }
        PreHirExpr::Call { target, args, .. } => {
            for (idx, arg) in args.iter().enumerate() {
                let mut next_contexts = parent_contexts.to_vec();
                next_contexts.push(AccessContext::Call {
                    target: target.clone(),
                    arg_idx: idx,
                });
                collect_accesses_in_expr(arg, binding_name, target_offset, out, &next_contexts);
            }
        }
        PreHirExpr::PtrOffset { base, .. } => {
            collect_accesses_in_expr(base, binding_name, target_offset, out, &[]);
        }
        PreHirExpr::FieldAccess {
            base, offset, ty, ..
        } => {
            if is_target_base(base, binding_name) && i64::from(*offset) == target_offset {
                let mut contexts = parent_contexts.to_vec();
                contexts.push(AccessContext::LoadParent);
                out.push(AccessInfo {
                    access_ty: ty.clone(),
                    contexts,
                });
            }
            collect_accesses_in_expr(base, binding_name, target_offset, out, &[]);
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_accesses_in_expr(base, binding_name, target_offset, out, &[]);
            collect_accesses_in_expr(index, binding_name, target_offset, out, &[]);
        }
        PreHirExpr::AggregateCopy { src, .. } => {
            collect_accesses_in_expr(src, binding_name, target_offset, out, &[]);
        }
        _ => {}
    }
}

fn score_candidate_type(candidate: &NirType, accesses: &[AccessInfo]) -> i32 {
    let mut score = 0;

    for access in accesses {
        if access.access_ty == *candidate {
            score += 2;
        }

        for ctx in &access.contexts {
            match ctx {
                AccessContext::Binary {
                    op, is_float_op, ..
                } => match candidate {
                    NirType::Float { .. } => {
                        if *is_float_op {
                            score += 10;
                        } else {
                            score -= 10;
                        }
                    }
                    NirType::Int { signed, .. } => {
                        if *is_float_op {
                            score -= 10;
                        } else {
                            score += 3;
                            if matches!(
                                op,
                                PreHirBinaryOp::SLt
                                    | PreHirBinaryOp::SLe
                                    | PreHirBinaryOp::SGt
                                    | PreHirBinaryOp::SGe
                            ) {
                                if *signed {
                                    score += 5;
                                } else {
                                    score -= 2;
                                }
                            }
                            if matches!(
                                op,
                                PreHirBinaryOp::Lt
                                    | PreHirBinaryOp::Le
                                    | PreHirBinaryOp::Gt
                                    | PreHirBinaryOp::Ge
                            ) {
                                if !*signed {
                                    score += 5;
                                } else {
                                    score -= 2;
                                }
                            }
                            if matches!(
                                op,
                                PreHirBinaryOp::And
                                    | PreHirBinaryOp::Or
                                    | PreHirBinaryOp::Xor
                                    | PreHirBinaryOp::Shl
                                    | PreHirBinaryOp::Shr
                                    | PreHirBinaryOp::Sar
                            ) {
                                score += 5;
                            }
                        }
                    }
                    NirType::Ptr(_) => {
                        if matches!(op, PreHirBinaryOp::Add | PreHirBinaryOp::Sub) {
                            score += 5;
                        } else {
                            score -= 8;
                        }
                    }
                    _ => {}
                },
                AccessContext::Call { target, .. } => {
                    let is_float_fn = is_float_math_function(target);

                    match candidate {
                        NirType::Float { .. } => {
                            if is_float_fn {
                                score += 12;
                            }
                        }
                        NirType::Int { .. } => {
                            if is_float_fn {
                                score -= 10;
                            }
                        }
                        _ => {}
                    }
                }
                AccessContext::Cast { target_ty } => match (candidate, target_ty) {
                    (NirType::Float { .. }, NirType::Float { .. }) => score += 8,
                    (NirType::Int { .. }, NirType::Int { .. }) => score += 8,
                    (NirType::Ptr(_), NirType::Ptr(_)) => score += 8,
                    _ => {
                        score -= 3;
                    }
                },
                AccessContext::StoreRhs { rhs_ty } => {
                    if rhs_ty == candidate {
                        score += 8;
                    }
                }
                AccessContext::LoadParent => {}
            }
        }
    }

    score
}

fn is_float_math_function(target: &str) -> bool {
    let name = target.trim_start_matches('_');
    let name = name.strip_prefix("std::").unwrap_or(name);
    let name = name.strip_prefix("imp_").unwrap_or(name);
    let name = name.split('@').next().unwrap_or(name);
    let name_lower = name.to_ascii_lowercase();
    matches!(
        name_lower.as_str(),
        "sqrt"
            | "sqrtf"
            | "sqrtl"
            | "sin"
            | "sinf"
            | "sinl"
            | "cos"
            | "cosf"
            | "cosl"
            | "tan"
            | "tanf"
            | "tanl"
            | "asin"
            | "asinf"
            | "asinl"
            | "acos"
            | "acosf"
            | "acosl"
            | "atan"
            | "atanf"
            | "atanl"
            | "atan2"
            | "atan2f"
            | "atan2l"
            | "sinh"
            | "sinhf"
            | "sinhl"
            | "cosh"
            | "coshf"
            | "coshl"
            | "tanh"
            | "tanhf"
            | "tanhl"
            | "exp"
            | "expf"
            | "expl"
            | "log"
            | "logf"
            | "logl"
            | "log10"
            | "log10f"
            | "log10l"
            | "pow"
            | "powf"
            | "powl"
            | "floor"
            | "floorf"
            | "floorl"
            | "ceil"
            | "ceilf"
            | "ceill"
            | "fabs"
            | "fabsf"
            | "fabsl"
            | "round"
            | "roundf"
            | "roundl"
            | "trunc"
            | "truncf"
            | "truncl"
            | "fmod"
            | "fmodf"
            | "fmodl"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn float_math_function_exact_matching() {
        assert!(is_float_math_function("sqrt"));
        assert!(is_float_math_function("sqrtf"));
        assert!(is_float_math_function("fabs"));
        assert!(is_float_math_function("fabsf"));
        assert!(is_float_math_function("__imp_cos"));
        assert!(is_float_math_function("pow@16"));

        // Integer abs and non-math substring collisions must return false
        assert!(!is_float_math_function("abs"));
        assert!(!is_float_math_function("tabs"));
        assert!(!is_float_math_function("cosine_dist"));
        assert!(!is_float_math_function("power_state"));
    }

    #[test]
    fn field_access_resolves_union_type() {
        let fields = vec![fission_midend_core::StructField {
            offset: 0,
            ty: NirType::Int {
                bits: 32,
                signed: true,
            },
            name: "field_0".to_string(),
        }];

        let struct_ty = NirType::Aggregate {
            size: 4,
            fields: fields.clone(),
        };

        // Call to sqrt(st->field_0)
        let body = vec![PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: "sqrtf".to_string(),
                args: vec![PreHirExpr::FieldAccess {
                    base: Box::new(PreHirExpr::Var("st".to_string())),
                    field_name: "field_0".to_string(),
                    offset: 0,
                    ty: NirType::Float { bits: 32 },
                }],
                ty: NirType::Float { bits: 32 },
            },
            Default::default(),
        )];

        let mut func = PreHirFunction {
            name: "test_fn".to_string(),
            is_64bit: true,
            params: vec![PreHirBinding {
                name: "st".to_string(),
                ty: NirType::Ptr(Box::new(struct_ty)),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            body,
            ..Default::default()
        };

        assert!(apply_union_resolve_pass(&mut func));
        if let NirType::Ptr(inner) = &func.params[0].ty {
            if let NirType::Aggregate { fields, .. } = inner.as_ref() {
                assert_eq!(fields[0].ty, NirType::Float { bits: 32 });
            } else {
                panic!("expected Aggregate");
            }
        } else {
            panic!("expected Ptr");
        }
    }
}
