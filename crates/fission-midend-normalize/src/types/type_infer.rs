use super::super::analysis::defuse::{DefinitionDependencyMap, collect_expr_vars};
/// Intra-function type inference pass.
///
/// Ghidra's `ActionInferTypes::propagateOneType` follows data-flow edges in the
/// full SSA graph. Here we approximate the same idea using Fission's already-
/// structured HIR: since the HIR is in near-SSA form (most variables are
/// single-assignment after normalization), we can reconstruct types by walking
/// the def map without a full data-flow framework.
///
/// Algorithm:
/// 1. `scan_def_types(body)` — build a `HashMap<name, PreHirExpr>` from the first
///    assignment to each variable anywhere in the body tree.
/// 2. `infer_type_for_binding(name, defs, visited)` — recursively derive the
///    type of a named binding.  If the definition is `Var(other)` we follow the
///    chain (cycle-protected with a `HashSet`); otherwise we call `expr_type`.
/// 3. `apply_type_inference_pass(func)` — for every `PreHirBinding` whose `ty` is
///    `Unknown` _and_ whose `surface_type_name` is unset, replace `ty` with the
///    inferred result.  Also re-derives `PreHirFunction.return_type` for the common
///    `return <var>;` pattern that previously always produced `undefined`.
///
/// This pass is binary-independent: it only propagates types
/// that are already embedded in typed sub-expressions (Const, Cast, Binary, …).
use crate::prelude::*;
use crate::{HashMap, HashSet};

mod reaching_returns;
mod return_type;

mod pointer_roles;
#[cfg(test)]
pub(super) use pointer_roles::CONTRIBUTOR_WALKS;
use pointer_roles::{
    BodyFacts, apply_address_contributor_param_pointer_types,
    apply_pointer_compare_peer_override_for_locals,
    apply_transitive_address_pointer_override_for_locals, apply_use_role_overrides_for_locals,
    promote_signed_neutral_word_load_pointees, rewrite_scalar_zero_alias_assignments,
};
pub(super) use pointer_roles::{
    PointerParamAddressContributors, ScalarInductionEvidence, collect_offset_temp_bases,
    pointer_compare_peer_promotions, pointer_compare_peer_promotions_with_evidence,
    scalar_induction_evidence, transitive_address_pointer_locals,
    transitive_address_pointer_locals_among, transitive_address_pointer_locals_with_dependencies,
    transitive_address_pointer_locals_with_evidence,
};
/// Collect the first assignment expression type for each named variable in the
/// body.  We store `(NirType, Option<String>)` where the Option carries the
/// target variable name when the RHS is a `Var` — so we can chain-resolve later.
///
/// Storing owned types (not references) avoids lifetime conflicts when we
/// later mutate `func` to apply the inferred types.
fn scan_def_types(stmts: &[PreHirStmt], defs: &mut HashMap<String, DefEntry>) {
    for stmt in stmts {
        scan_def_types_stmt(stmt, defs);
    }
}

/// Either a concrete type inferred from the expression, or the name of another
/// variable whose type we still need to chase (for `x = y` patterns).
#[derive(Debug, PartialEq)]
enum DefEntry {
    Known(NirType),
    Alias(String),
    TypedAlias {
        source: String,
        ty: NirType,
    },
    Derived {
        sources: HashSet<String>,
        ty: NirType,
    },
}

fn scan_def_types_stmt(stmt: &PreHirStmt, defs: &mut HashMap<String, DefEntry>) {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } => {
            if defs.contains_key(name.as_str()) {
                // Only record the first definition (near-SSA assumption).
                return;
            }
            let entry = match rhs {
                PreHirExpr::Var(src) => DefEntry::Alias(src.clone()),
                PreHirExpr::Cast { ty, expr } if matches!(expr.as_ref(), PreHirExpr::Var(_)) => {
                    let PreHirExpr::Var(source) = expr.as_ref() else {
                        unreachable!();
                    };
                    DefEntry::TypedAlias {
                        source: source.clone(),
                        ty: ty.clone(),
                    }
                }
                other => {
                    let ty = expr_type(other);
                    let mut sources = HashSet::default();
                    collect_value_provenance_vars(other, &mut sources);
                    if sources.is_empty() {
                        DefEntry::Known(ty)
                    } else {
                        DefEntry::Derived { sources, ty }
                    }
                }
            };
            defs.insert(name.clone(), entry);
        }
        PreHirStmt::Block(stmts) => scan_def_types(stmts, defs),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            scan_def_types(then_body, defs);
            scan_def_types(else_body, defs);
        }
        PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
            scan_def_types(body, defs)
        }
        PreHirStmt::For {
            init, update, body, ..
        } => {
            if let Some(i) = init {
                scan_def_types_stmt(i, defs);
            }
            if let Some(u) = update {
                scan_def_types_stmt(u, defs);
            }
            scan_def_types(body, defs);
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                scan_def_types(&case.body, defs);
            }
            scan_def_types(default, defs);
        }
        _ => {}
    }
}

fn collect_value_provenance_vars(expr: &PreHirExpr, out: &mut HashSet<String>) {
    match expr {
        PreHirExpr::Var(name) => {
            out.insert(name.clone());
        }
        PreHirExpr::Cast { ty, expr } => {
            if !matches!(
                ty,
                NirType::Bool | NirType::Float { .. } | NirType::Vector(_)
            ) && !matches!(ty, NirType::Int { bits, .. } if *bits < 32)
            {
                collect_value_provenance_vars(expr, out);
            }
        }
        PreHirExpr::PtrOffset { base: expr, .. } | PreHirExpr::AggregateCopy { src: expr, .. } => {
            collect_value_provenance_vars(expr, out);
        }
        PreHirExpr::Binary { op, lhs, rhs, .. } => match op {
            PreHirBinaryOp::Add => {
                collect_value_provenance_vars(lhs, out);
                collect_value_provenance_vars(rhs, out);
            }
            PreHirBinaryOp::Sub => {
                collect_value_provenance_vars(lhs, out);
            }
            _ => {}
        },
        PreHirExpr::Select {
            then_expr,
            else_expr,
            ..
        } => {
            collect_value_provenance_vars(then_expr, out);
            collect_value_provenance_vars(else_expr, out);
        }
        // The loaded value does not inherit the scalar role of its address.
        PreHirExpr::Unary { .. }
        | PreHirExpr::Load { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::FieldAccess { .. }
        | PreHirExpr::Call { .. }
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
}

/// Infer the type of a named binding by following its definition chain.
///
/// Returns `NirType::Unknown` when:
/// - the name has no definition in `defs`
/// - the definition's type is `Unknown` (e.g. another unresolved Var)
/// - a cycle is detected in the Var-chain
fn infer_type_for_binding(
    name: &str,
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
    visited: &mut HashSet<String>,
) -> NirType {
    if !visited.insert(name.to_owned()) {
        return NirType::Unknown;
    }
    match defs.get(name) {
        None => known_binding_types
            .get(name)
            .cloned()
            .unwrap_or(NirType::Unknown),
        Some(DefEntry::Known(ty)) if *ty != NirType::Unknown => ty.clone(),
        Some(DefEntry::Known(_)) => known_binding_types
            .get(name)
            .cloned()
            .unwrap_or(NirType::Unknown),
        Some(DefEntry::Alias(src)) => {
            let src = src.clone();
            let ty = infer_type_for_binding(&src, defs, known_binding_types, visited);
            // A global has no binding to say what it holds: the copy of it
            // keeps the type it is declared with.
            if ty == NirType::Unknown && crate::pipeline::is_file_scope_storage(&src) {
                return global_read_type(&src, known_binding_types.get(name));
            }
            ty
        }
        Some(DefEntry::TypedAlias { ty, .. }) if *ty != NirType::Unknown => ty.clone(),
        Some(DefEntry::TypedAlias { source, .. }) => {
            let source = source.clone();
            infer_type_for_binding(&source, defs, known_binding_types, visited)
        }
        Some(DefEntry::Derived { ty, .. }) if *ty != NirType::Unknown => ty.clone(),
        Some(DefEntry::Derived { .. }) => known_binding_types
            .get(name)
            .cloned()
            .unwrap_or(NirType::Unknown),
    }
}

/// The type of reading global `name` into a copy declared `copy`: an integer
/// as wide as the global and signed as the copy, which may be a whole register.
fn global_read_type(name: &str, copy: Option<&NirType>) -> NirType {
    let Some(&NirType::Int { bits, signed }) = copy else {
        return copy.cloned().unwrap_or(NirType::Unknown);
    };
    let sizes = crate::pipeline::global_extents(name);
    let held = sizes
        .first()
        .map(|&(_, size)| size)
        .filter(|size| matches!(size, 1 | 2 | 4 | 8))
        .filter(|size| sizes.iter().all(|&(_, other)| other == *size))
        .map_or(bits, |size| bits.min(size as u32 * 8));
    NirType::Int { bits: held, signed }
}

fn collect_known_binding_types(func: &PreHirFunction) -> HashMap<String, NirType> {
    let mut known = HashMap::default();
    for b in &func.params {
        if b.ty != NirType::Unknown {
            known.insert(b.name.clone(), b.ty.clone());
        }
    }
    for b in &func.locals {
        if b.ty != NirType::Unknown {
            known.insert(b.name.clone(), b.ty.clone());
        }
    }
    known
}

/// Apply the type inference pass to a function.
///
/// - Updates `PreHirBinding.ty` for all `locals` and `params` that have
///   `ty == Unknown` and no `surface_type_name` override.
/// - Re-derives `PreHirFunction.return_type` when it is `Unknown`.
///
/// Returns `true` when at least one binding/return type was strengthened.
pub fn apply_type_inference_pass(func: &mut PreHirFunction) -> bool {
    // Build the owned def map (no lifetime ties to func).
    let mut defs: HashMap<String, DefEntry> = HashMap::default();
    scan_def_types(&func.body, &mut defs);
    let dependencies = DefinitionDependencyMap::build(&func.body);
    let scalar_induction = scalar_induction_evidence(func);
    let mut known_binding_types = collect_known_binding_types(func);
    let mut changed = false;

    // Infer types for locals whose ty is Unknown.
    for binding in func.locals.iter_mut() {
        if binding.ty != NirType::Unknown || binding.surface_type_name.is_some() {
            continue;
        }
        let mut visited = HashSet::default();
        let inferred =
            infer_type_for_binding(&binding.name, &defs, &known_binding_types, &mut visited);
        if inferred != NirType::Unknown && binding.ty != inferred {
            binding.ty = inferred;
            known_binding_types.insert(binding.name.clone(), binding.ty.clone());
            changed = true;
        }
    }

    // Also update params (some params start as Unknown when they aren't
    // explicitly typed by hints).
    for binding in func.params.iter_mut() {
        if binding.ty != NirType::Unknown || binding.surface_type_name.is_some() {
            continue;
        }
        let mut visited = HashSet::default();
        let inferred =
            infer_type_for_binding(&binding.name, &defs, &known_binding_types, &mut visited);
        if inferred != NirType::Unknown && binding.ty != inferred {
            binding.ty = inferred;
            known_binding_types.insert(binding.name.clone(), binding.ty.clone());
            changed = true;
        }
    }

    // Re-derive the return type (no lifetime conflict — defs owns its data).
    let prev_return_type = func.return_type.clone();
    let rederived_int = return_type::rederive_return_type(
        &mut func.return_type,
        &func.surface_return_type_name,
        &func.body,
        &func.params,
        &defs,
        &known_binding_types,
    );
    changed |= return_type::promote_pointer_return_from_casts(
        &mut func.return_type,
        &func.surface_return_type_name,
        &func.body,
        &defs,
        &known_binding_types,
    );
    changed |= func.return_type != prev_return_type;

    let narrowed_return = return_type::narrow_zero_extended_return_width(
        func,
        &defs,
        &known_binding_types,
        rederived_int,
    );
    changed |= narrowed_return;
    changed |= return_type::promote_sub32_abi_return_width(func, &defs, &known_binding_types);
    changed |= return_type::promote_narrow_returned_temps_for_abi_return(func);
    changed |= return_type::strip_zero_extended_casts_to_declared_return_width(func);
    changed |= apply_use_role_overrides_for_locals(func, &scalar_induction);
    changed |= apply_pointer_compare_peer_override_for_locals(func, &scalar_induction);
    let rewrote_zero_aliases = rewrite_scalar_zero_alias_assignments(func);
    changed |= rewrote_zero_aliases;
    // `defs` and `dependencies` describe the assignments this pass started
    // from. Of the steps since, these two rewrite an assignment, and each
    // reports when it has. Stripping the casts off `return` expressions
    // rewrites statements too, but no definition fact reads a `return`; the
    // other steps set binding and return types only.
    let facts = if narrowed_return || rewrote_zero_aliases {
        BodyFacts::MayBeStale
    } else {
        BodyFacts::Current
    };
    changed |= apply_address_contributor_param_pointer_types(func, &defs, &dependencies, facts);
    changed |= apply_transitive_address_pointer_override_for_locals(
        func,
        &dependencies,
        &scalar_induction,
    );
    changed |= promote_signed_neutral_word_load_pointees(func, &dependencies);

    changed
}

#[cfg(test)]
mod tests {
    use crate::prelude::*;

    fn int_ty(bits: u32, signed: bool) -> NirType {
        NirType::Int { bits, signed }
    }

    fn make_assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_owned()),
            rhs,
        }
    }

    fn make_binding(name: &str) -> PreHirBinding {
        PreHirBinding {
            name: name.to_owned(),
            ty: NirType::Unknown,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }
    }

    fn make_typed_binding(name: &str, ty: NirType, origin: NirBindingOrigin) -> PreHirBinding {
        PreHirBinding {
            name: name.to_owned(),
            ty,
            surface_type_name: None,
            origin: Some(origin),
            initializer: None,
        }
    }

    fn make_param(name: &str, ty: NirType) -> PreHirBinding {
        PreHirBinding {
            name: name.to_owned(),
            ty,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }
    }

    fn make_func(
        locals: Vec<PreHirBinding>,
        body: Vec<PreHirStmt>,
        return_type: NirType,
    ) -> PreHirFunction {
        PreHirFunction {
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![],
            locals,
            return_type,
            surface_return_type_name: None,
            body,
            ..Default::default()
        }
    }

    /// `x = Const(42, uint)` → x.ty inferred as `uint`
    #[test]
    fn infers_type_from_const_assign() {
        let body = vec![make_assign(
            "x",
            PreHirExpr::Const(
                42,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            ),
        )];
        let mut func = make_func(vec![make_binding("x")], body, NirType::Unknown);
        super::apply_type_inference_pass(&mut func);
        assert_eq!(
            func.locals[0].ty,
            NirType::Int {
                bits: 32,
                signed: false
            }
        );
    }

    #[test]
    fn reports_change_and_reaches_fixpoint() {
        let body = vec![make_assign(
            "x",
            PreHirExpr::Const(
                42,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            ),
        )];
        let mut func = make_func(vec![make_binding("x")], body, NirType::Unknown);
        assert!(super::apply_type_inference_pass(&mut func));
        assert!(!super::apply_type_inference_pass(&mut func));
    }

    /// Chain: `y = x`, `x = Const(1, bool)` → y.ty inferred as `bool`
    #[test]
    fn infers_type_through_var_chain() {
        let body = vec![
            make_assign("x", PreHirExpr::Const(1, NirType::Bool)),
            make_assign("y", PreHirExpr::Var("x".to_owned())),
        ];
        let mut func = make_func(
            vec![make_binding("x"), make_binding("y")],
            body,
            NirType::Unknown,
        );
        super::apply_type_inference_pass(&mut func);
        assert_eq!(func.locals[1].ty, NirType::Bool);
    }

    /// Cycle: `a = b`, `b = a` → should not panic, both remain Unknown
    #[test]
    fn cycle_protection_does_not_panic() {
        let body = vec![
            make_assign("a", PreHirExpr::Var("b".to_owned())),
            make_assign("b", PreHirExpr::Var("a".to_owned())),
        ];
        let mut func = make_func(
            vec![make_binding("a"), make_binding("b")],
            body,
            NirType::Unknown,
        );
        super::apply_type_inference_pass(&mut func); // must not panic
        assert_eq!(func.locals[0].ty, NirType::Unknown);
        assert_eq!(func.locals[1].ty, NirType::Unknown);
    }

    /// `return x` where `x = Const(0, int)` → return_type inferred as `int`
    #[test]
    fn rederives_return_type_from_var() {
        let body = vec![
            make_assign(
                "x",
                PreHirExpr::Const(
                    0,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                ),
            ),
            PreHirStmt::Return(Some(PreHirExpr::Var("x".to_owned())), Default::default()),
        ];
        let mut func = make_func(vec![make_binding("x")], body, NirType::Unknown);
        super::apply_type_inference_pass(&mut func);
        assert_eq!(
            func.return_type,
            NirType::Int {
                bits: 32,
                signed: true
            }
        );
    }

    /// `x = g; return x;` -- a global has no binding: the return is as wide
    /// as the global, signed as the local that copies it, however wide that
    /// local's register is.
    #[test]
    fn rederives_return_type_from_a_local_that_copies_a_global() {
        crate::pipeline::with_globals(&[(0x4000, "g", 4)], || {
            let int = |bits, signed| NirType::Int { bits, signed };
            for (copy, returned) in [
                (int(32, true), int(32, true)),
                (int(64, false), int(32, false)),
            ] {
                let body = vec![
                    make_assign("x", PreHirExpr::Var("g".to_owned())),
                    PreHirStmt::Return(Some(PreHirExpr::Var("x".to_owned())), Default::default()),
                ];
                let mut x = make_binding("x");
                x.ty = copy;
                let mut func = make_func(vec![x], body, NirType::Unknown);
                super::apply_type_inference_pass(&mut func);
                assert_eq!(func.return_type, returned);
            }
        });
    }

    /// If return_type is already known, do not overwrite it.
    #[test]
    fn does_not_overwrite_known_return_type() {
        let body = vec![PreHirStmt::Return(
            Some(PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 64,
                    signed: false,
                },
            )),
            Default::default(),
        )];
        let existing_type = NirType::Int {
            bits: 32,
            signed: false,
        };
        let mut func = make_func(vec![], body, existing_type.clone());
        super::apply_type_inference_pass(&mut func);
        // return_type was non-Unknown going in — should NOT be changed by the pass
        // (the pass only updates when return_type is Unknown)
        assert_eq!(func.return_type, existing_type);
    }

    #[test]
    fn preserves_pointer_return_through_nested_integer_casts() {
        let uint = NirType::Int {
            bits: 32,
            signed: false,
        };
        let ulonglong = NirType::Int {
            bits: 64,
            signed: false,
        };
        let pointer = NirType::Ptr(Box::new(uint.clone()));
        let mut addr = make_binding("addr");
        addr.ty = pointer.clone();
        let body = vec![PreHirStmt::Return(
            Some(PreHirExpr::Cast {
                ty: uint.clone(),
                expr: Box::new(PreHirExpr::Cast {
                    ty: ulonglong,
                    expr: Box::new(PreHirExpr::Var("addr".to_owned())),
                }),
            }),
            Default::default(),
        )];
        let mut func = make_func(vec![addr], body, uint);

        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, pointer);
    }

    #[test]
    fn keeps_pointer_to_integer_arithmetic_scalar() {
        let uint = NirType::Int {
            bits: 32,
            signed: false,
        };
        let ulonglong = NirType::Int {
            bits: 64,
            signed: false,
        };
        let pointer = NirType::Ptr(Box::new(uint.clone()));
        let mut addr = make_binding("addr");
        addr.ty = pointer;
        let body = vec![PreHirStmt::Return(
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: ulonglong.clone(),
                    expr: Box::new(PreHirExpr::Var("addr".to_owned())),
                }),
                rhs: Box::new(PreHirExpr::Const(1, ulonglong.clone())),
                ty: ulonglong.clone(),
            }),
            Default::default(),
        )];
        let mut func = make_func(vec![addr], body, ulonglong.clone());

        super::apply_type_inference_pass(&mut func);
        assert_eq!(func.return_type, ulonglong);
    }

    #[test]
    fn null_return_arm_is_neutral_to_pointer_return_evidence() {
        let uint = NirType::Int {
            bits: 32,
            signed: false,
        };
        let pointer = NirType::Ptr(Box::new(uint.clone()));
        let mut addr = make_binding("addr");
        addr.ty = pointer.clone();
        let body = vec![PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("ok".to_owned()),
            then_body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Cast {
                    ty: uint.clone(),
                    expr: Box::new(PreHirExpr::Var("addr".to_owned())),
                }),
                Default::default(),
            )]
            .into(),
            else_body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Const(0, uint.clone())),
                Default::default(),
            )]
            .into(),
        }];
        let mut func = make_func(vec![addr], body, uint);

        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, pointer);
    }

    /// Cast expression: `x = (ulonglong)y` → x.ty inferred as `ulonglong`
    #[test]
    fn infers_type_from_cast_rhs() {
        let body = vec![make_assign(
            "x",
            PreHirExpr::Cast {
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
                expr: Box::new(PreHirExpr::Var("y".to_owned())),
            },
        )];
        let mut func = make_func(vec![make_binding("x")], body, NirType::Unknown);
        super::apply_type_inference_pass(&mut func);
        assert_eq!(
            func.locals[0].ty,
            NirType::Int {
                bits: 64,
                signed: false
            }
        );
    }

    /// surface_type_name set → ty must NOT be overwritten by inference.
    #[test]
    fn respects_surface_type_name_override() {
        let body = vec![make_assign(
            "x",
            PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            ),
        )];
        let mut binding = make_binding("x");
        binding.surface_type_name = Some("DWORD".to_owned());
        let mut func = make_func(vec![binding], body, NirType::Unknown);
        super::apply_type_inference_pass(&mut func);
        // ty must remain Unknown — only surface_type_name is authoritative
        assert_eq!(func.locals[0].ty, NirType::Unknown);
    }

    #[test]
    fn scalar_role_demotes_pointer_local_without_address_use() {
        let mut local = make_binding("acc");
        local.ty = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        let body = vec![make_assign(
            "acc",
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Mod,
                lhs: Box::new(PreHirExpr::Var("acc".to_owned())),
                rhs: Box::new(PreHirExpr::Const(
                    256,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                )),
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
            },
        )];
        let mut func = make_func(vec![local], body, NirType::Unknown);

        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(
            func.locals[0].ty,
            NirType::Int {
                bits: 64,
                signed: false
            }
        );
    }

    #[test]
    fn scalar_role_keeps_pointer_local_with_address_use() {
        let mut local = make_binding("ptr");
        local.ty = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        let body = vec![make_assign(
            "tmp",
            PreHirExpr::Load {
                ptr: Box::new(PreHirExpr::Var("ptr".to_owned())),
                ty: NirType::Int {
                    bits: 8,
                    signed: false,
                },
            },
        )];
        let mut func = make_func(vec![local, make_binding("tmp")], body, NirType::Unknown);

        assert!(super::apply_type_inference_pass(&mut func));
        assert!(matches!(func.locals[0].ty, NirType::Ptr(_)));
    }

    #[test]
    fn scalar_zero_alias_assignment_rewrites_pointer_zero_to_scalar_zero() {
        let mut zero = make_binding("rax");
        zero.ty = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        zero.initializer = Some(PreHirExpr::Const(0, zero.ty.clone()));
        let mut scalar = make_binding("acc");
        scalar.ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let mut func = make_func(
            vec![zero, scalar],
            vec![make_assign("acc", PreHirExpr::Var("rax".to_string()))],
            NirType::Unknown,
        );

        assert!(super::apply_type_inference_pass(&mut func));
        assert!(matches!(
            &func.body[0],
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs: PreHirExpr::Const(0, NirType::Int { bits: 64, signed: false }), .. } if name == "acc"
        ));
    }

    #[test]
    fn scalar_zero_alias_assignment_keeps_pointer_destination() {
        let mut zero = make_binding("rax");
        zero.ty = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        zero.initializer = Some(PreHirExpr::Const(0, zero.ty.clone()));
        let mut ptr = make_binding("ptr");
        ptr.ty = zero.ty.clone();
        let mut func = make_func(
            vec![zero, ptr],
            vec![make_assign("ptr", PreHirExpr::Var("rax".to_string()))],
            NirType::Unknown,
        );

        assert!(!super::rewrite_scalar_zero_alias_assignments(&mut func));
        assert!(matches!(
            &func.body[0],
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs: PreHirExpr::Var(src), .. } if name == "ptr" && src == "rax"
        ));
    }

    fn zero_alias_lifetime_func(body: Vec<PreHirStmt>) -> PreHirFunction {
        let ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let mut source = make_binding("source");
        source.ty = ty.clone();
        source.initializer = Some(PreHirExpr::Const(0, ty.clone()));
        let mut result = make_binding("result");
        result.ty = ty;
        make_func(vec![source, result], body, NirType::Unknown)
    }

    #[test]
    fn scalar_zero_alias_lifetime_preserves_redefined_source_and_self_copy() {
        let mut func = zero_alias_lifetime_func(vec![
            make_assign(
                "source",
                PreHirExpr::Call {
                    origin: None,
                    target: "produce_value".to_string(),
                    args: vec![],
                    ty: NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                },
            ),
            make_assign("source", PreHirExpr::Var("source".to_string())),
            make_assign("result", PreHirExpr::Var("source".to_string())),
        ]);
        let before = func.body.clone();
        assert!(!super::rewrite_scalar_zero_alias_assignments(&mut func));
        assert_eq!(func.body, before);
    }

    #[test]
    fn scalar_zero_alias_lifetime_preserves_nested_writes() {
        let write = make_assign(
            "source",
            PreHirExpr::Const(
                7,
                NirType::Int {
                    bits: 64,
                    signed: false,
                },
            ),
        );
        let containers = vec![
            PreHirStmt::Block(vec![write.clone()].into()),
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("condition".to_string()),
                then_body: vec![write.clone()].into(),
                else_body: vec![].into(),
            },
            PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Var("condition".to_string()),
                body: vec![write].into(),
            },
        ];
        for container in containers {
            let mut func = zero_alias_lifetime_func(vec![
                container,
                make_assign("result", PreHirExpr::Var("source".to_string())),
            ]);
            let before = func.body.clone();
            assert!(!super::rewrite_scalar_zero_alias_assignments(&mut func));
            assert_eq!(func.body, before);
        }
    }

    #[test]
    fn scalar_zero_alias_lifetime_preserves_address_taken_source() {
        let mut func = zero_alias_lifetime_func(vec![
            PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: "write_value".to_string(),
                    args: vec![PreHirExpr::AddressOfLocal("source".to_string())],
                    ty: NirType::Unknown,
                },
                Default::default(),
            ),
            make_assign("result", PreHirExpr::Var("source".to_string())),
        ]);
        let before = func.body.clone();
        assert!(!super::rewrite_scalar_zero_alias_assignments(&mut func));
        assert_eq!(func.body, before);
    }

    #[test]
    fn scalar_zero_alias_lifetime_preserves_initializer_escape() {
        let mut func = zero_alias_lifetime_func(vec![make_assign(
            "result",
            PreHirExpr::Var("source".to_string()),
        )]);
        let mut alias = make_binding("alias");
        alias.ty = NirType::Ptr(Box::new(func.locals[0].ty.clone()));
        alias.initializer = Some(PreHirExpr::AddressOfLocal("source".to_string()));
        func.locals.push(alias);
        let before = func.body.clone();
        assert!(!super::rewrite_scalar_zero_alias_assignments(&mut func));
        assert_eq!(func.body, before);
    }

    #[test]
    fn scalar_zero_alias_lifetime_preserves_runtime_parameter() {
        let mut func = zero_alias_lifetime_func(vec![make_assign(
            "result",
            PreHirExpr::Var("source".to_string()),
        )]);
        let mut param = func.locals.remove(0);
        param.origin = Some(NirBindingOrigin::ParamIndex(0));
        func.params.push(param);
        let before = func.body.clone();
        assert!(!super::rewrite_scalar_zero_alias_assignments(&mut func));
        assert_eq!(func.body, before);
    }

    #[test]
    fn scalar_zero_alias_lifetime_preserves_immutable_scalar_zero_rewrite() {
        let mut func = zero_alias_lifetime_func(vec![make_assign(
            "result",
            PreHirExpr::Var("source".to_string()),
        )]);
        assert!(super::rewrite_scalar_zero_alias_assignments(&mut func));
        assert!(matches!(
            &func.body[0],
            PreHirStmt::Assign {
                rhs: PreHirExpr::Const(0, _),
                ..
            }
        ));
    }

    #[test]
    fn pointer_add_offset_param_stays_integer_not_pointer() {
        // An offset parameter must remain integer even when the sum result is
        // pointer-typed.
        let ptr_ty = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let mut buf = make_binding("buf");
        buf.ty = ptr_ty.clone();
        let mut end = make_binding("end");
        end.ty = ptr_ty.clone();
        let mut len = make_binding("len");
        len.ty = u32_ty.clone();
        let body = vec![
            make_assign("buf", PreHirExpr::Var("param_1".to_string())),
            make_assign("len", PreHirExpr::Var("param_2".to_string())),
            make_assign(
                "end",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("buf".to_string())),
                    rhs: Box::new(PreHirExpr::Var("len".to_string())),
                    ty: ptr_ty.clone(),
                },
            ),
            make_assign(
                "byte",
                PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("buf".to_string())),
                    ty: NirType::Int {
                        bits: 8,
                        signed: false,
                    },
                },
            ),
        ];
        let mut func = make_func(
            vec![buf, end, len, make_binding("byte")],
            body,
            NirType::Unknown,
        );
        func.params = vec![
            make_param("param_1", u32_ty.clone()),
            make_param("param_2", u32_ty.clone()),
        ];

        let _ = super::apply_type_inference_pass(&mut func);
        // buf param may become pointer via load of buf alias.
        // len must not be promoted to pointer via the Add.
        assert!(
            !matches!(func.params[1].ty, NirType::Ptr(_)),
            "len/param_2 must stay integer, got {:?}",
            func.params[1].ty
        );
    }

    #[test]
    fn load_through_param_alias_promotes_param_to_pointer() {
        let ptr_ty = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let body = vec![
            make_assign("p", PreHirExpr::Var("param_1".to_string())),
            make_assign(
                "byte",
                PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("p".to_string())),
                    ty: NirType::Int {
                        bits: 8,
                        signed: false,
                    },
                },
            ),
        ];
        let mut func = make_func(
            vec![make_binding("p"), make_binding("byte")],
            body,
            NirType::Unknown,
        );
        func.params = vec![make_param("param_1", u32_ty)];

        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.params[0].ty, ptr_ty);
    }

    #[test]
    fn sign_extended_int_parameter_index_stays_an_integer() {
        // byte = *(base + (long)param_1), base an integer-typed local and
        // param_1 an `int`: the index of `movsxd`. It is what an
        // `*(base + (long)(int)param_1)` becomes once the `(int)` is dropped as
        // redundant, and it must type param_1 the same way: an `int`. Turning it
        // into a 64-bit pointer would make every existing use read the whole
        // register instead of the 32-bit argument.
        let i32_ty = int_ty(32, true);
        let i64_ty = int_ty(64, true);
        let body = vec![make_assign(
            "byte",
            PreHirExpr::Load {
                ptr: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("base".into())),
                    rhs: Box::new(PreHirExpr::Cast {
                        ty: i64_ty.clone(),
                        expr: Box::new(PreHirExpr::Var("param_1".into())),
                    }),
                    ty: i64_ty.clone(),
                }),
                ty: int_ty(8, false),
            },
        )];
        let mut func = make_func(
            vec![
                make_typed_binding("base", i64_ty, NirBindingOrigin::Temp),
                make_binding("byte"),
            ],
            body,
            NirType::Unknown,
        );
        func.is_64bit = true;
        func.params = vec![make_param("param_1", i32_ty.clone())];

        super::apply_type_inference_pass(&mut func);

        assert_eq!(func.params[0].ty, i32_ty);
    }

    /// The type `param_1`, declared `param_ty`, has after type inference over
    /// `byte = *(base + (cast_ty)param_1)` with `base` a word-sized integer.
    fn param_type_after_casted_load(
        is_64bit: bool,
        param_ty: NirType,
        cast_ty: NirType,
    ) -> NirType {
        let word_ty = int_ty(if is_64bit { 64 } else { 32 }, false);
        let body = vec![make_assign(
            "byte",
            PreHirExpr::Load {
                ptr: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("base".into())),
                    rhs: Box::new(PreHirExpr::Cast {
                        ty: cast_ty,
                        expr: Box::new(PreHirExpr::Var("param_1".into())),
                    }),
                    ty: word_ty.clone(),
                }),
                ty: int_ty(8, false),
            },
        )];
        let mut func = make_func(
            vec![
                make_typed_binding("base", word_ty, NirBindingOrigin::Temp),
                make_binding("byte"),
            ],
            body,
            NirType::Unknown,
        );
        func.is_64bit = is_64bit;
        func.params = vec![make_param("param_1", param_ty)];
        super::apply_type_inference_pass(&mut func);
        func.params.remove(0).ty
    }

    #[test]
    fn extended_index_is_judged_by_the_pointer_width_of_the_target() {
        let ptr_ty = NirType::Ptr(Box::new(int_ty(8, false)));
        // Narrower than a pointer: every widening cast yields an index.
        for (is_64bit, param_bits, word_bits) in [(true, 32, 64), (true, 16, 64), (false, 16, 32)] {
            for signed in [true, false] {
                let param_ty = int_ty(param_bits, signed);
                assert_eq!(
                    param_type_after_casted_load(
                        is_64bit,
                        param_ty.clone(),
                        int_ty(word_bits, signed)
                    ),
                    param_ty,
                    "64-bit target: {is_64bit}"
                );
            }
        }
        // As wide as a pointer: a change of sign hides no address.
        for (is_64bit, word_bits) in [(true, 64), (false, 32)] {
            assert_eq!(
                param_type_after_casted_load(
                    is_64bit,
                    int_ty(word_bits, false),
                    int_ty(word_bits, true)
                ),
                ptr_ty,
                "64-bit target: {is_64bit}"
            );
        }
    }

    #[test]
    fn casted_cursor_load_keeps_parameter_pointer_despite_end_pointer_add() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let ptr_ty = NirType::Ptr(Box::new(u8_ty.clone()));
        let body = vec![
            make_assign("cursor_word", PreHirExpr::Var("buffer_param".to_string())),
            make_assign(
                "end_word",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("buffer_param".to_string())),
                    rhs: Box::new(PreHirExpr::Var("length_param".to_string())),
                    ty: u32_ty.clone(),
                },
            ),
            make_assign(
                "cursor",
                PreHirExpr::Cast {
                    ty: ptr_ty.clone(),
                    expr: Box::new(PreHirExpr::Var("cursor_word".to_string())),
                },
            ),
            make_assign(
                "byte",
                PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("cursor".to_string())),
                    ty: u8_ty,
                },
            ),
        ];
        let mut cursor = make_binding("cursor");
        cursor.ty = ptr_ty.clone();
        let mut func = make_func(
            vec![
                make_binding("cursor_word"),
                make_binding("end_word"),
                cursor,
                make_binding("byte"),
            ],
            body,
            NirType::Unknown,
        );
        func.params = vec![
            make_param("buffer_param", u32_ty.clone()),
            make_param("length_param", u32_ty.clone()),
        ];

        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.params[0].ty, ptr_ty);
        assert_eq!(func.params[1].ty, u32_ty);
    }

    #[test]
    fn pointer_word_roundtrip_preserves_cursor_and_end_sentinel_roles() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let ptr_ty = NirType::Ptr(Box::new(u8_ty.clone()));
        let body = vec![
            make_assign(
                "end_word",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("buffer".to_string())),
                    rhs: Box::new(PreHirExpr::Var("length".to_string())),
                    ty: u32_ty.clone(),
                },
            ),
            make_assign("cursor", PreHirExpr::Var("buffer".to_string())),
            make_assign(
                "cursor_word",
                PreHirExpr::Cast {
                    ty: u32_ty.clone(),
                    expr: Box::new(PreHirExpr::Var("cursor".to_string())),
                },
            ),
            make_assign(
                "cursor_word",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("cursor_word".to_string())),
                    rhs: Box::new(PreHirExpr::Const(1, u32_ty.clone())),
                    ty: u32_ty.clone(),
                },
            ),
            make_assign(
                "cursor",
                PreHirExpr::Cast {
                    ty: ptr_ty.clone(),
                    expr: Box::new(PreHirExpr::Var("cursor_word".to_string())),
                },
            ),
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Var("cursor".to_string())),
                    ty: u8_ty,
                },
                rhs: PreHirExpr::Const(0, u32_ty.clone()),
            },
            PreHirStmt::DoWhile {
                origin: Default::default(),
                body: Vec::new().into(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Ne,
                    lhs: Box::new(PreHirExpr::Var("end_word".to_string())),
                    rhs: Box::new(PreHirExpr::Var("cursor_word".to_string())),
                    ty: NirType::Bool,
                },
            },
        ];
        let mut cursor = make_binding("cursor");
        cursor.ty = ptr_ty.clone();
        let mut cursor_word = make_binding("cursor_word");
        cursor_word.ty = u32_ty.clone();
        let mut end_word = make_binding("end_word");
        end_word.ty = u32_ty.clone();
        let mut func = make_func(vec![cursor, cursor_word, end_word], body, NirType::Unknown);
        func.params = vec![
            make_param("buffer", ptr_ty.clone()),
            make_param("length", u32_ty),
        ];

        for _ in 0..3 {
            super::apply_type_inference_pass(&mut func);
        }

        assert_eq!(func.locals[0].ty, ptr_ty);
        assert!(matches!(func.locals[1].ty, NirType::Ptr(_)));
        assert!(matches!(func.locals[2].ty, NirType::Ptr(_)));
    }

    #[test]
    fn reused_load_and_cursor_binding_keeps_definition_scoped_address_root() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let ptr_ty = NirType::Ptr(Box::new(u8_ty.clone()));
        let body = vec![
            make_assign(
                "shared",
                PreHirExpr::Cast {
                    ty: ptr_ty.clone(),
                    expr: Box::new(PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("state_param".to_string())),
                        ty: u8_ty.clone(),
                    }),
                },
            ),
            make_assign(
                "shared",
                PreHirExpr::Cast {
                    ty: ptr_ty.clone(),
                    expr: Box::new(PreHirExpr::Var("buffer_param".to_string())),
                },
            ),
            make_assign(
                "byte",
                PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("shared".to_string())),
                    ty: u8_ty,
                },
            ),
        ];
        let mut shared = make_binding("shared");
        shared.ty = ptr_ty.clone();
        let mut func = make_func(vec![shared, make_binding("byte")], body, NirType::Unknown);
        func.params = vec![
            make_param("state_param", u32_ty.clone()),
            make_param("buffer_param", u32_ty),
        ];

        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.params[0].ty, ptr_ty);
        assert!(matches!(func.params[1].ty, NirType::Ptr(_)));
    }

    #[test]
    fn load_after_cursor_redefinition_promotes_base_parameter_only() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let body = vec![
            make_assign("base_alias", PreHirExpr::Var("base_param".into())),
            make_assign("cursor", PreHirExpr::Var("index".into())),
            make_assign(
                "cursor",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("cursor".into())),
                    rhs: Box::new(PreHirExpr::Var("base_alias".into())),
                    ty: u64_ty.clone(),
                },
            ),
            make_assign(
                "value",
                PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("cursor".into())),
                    ty: u8_ty.clone(),
                },
            ),
        ];
        let mut cursor = make_binding("cursor");
        cursor.ty = u64_ty.clone();
        let mut index = make_binding("index");
        index.ty = u64_ty.clone();
        let mut func = make_func(
            vec![
                make_binding("base_alias"),
                cursor,
                index,
                make_binding("value"),
            ],
            body,
            NirType::Unknown,
        );
        func.params = vec![
            make_param("base_param", u64_ty.clone()),
            make_param("limit_param", u64_ty.clone()),
        ];

        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.params[0].ty, NirType::Ptr(Box::new(u8_ty)));
        assert_eq!(func.params[1].ty, u64_ty);
        assert!(matches!(func.locals[0].ty, NirType::Ptr(_)));
        assert!(matches!(func.locals[1].ty, NirType::Ptr(_)));
        assert!(matches!(func.locals[2].ty, NirType::Int { .. }));
    }

    #[test]
    fn scalar_comparison_alias_does_not_promote_param_to_pointer() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let body = vec![
            make_assign("limit", PreHirExpr::Var("param_1".to_string())),
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Lt,
                    lhs: Box::new(PreHirExpr::Var("i".to_string())),
                    rhs: Box::new(PreHirExpr::Var("limit".to_string())),
                    ty: NirType::Bool,
                },
                then_body: Vec::new().into(),
                else_body: Vec::new().into(),
            },
        ];
        let mut limit = make_binding("limit");
        limit.ty = u64_ty.clone();
        let mut idx = make_binding("i");
        idx.ty = u64_ty.clone();
        let mut func = make_func(vec![limit, idx], body, NirType::Unknown);
        func.params = vec![make_param("param_1", u64_ty.clone())];
        let dependencies = super::DefinitionDependencyMap::build(&func.body);
        assert!(!super::apply_address_contributor_param_pointer_types(
            &mut func,
            &[(
                "limit".to_string(),
                super::DefEntry::Alias("param_1".to_string())
            )]
            .into_iter()
            .collect::<HashMap<_, _>>(),
            &dependencies,
            super::BodyFacts::MayBeStale,
        ));
        assert_eq!(func.params[0].ty, u64_ty);
    }

    #[test]
    fn narrows_zero_extended_return_width_from_all_arms() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let mut func = PreHirFunction {
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![
                make_param("param_1", u32_ty.clone()),
                make_param("param_2", u32_ty.clone()),
            ],
            locals: vec![],
            return_type: u64_ty.clone(),
            surface_return_type_name: None,
            body: vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("cond".to_owned()),
                    then_body: vec![PreHirStmt::Return(
                        Some(PreHirExpr::Cast {
                            ty: u64_ty.clone(),
                            expr: Box::new(PreHirExpr::Var("param_2".to_owned())),
                        }),
                        Default::default(),
                    )]
                    .into(),
                    else_body: vec![].into(),
                },
                PreHirStmt::Return(
                    Some(PreHirExpr::Var("param_1".to_owned())),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        let changed = super::apply_type_inference_pass(&mut func);
        assert!(changed);
        assert_eq!(func.return_type, u32_ty);
        let PreHirStmt::If { then_body, .. } = &func.body[0] else {
            panic!("expected if");
        };
        assert!(matches!(
            &then_body[0],
            PreHirStmt::Return(Some(PreHirExpr::Var(name)), _) if name == "param_2"
        ));
    }

    #[test]
    fn strips_zero_extended_return_cast_when_return_width_is_already_narrow() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let mut func = PreHirFunction {
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![make_param("param_1", u32_ty.clone())],
            locals: vec![],
            return_type: u32_ty,
            surface_return_type_name: None,
            body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Cast {
                    ty: u64_ty,
                    expr: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Var("param_1".to_owned())),
                        rhs: Box::new(PreHirExpr::Const(
                            10,
                            NirType::Int {
                                bits: 32,
                                signed: true,
                            },
                        )),
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    }),
                }),
                Default::default(),
            )],
            ..Default::default()
        };

        let changed = super::apply_type_inference_pass(&mut func);

        assert!(changed);
        assert!(matches!(
            &func.body[0],
            PreHirStmt::Return(
                Some(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    ..
                }),
                _
            )
        ));
    }

    #[test]
    fn keeps_wide_return_when_any_arm_lacks_narrow_evidence() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let mut func = PreHirFunction {
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![make_param("param_1", u32_ty)],
            locals: vec![],
            return_type: u64_ty.clone(),
            surface_return_type_name: None,
            body: vec![
                PreHirStmt::Return(
                    Some(PreHirExpr::Cast {
                        ty: u64_ty.clone(),
                        expr: Box::new(PreHirExpr::Var("param_1".to_owned())),
                    }),
                    Default::default(),
                ),
                PreHirStmt::Return(
                    Some(PreHirExpr::Var("unknown_wide".to_owned())),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        let changed = super::apply_type_inference_pass(&mut func);
        assert!(!changed);
        assert_eq!(func.return_type, u64_ty);
    }

    /// Issue #2076: `cmov %rdi, %rax` over a 32-bit computation joins a 64-bit
    /// argument and a 32-bit value in one register. The register's first write
    /// is the 32-bit one, but the second write can pass the whole argument
    /// through, so the return must not be typed by the first write alone.
    fn join_return_func(arm_ty: NirType) -> PreHirFunction {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let shift = PreHirExpr::Binary {
            op: PreHirBinaryOp::Div,
            lhs: Box::new(PreHirExpr::Var("param_2".to_owned())),
            rhs: Box::new(PreHirExpr::Const(128, u32_ty.clone())),
            ty: u32_ty.clone(),
        };
        let mix = PreHirExpr::Binary {
            op: PreHirBinaryOp::Xor,
            lhs: Box::new(PreHirExpr::Var("param_2".to_owned())),
            rhs: Box::new(PreHirExpr::Const(7, u32_ty.clone())),
            ty: u32_ty.clone(),
        };
        PreHirFunction {
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![
                make_param("param_1", arm_ty),
                make_param("param_2", u32_ty.clone()),
            ],
            locals: vec![make_typed_binding("rax", u64_ty, NirBindingOrigin::Temp)],
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            body: vec![
                make_assign("rax", shift),
                make_assign(
                    "rax",
                    PreHirExpr::Select {
                        cond: Box::new(PreHirExpr::Var("param_2".to_owned())),
                        then_expr: Box::new(PreHirExpr::Var("param_1".to_owned())),
                        else_expr: Box::new(mix),
                        ty: u32_ty,
                    },
                ),
                PreHirStmt::Return(Some(PreHirExpr::Var("rax".to_owned())), Default::default()),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn return_join_register_is_as_wide_as_any_value_that_reaches_it() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let mut func = join_return_func(u64_ty.clone());
        super::apply_type_inference_pass(&mut func);
        assert_eq!(func.return_type, u64_ty);
    }

    /// Negative control: when every write to the joined register is 32 bits the
    /// return stays 32 bits.
    #[test]
    fn return_join_register_of_only_narrow_writes_stays_narrow() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let mut func = join_return_func(u32_ty.clone());
        super::apply_type_inference_pass(&mut func);
        assert_eq!(func.return_type, u32_ty);
    }

    /// `rax = p2 / 128; rax = (uint)(p1 | 7); rax = (ulong)rax; return rax`: an
    /// operation cuts its operands to its own width, and widening a register
    /// in place adds nothing to what it holds.
    #[test]
    fn a_32_bit_operation_on_a_wide_register_returns_32_bits() {
        let [u32_ty, u64_ty] = [32, 64].map(|bits| NirType::Int {
            bits,
            signed: false,
        });
        let mixed = |ty: &NirType| PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(PreHirExpr::Var("param_1".to_owned())),
            rhs: Box::new(PreHirExpr::Const(7, u32_ty.clone())),
            ty: ty.clone(),
        };
        let widened = PreHirExpr::Cast {
            ty: u64_ty.clone(),
            expr: Box::new(PreHirExpr::Var("rax".to_owned())),
        };
        for ty in [&u32_ty, &u64_ty] {
            let mut func = join_return_func(u64_ty.clone());
            func.body[1] = make_assign("rax", mixed(ty));
            func.body.insert(2, make_assign("rax", widened.clone()));
            super::apply_type_inference_pass(&mut func);
            assert_eq!(func.return_type, *ty);
        }
    }

    /// A register used as scratch for a 64-bit value and then overwritten by the
    /// 32-bit result before the return: the wide write cannot reach the return.
    #[test]
    fn return_join_register_ignores_a_wide_write_that_is_overwritten() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let mut func = join_return_func(u64_ty.clone());
        let narrow = |divisor: i64| PreHirExpr::Binary {
            op: PreHirBinaryOp::Div,
            lhs: Box::new(PreHirExpr::Var("param_2".to_owned())),
            rhs: Box::new(PreHirExpr::Const(divisor, u32_ty.clone())),
            ty: u32_ty.clone(),
        };
        func.body = vec![
            make_assign("rax", narrow(64)),
            make_assign("rax", PreHirExpr::Var("param_1".to_owned())),
            make_assign("rax", narrow(128)),
            PreHirStmt::Return(Some(PreHirExpr::Var("rax".to_owned())), Default::default()),
        ];
        super::apply_type_inference_pass(&mut func);
        assert_eq!(func.return_type, u32_ty);
    }

    /// `rax` first holds the 16-bit mask of a masked store, then the 64-bit
    /// accumulator of the loop around it; the other return is a constant. The
    /// candidates disagree, and the first write must not narrow the result.
    #[test]
    fn disagreeing_return_candidates_are_as_wide_as_the_writes_that_reach_them() {
        let int = |bits| NirType::Int {
            bits,
            signed: false,
        };
        let load = PreHirExpr::Load {
            ptr: Box::new(PreHirExpr::Var("param_1".to_owned())),
            ty: int(64),
        };
        let add = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var("rax".to_owned())),
            rhs: Box::new(load),
            ty: int(64),
        };
        let mut func = make_func(
            // The register binding is typed at register width, as the builder
            // types it.
            vec![make_typed_binding("rax", int(64), NirBindingOrigin::Temp)],
            vec![
                make_assign("rax", PreHirExpr::Var("param_2".to_owned())),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("param_2".to_owned()),
                    then_body: std::rc::Rc::new(vec![
                        make_assign("rax", PreHirExpr::Const(0, int(64))),
                        make_assign("rax", add),
                        PreHirStmt::Return(
                            Some(PreHirExpr::Var("rax".to_owned())),
                            Default::default(),
                        ),
                    ]),
                    else_body: std::rc::Rc::new(vec![PreHirStmt::Return(
                        Some(PreHirExpr::Const(0, int(32))),
                        Default::default(),
                    )]),
                },
            ],
            NirType::Unknown,
        );
        func.params = vec![
            make_param("param_1", NirType::Ptr(Box::new(int(64)))),
            make_param("param_2", int(16)),
        ];
        super::apply_type_inference_pass(&mut func);
        assert_eq!(func.return_type, int(64));
    }

    #[test]
    fn narrows_mixed_zero_extended_return_candidates_to_signed_width() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let mut func = PreHirFunction {
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![make_param("param_1", i32_ty.clone())],
            locals: vec![PreHirBinding {
                name: "tmp".to_owned(),
                ty: u32_ty,
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            }],
            return_type: u64_ty,
            surface_return_type_name: None,
            body: vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("cond".to_owned()),
                    then_body: vec![PreHirStmt::Return(
                        Some(PreHirExpr::Var("param_1".to_owned())),
                        Default::default(),
                    )]
                    .into(),
                    else_body: vec![].into(),
                },
                PreHirStmt::Return(Some(PreHirExpr::Var("tmp".to_owned())), Default::default()),
            ],
            ..Default::default()
        };

        let changed = super::apply_type_inference_pass(&mut func);

        assert!(changed);
        assert_eq!(func.return_type, i32_ty);
    }

    #[test]
    fn narrows_zero_extended_return_through_typed_alias_slot() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let i64_ty = NirType::Int {
            bits: 64,
            signed: true,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let local = |name: &str, ty: NirType| PreHirBinding {
            name: name.to_owned(),
            ty,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        };
        let mut func = PreHirFunction {
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![make_param("param_1", i32_ty.clone())],
            locals: vec![
                local("rdi", i64_ty.clone()),
                local("wide_acc", i64_ty),
                local("ret32", u32_ty),
                local("ret64", u64_ty.clone()),
            ],
            return_type: u64_ty,
            surface_return_type_name: None,
            body: vec![
                make_assign("rdi", PreHirExpr::Var("param_1".to_owned())),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("cond".to_owned()),
                    then_body: vec![PreHirStmt::Return(
                        Some(PreHirExpr::Var("rdi".to_owned())),
                        Default::default(),
                    )]
                    .into(),
                    else_body: vec![].into(),
                },
                make_assign("ret32", PreHirExpr::Var("wide_acc".to_owned())),
                make_assign("ret64", PreHirExpr::Var("ret32".to_owned())),
                PreHirStmt::Return(
                    Some(PreHirExpr::Var("ret64".to_owned())),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        let changed = super::apply_type_inference_pass(&mut func);

        assert!(changed);
        assert_eq!(func.return_type, i32_ty);
    }

    #[test]
    fn promotes_same_width_zero_extended_return_signedness_through_alias_slot() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let i64_ty = NirType::Int {
            bits: 64,
            signed: true,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let local = |name: &str, ty: NirType| PreHirBinding {
            name: name.to_owned(),
            ty,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        };
        let mut func = PreHirFunction {
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![make_param("param_1", i32_ty.clone())],
            locals: vec![
                local("rdi", i64_ty.clone()),
                local("wide_acc", i64_ty),
                local("ret32", u32_ty.clone()),
                local("ret64", u64_ty),
            ],
            return_type: u32_ty,
            surface_return_type_name: None,
            body: vec![
                make_assign("rdi", PreHirExpr::Var("param_1".to_owned())),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("cond".to_owned()),
                    then_body: vec![PreHirStmt::Return(
                        Some(PreHirExpr::Var("rdi".to_owned())),
                        Default::default(),
                    )]
                    .into(),
                    else_body: vec![].into(),
                },
                make_assign("ret32", PreHirExpr::Var("wide_acc".to_owned())),
                make_assign("ret64", PreHirExpr::Var("ret32".to_owned())),
                PreHirStmt::Return(
                    Some(PreHirExpr::Var("ret64".to_owned())),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        let changed = super::apply_type_inference_pass(&mut func);

        assert!(changed);
        assert_eq!(func.return_type, i32_ty);
    }

    /// `validate_input`-style: function with ulonglong return type where all return
    /// expressions are 64-bit constants whose values fit in 32 bits and have bit 31
    /// set (i.e., negative signed ints).  Expected: return type narrows to `int` and
    /// constants are rewritten to their signed 32-bit equivalents.
    #[test]
    fn narrows_u64_constant_returns_to_signed_i32() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        // Simulates: return -1; return -2; return param1 + param2;
        // After narrowing, constants should become -1, -2 and return type int.
        let mut func = PreHirFunction {
            name: "validate_input".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![
                make_param(
                    "param_1",
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                ),
                make_param(
                    "param_2",
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                ),
            ],
            locals: vec![],
            return_type: u64_ty.clone(),
            surface_return_type_name: None,
            body: vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("c1".to_owned()),
                    then_body: vec![PreHirStmt::Return(
                        Some(PreHirExpr::Const(
                            4294967295, // 0xFFFFFFFF = -1 as u32
                            u64_ty.clone(),
                        )),
                        Default::default(),
                    )]
                    .into(),
                    else_body: vec![].into(),
                },
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("c2".to_owned()),
                    then_body: vec![PreHirStmt::Return(
                        Some(PreHirExpr::Const(
                            4294967294, // 0xFFFFFFFE = -2 as u32
                            u64_ty.clone(),
                        )),
                        Default::default(),
                    )]
                    .into(),
                    else_body: vec![].into(),
                },
                // Simulate: return (ulonglong)(uint)(int)(param_1 + param_2)
                // The outer u64 ZExt cast is what the decompiler produces for x86-64.
                PreHirStmt::Return(
                    Some(PreHirExpr::Cast {
                        ty: u64_ty.clone(),
                        expr: Box::new(PreHirExpr::Cast {
                            ty: NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                            expr: Box::new(PreHirExpr::Binary {
                                op: PreHirBinaryOp::Add,
                                lhs: Box::new(PreHirExpr::Var("param_1".to_owned())),
                                rhs: Box::new(PreHirExpr::Var("param_2".to_owned())),
                                ty: NirType::Int {
                                    bits: 32,
                                    signed: true,
                                },
                            }),
                        }),
                    }),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        let changed = super::apply_type_inference_pass(&mut func);

        assert!(changed, "pass should change something");
        assert_eq!(func.return_type, i32_ty, "return type should narrow to int");

        // Verify constants were rewritten to their signed 32-bit values.
        let PreHirStmt::If { then_body, .. } = &func.body[0] else {
            panic!("expected if statement");
        };
        let PreHirStmt::Return(Some(PreHirExpr::Const(v, ty)), _) = &then_body[0] else {
            panic!("expected return const");
        };
        assert_eq!(*v, -1i64, "0xFFFFFFFF should become -1");
        assert_eq!(*ty, i32_ty);
    }

    /// signum-style: single `return xVar` after `xVar = cond ? 1 : (cond2 ? 0 : 0xffffffff)`.
    /// signum O2: setnz→neg returns -1/0; must not declare `uchar` return or
    /// recompilation truncates `-1` to `255`.
    #[test]
    fn promotes_uchar_return_after_setnz_neg_to_signed_i32() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let mut func = PreHirFunction {
            name: "signum_setnz_neg".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![make_param(
                "param_1",
                NirType::Int {
                    bits: 32,
                    signed: true,
                },
            )],
            locals: vec![PreHirBinding {
                name: "uVar2".to_owned(),
                ty: u8_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            // Wrong narrow from setcc lane.
            return_type: u8_ty.clone(),
            surface_return_type_name: None,
            body: vec![
                make_assign(
                    "uVar2",
                    PreHirExpr::Unary {
                        op: PreHirUnaryOp::Not,
                        expr: Box::new(PreHirExpr::Var("zf".into())),
                        ty: u8_ty.clone(),
                    },
                ),
                make_assign(
                    "uVar2",
                    PreHirExpr::Unary {
                        op: PreHirUnaryOp::Neg,
                        expr: Box::new(PreHirExpr::Var("uVar2".into())),
                        ty: i32_ty.clone(),
                    },
                ),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("cond".into()),
                    then_body: vec![PreHirStmt::Return(
                        Some(PreHirExpr::Var("uVar2".into())),
                        Default::default(),
                    )]
                    .into(),
                    else_body: vec![PreHirStmt::Return(
                        Some(PreHirExpr::Const(1, i32_ty.clone())),
                        Default::default(),
                    )]
                    .into(),
                },
            ],
            ..Default::default()
        };
        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(
            func.return_type, i32_ty,
            "setnz+neg return must stay signed int, not uchar"
        );
        assert_eq!(
            func.locals[0].ty, i32_ty,
            "returned setnz+neg temp must widen with the ABI return"
        );
    }

    /// `if (a == b) return 1; return a > 7 && b < 3;` compiled to `mov al, 1` and
    /// `setl al; and al, cl`: every value returned is a truth value, and the
    /// machine writes the low byte alone. Lifting the setcc-derived `uchar` to
    /// `int` claims the register's high bits, which nothing wrote.
    #[test]
    fn a_function_returning_only_truth_values_is_bool_not_int() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let truth_and = PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::SGe,
                lhs: Box::new(PreHirExpr::Var("param_1".into())),
                rhs: Box::new(PreHirExpr::Const(8, i32_ty.clone())),
                ty: NirType::Bool,
            }),
            rhs: Box::new(PreHirExpr::Var("flag".into())),
            ty: u8_ty.clone(),
        };
        let build = |other: PreHirExpr| PreHirFunction {
            name: "either".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![make_param("param_1", i32_ty.clone())],
            locals: vec![PreHirBinding {
                name: "flag".to_owned(),
                ty: NirType::Bool,
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            return_type: u8_ty.clone(),
            surface_return_type_name: None,
            body: vec![PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("cond".into()),
                then_body: vec![PreHirStmt::Return(Some(other), Default::default())].into(),
                else_body: vec![PreHirStmt::Return(
                    Some(truth_and.clone()),
                    Default::default(),
                )]
                .into(),
            }],
            ..Default::default()
        };

        let mut func = build(PreHirExpr::Const(1, u8_ty.clone()));
        super::apply_type_inference_pass(&mut func);
        assert_eq!(func.return_type, NirType::Bool);

        // Positive control: a return that is not a truth value keeps the
        // lift to a 32-bit integer.
        let mut func = build(PreHirExpr::Const(2, u8_ty.clone()));
        super::apply_type_inference_pass(&mut func);
        assert_eq!(func.return_type, i32_ty);
    }

    /// Return type already i32, but join temp stayed uchar after setnz+neg
    /// (x64 signum O2 after partial-reg compose). Recompilation truncates -1.
    #[test]
    fn promotes_uchar_return_temp_when_return_already_i32() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let mut func = PreHirFunction {
            name: "signum_temp_width".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![make_param(
                "param_1",
                NirType::Int {
                    bits: 32,
                    signed: true,
                },
            )],
            locals: vec![PreHirBinding {
                name: "xVar8".to_owned(),
                ty: u8_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            return_type: i32_ty.clone(),
            surface_return_type_name: None,
            body: vec![
                make_assign(
                    "xVar8",
                    PreHirExpr::Unary {
                        op: PreHirUnaryOp::Not,
                        expr: Box::new(PreHirExpr::Var("zf".into())),
                        ty: u8_ty.clone(),
                    },
                ),
                make_assign(
                    "xVar8",
                    PreHirExpr::Unary {
                        op: PreHirUnaryOp::Neg,
                        expr: Box::new(PreHirExpr::Var("xVar8".into())),
                        ty: i32_ty.clone(),
                    },
                ),
                PreHirStmt::Return(Some(PreHirExpr::Var("xVar8".into())), Default::default()),
            ],
            ..Default::default()
        };
        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, i32_ty);
        assert_eq!(
            func.locals[0].ty, i32_ty,
            "uchar join temp with Neg must widen to match int return"
        );
    }

    #[test]
    fn narrows_select_join_temp_return_to_signed_i32() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let mut func = PreHirFunction {
            name: "signum_like".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![make_param(
                "param_1",
                NirType::Int {
                    bits: 32,
                    signed: true,
                },
            )],
            locals: vec![make_binding("xVar8")],
            return_type: u64_ty.clone(),
            surface_return_type_name: None,
            body: vec![
                make_assign(
                    "xVar8",
                    PreHirExpr::Select {
                        cond: Box::new(PreHirExpr::Var("c1".into())),
                        then_expr: Box::new(PreHirExpr::Const(1, u64_ty.clone())),
                        else_expr: Box::new(PreHirExpr::Select {
                            cond: Box::new(PreHirExpr::Var("c2".into())),
                            then_expr: Box::new(PreHirExpr::Const(0, u64_ty.clone())),
                            else_expr: Box::new(PreHirExpr::Const(4294967295, u64_ty.clone())),
                            ty: u64_ty.clone(),
                        }),
                        ty: u64_ty.clone(),
                    },
                ),
                PreHirStmt::Return(Some(PreHirExpr::Var("xVar8".into())), Default::default()),
            ],
            ..Default::default()
        };
        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, i32_ty);
        let PreHirStmt::Assign { rhs, .. } = &func.body[0] else {
            panic!("expected assign");
        };
        let printed = format!("{rhs:?}");
        assert!(
            printed.contains("-1")
                || matches!(rhs, PreHirExpr::Select { else_expr, .. }
                if matches!(else_expr.as_ref(), PreHirExpr::Select { else_expr: e2, .. }
                    if matches!(e2.as_ref(), PreHirExpr::Const(-1, _)))),
            "expected -1 const in select arms, got {rhs:?}"
        );
    }

    /// Narrowing the return to signed `int` rewrites `ulong` casts across the
    /// whole body; it must not reach into the operands of a divide.
    /// `(ulong)x / (ulong)y` is p-code `INT_DIV`; once `Div` is a single
    /// operator those casts are the only record that it is unsigned, and
    /// retyping them to `int` prints a signed `/`.
    #[test]
    fn signed_return_narrowing_keeps_unsigned_divide_operands() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let unsigned_divide = |op| PreHirExpr::Binary {
            op,
            lhs: Box::new(PreHirExpr::Cast {
                ty: u64_ty.clone(),
                expr: Box::new(PreHirExpr::Var("param_1".into())),
            }),
            rhs: Box::new(PreHirExpr::Cast {
                ty: u64_ty.clone(),
                expr: Box::new(PreHirExpr::Var("param_2".into())),
            }),
            ty: u64_ty.clone(),
        };
        for op in [PreHirBinaryOp::Div, PreHirBinaryOp::Mod] {
            let mut func = PreHirFunction {
                name: "mixed_domain_divide".to_owned(),
                int_param_offsets: Vec::new(),
                params: vec![
                    make_param("param_1", i32_ty.clone()),
                    make_param("param_2", i32_ty.clone()),
                ],
                locals: vec![make_binding("xVar8"), make_binding("xVar9")],
                return_type: u64_ty.clone(),
                surface_return_type_name: None,
                body: vec![
                    make_assign("xVar9", unsigned_divide(op)),
                    // signum-shaped join: the -1 arm is the signed evidence
                    // that narrows the return to `int`.
                    make_assign(
                        "xVar8",
                        PreHirExpr::Select {
                            cond: Box::new(PreHirExpr::Var("c1".into())),
                            then_expr: Box::new(PreHirExpr::Const(1, u64_ty.clone())),
                            else_expr: Box::new(PreHirExpr::Const(4294967295, u64_ty.clone())),
                            ty: u64_ty.clone(),
                        },
                    ),
                    PreHirStmt::Return(Some(PreHirExpr::Var("xVar8".into())), Default::default()),
                ],
                ..Default::default()
            };
            assert!(super::apply_type_inference_pass(&mut func));
            assert_eq!(func.return_type, i32_ty, "{op:?}: narrowing must still run");
            let PreHirStmt::Assign { rhs, .. } = &func.body[0] else {
                panic!("expected assign, got {:?}", func.body[0]);
            };
            assert_eq!(
                rhs,
                &unsigned_divide(op),
                "{op:?}: operand domain was rewritten"
            );
        }
    }

    fn u64_t() -> NirType {
        NirType::Int {
            bits: 64,
            signed: false,
        }
    }

    fn i32_t() -> NirType {
        NirType::Int {
            bits: 32,
            signed: true,
        }
    }

    /// A signum-shaped join (`1` or `0xffffffff`) that narrows the return of a
    /// `ulong` function to `int`, assigned to the returned temporary `ret`.
    fn narrowing_join(ret: &str) -> PreHirStmt {
        make_assign(
            ret,
            PreHirExpr::Select {
                cond: Box::new(PreHirExpr::Var("c1".into())),
                then_expr: Box::new(PreHirExpr::Const(1, u64_t())),
                else_expr: Box::new(PreHirExpr::Const(4294967295, u64_t())),
                ty: u64_t(),
            },
        )
    }

    fn narrowing_func(
        locals: Vec<PreHirBinding>,
        mut body: Vec<PreHirStmt>,
        ret: &str,
    ) -> PreHirFunction {
        body.push(PreHirStmt::Return(
            Some(PreHirExpr::Var(ret.into())),
            Default::default(),
        ));
        PreHirFunction {
            name: "narrowing".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![
                make_param(
                    "param_1",
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                ),
                make_param("q", u64_t()),
            ],
            locals,
            return_type: u64_t(),
            surface_return_type_name: None,
            body,
            ..Default::default()
        }
    }

    fn as_int(expr: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Cast {
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
            expr: Box::new(expr),
        }
    }

    fn zext_param() -> PreHirExpr {
        PreHirExpr::Cast {
            ty: u64_t(),
            expr: Box::new(PreHirExpr::Var("param_1".into())),
        }
    }

    fn bin(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr, ty: NirType) -> PreHirExpr {
        PreHirExpr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty,
        }
    }

    /// A condition keeps the wide constant of a masked 64-bit value:
    /// `q & 0xffffffff` read as `q & -1` keeps the high half.
    #[test]
    fn signed_return_narrowing_keeps_wide_mask_in_a_condition() {
        let mask = bin(
            PreHirBinaryOp::And,
            PreHirExpr::Var("q".into()),
            PreHirExpr::Const(0xffff_ffff, u64_t()),
            u64_t(),
        );
        // `if (q & 0xffffffff)`: the mask is the whole condition.
        let cond = mask.clone();
        let mut func = narrowing_func(
            vec![make_binding("xVar8")],
            vec![PreHirStmt::If {
                cond: cond.clone(),
                then_body: std::rc::Rc::new(vec![narrowing_join("xVar8")]),
                else_body: std::rc::Rc::new(vec![narrowing_join("xVar8")]),
                origin: Default::default(),
            }],
            "xVar8",
        );
        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, i32_t(), "narrowing must still run");
        let PreHirStmt::If { cond: got, .. } = &func.body[0] else {
            panic!("expected if, got {:?}", func.body[0]);
        };
        assert_eq!(*got, mask, "the mask constant was retyped");
    }

    /// A switch on a zero-extended value keeps its scrutinee: its case labels
    /// are read in that domain (`case 0x80000000`).
    #[test]
    fn signed_return_narrowing_keeps_switch_scrutinee() {
        let case = PreHirSwitchCase {
            values: vec![0x8000_0000],
            body: std::rc::Rc::new(vec![narrowing_join("xVar8")]),
        };
        let mut func = narrowing_func(
            vec![make_binding("xVar8")],
            vec![PreHirStmt::Switch {
                expr: zext_param(),
                cases: vec![case],
                default: std::rc::Rc::new(vec![narrowing_join("xVar8")]),
                origin: Default::default(),
            }],
            "xVar8",
        );
        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, i32_t(), "narrowing must still run");
        let PreHirStmt::Switch { expr, .. } = &func.body[0] else {
            panic!("expected switch, got {:?}", func.body[0]);
        };
        assert_eq!(*expr, zext_param());
    }

    /// `((ulong)p << 32) & q` must not become `((int)p << 32) & q`.
    #[test]
    fn signed_return_narrowing_keeps_wide_left_shift_operand() {
        let shifted = bin(
            PreHirBinaryOp::And,
            bin(
                PreHirBinaryOp::Shl,
                zext_param(),
                PreHirExpr::Const(
                    32,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                ),
                u64_t(),
            ),
            PreHirExpr::Var("q".into()),
            u64_t(),
        );
        let mut func = narrowing_func(
            vec![make_binding("xVar8")],
            vec![
                narrowing_join("xVar8"),
                make_assign("xVar8", as_int(shifted)),
            ],
            "xVar8",
        );
        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, i32_t(), "narrowing must still run");
        let PreHirStmt::Assign { rhs, .. } = &func.body[1] else {
            panic!("expected assign, got {:?}", func.body[1]);
        };
        // The shift amount may be retyped (value-neutral); the operand may not.
        let PreHirExpr::Cast { expr, .. } = rhs else {
            panic!("expected cast, got {rhs:?}");
        };
        let PreHirExpr::Binary { lhs, .. } = expr.as_ref() else {
            panic!("expected and, got {expr:?}");
        };
        let PreHirExpr::Binary { lhs: operand, .. } = lhs.as_ref() else {
            panic!("expected shl, got {lhs:?}");
        };
        assert_eq!(**operand, zext_param(), "the shifted operand was narrowed");
    }

    /// A returned variable that is also compared stays wide:
    /// `r = (ulong)p; if (r > 0x7fffffff) r = 0xffffffff; return r;` read as
    /// `int` returns INT_MIN, not -1, for `p = 0x80000000`.
    #[test]
    fn signed_return_narrowing_keeps_a_returned_variable_that_is_compared() {
        let compare = bin(
            PreHirBinaryOp::Gt,
            PreHirExpr::Var("r".into()),
            PreHirExpr::Const(0x7fff_ffff, u64_t()),
            NirType::Bool,
        );
        let mut func = narrowing_func(
            vec![make_binding("r")],
            vec![
                make_assign("r", zext_param()),
                PreHirStmt::If {
                    cond: compare,
                    then_body: std::rc::Rc::new(vec![make_assign(
                        "r",
                        PreHirExpr::Const(0xffff_ffff, u64_t()),
                    )]),
                    else_body: std::rc::Rc::new(vec![]),
                    origin: Default::default(),
                },
            ],
            "r",
        );
        super::apply_type_inference_pass(&mut func);
        let PreHirStmt::Assign { rhs, .. } = &func.body[0] else {
            panic!("expected assign, got {:?}", func.body[0]);
        };
        assert_eq!(*rhs, zext_param(), "the zero-extension was rewritten");
        let r = func.locals.iter().find(|b| b.name == "r").unwrap();
        assert_ne!(r.ty, i32_t(), "a compared variable was narrowed to int");
    }

    fn f64_t() -> NirType {
        NirType::Float { bits: 64 }
    }

    fn binding_ty(func: &PreHirFunction, name: &str) -> NirType {
        func.locals
            .iter()
            .find(|b| b.name == name)
            .unwrap()
            .ty
            .clone()
    }

    /// `r = (uint)(r << n)`: a shift by the width or more (or by an unknown
    /// amount) reads the upper bits of `r`, so `r` is not narrowed to `int`.
    #[test]
    fn signed_return_narrowing_keeps_a_returned_variable_shifted_by_the_width() {
        for amount in [
            PreHirExpr::Const(
                32,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            ),
            PreHirExpr::Const(
                40,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            ),
            PreHirExpr::Var("c1".into()),
        ] {
            let shifted = bin(
                PreHirBinaryOp::Shl,
                PreHirExpr::Var("r".into()),
                amount,
                u64_t(),
            );
            let mut func = narrowing_func(
                vec![make_binding("r")],
                vec![narrowing_join("r"), make_assign("r", as_int(shifted))],
                "r",
            );
            super::apply_type_inference_pass(&mut func);
            assert_ne!(binding_ty(&func, "r"), i32_t(), "narrowed under a shift");
        }
    }

    /// `y = (uint)((double)r * 0.5)` converts the whole of `r`.
    #[test]
    fn signed_return_narrowing_keeps_a_returned_variable_converted_to_float() {
        let half = bin(
            PreHirBinaryOp::Mul,
            PreHirExpr::Cast {
                ty: f64_t(),
                expr: Box::new(PreHirExpr::Var("r".into())),
            },
            PreHirExpr::Const(1, f64_t()),
            f64_t(),
        );
        let mut func = narrowing_func(
            vec![make_binding("r"), make_binding("y")],
            vec![
                narrowing_join("r"),
                narrowing_join("y"),
                PreHirStmt::If {
                    cond: PreHirExpr::Var("c2".into()),
                    then_body: std::rc::Rc::new(vec![PreHirStmt::Return(
                        Some(PreHirExpr::Var("r".into())),
                        Default::default(),
                    )]),
                    else_body: std::rc::Rc::new(vec![]),
                    origin: Default::default(),
                },
                make_assign("y", as_int(half)),
            ],
            "y",
        );
        super::apply_type_inference_pass(&mut func);
        assert_ne!(
            binding_ty(&func, "r"),
            i32_t(),
            "narrowed under a float cast"
        );
    }

    /// On a returned variable's own definition, a conversion to a float keeps
    /// its operand: `(double)(ulong)p` is not `(double)(int)p`.
    #[test]
    fn signed_return_narrowing_keeps_the_operand_of_a_float_conversion() {
        let converted = bin(
            PreHirBinaryOp::Mul,
            PreHirExpr::Cast {
                ty: f64_t(),
                expr: Box::new(zext_param()),
            },
            PreHirExpr::Const(1, f64_t()),
            f64_t(),
        );
        let mut func = narrowing_func(
            vec![make_binding("r")],
            vec![narrowing_join("r"), make_assign("r", as_int(converted))],
            "r",
        );
        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, i32_t(), "narrowing must still run");
        let PreHirStmt::Assign { rhs, .. } = &func.body[1] else {
            panic!("expected assign");
        };
        let PreHirExpr::Cast { expr, .. } = rhs else {
            panic!("expected cast, got {rhs:?}");
        };
        let PreHirExpr::Binary { lhs, .. } = expr.as_ref() else {
            panic!("expected mul, got {expr:?}");
        };
        let PreHirExpr::Cast { expr: operand, .. } = lhs.as_ref() else {
            panic!("expected float cast, got {lhs:?}");
        };
        assert_eq!(**operand, zext_param(), "the float operand was narrowed");
    }

    /// A returned global is not a local temporary: `g = (ulong)p` is a 64-bit
    /// store and keeps its zero-extension.
    #[test]
    fn signed_return_narrowing_keeps_stores_to_a_returned_global() {
        let mut func = narrowing_func(
            vec![],
            vec![PreHirStmt::If {
                cond: PreHirExpr::Var("c2".into()),
                then_body: std::rc::Rc::new(vec![make_assign("DAT_00104010", zext_param())]),
                else_body: std::rc::Rc::new(vec![narrowing_join("DAT_00104010")]),
                origin: Default::default(),
            }],
            "DAT_00104010",
        );
        super::apply_type_inference_pass(&mut func);
        assert_eq!(func.return_type, i32_t(), "narrowing must still run");
        let PreHirStmt::If { then_body, .. } = &func.body[0] else {
            panic!("expected if");
        };
        let PreHirStmt::Assign { rhs, .. } = &then_body[0] else {
            panic!("expected assign");
        };
        assert_eq!(*rhs, zext_param(), "a store to a global was rewritten");
    }

    /// `r = (uint)!((ulong)p + 0xffffffff)`: at p = 1 the wide operand is
    /// 0x100000000, so `!` gives 0; narrowed, `(int)1 + -1 = 0` gives 1.
    #[test]
    fn signed_return_narrowing_keeps_the_operand_of_logical_not() {
        let inner = bin(
            PreHirBinaryOp::Add,
            zext_param(),
            PreHirExpr::Const(0xffff_ffff, u64_t()),
            u64_t(),
        );
        let not = PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(inner.clone()),
            ty: NirType::Bool,
        };
        let mut func = narrowing_func(
            vec![make_binding("r")],
            vec![narrowing_join("r"), make_assign("r", as_int(not))],
            "r",
        );
        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, i32_t(), "narrowing must still run");
        let PreHirStmt::Assign { rhs, .. } = &func.body[1] else {
            panic!("expected assign");
        };
        let PreHirExpr::Cast { expr, .. } = rhs else {
            panic!("expected cast, got {rhs:?}");
        };
        let PreHirExpr::Unary { expr: got, .. } = expr.as_ref() else {
            panic!("expected not, got {expr:?}");
        };
        assert_eq!(**got, inner, "the operand of `!` was narrowed");
    }

    /// `(uint)(double)(ulong)p`: the conversion reads the whole operand.
    #[test]
    fn signed_return_narrowing_keeps_the_operand_of_a_direct_float_cast() {
        let converted = PreHirExpr::Cast {
            ty: f64_t(),
            expr: Box::new(zext_param()),
        };
        let mut func = narrowing_func(
            vec![make_binding("r")],
            vec![narrowing_join("r"), make_assign("r", as_int(converted))],
            "r",
        );
        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, i32_t(), "narrowing must still run");
        let PreHirStmt::Assign { rhs, .. } = &func.body[1] else {
            panic!("expected assign");
        };
        let PreHirExpr::Cast { expr, .. } = rhs else {
            panic!("expected cast, got {rhs:?}");
        };
        let PreHirExpr::Cast { expr: operand, .. } = expr.as_ref() else {
            panic!("expected float cast, got {expr:?}");
        };
        assert_eq!(**operand, zext_param(), "the float operand was narrowed");
    }

    /// A non-integer binary directly over zero-extended operands keeps them.
    #[test]
    fn signed_return_narrowing_keeps_the_operands_of_a_float_binary() {
        let product = bin(PreHirBinaryOp::Mul, zext_param(), zext_param(), f64_t());
        let mut func = narrowing_func(
            vec![make_binding("r")],
            vec![narrowing_join("r"), make_assign("r", as_int(product))],
            "r",
        );
        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, i32_t(), "narrowing must still run");
        let PreHirStmt::Assign { rhs, .. } = &func.body[1] else {
            panic!("expected assign");
        };
        let PreHirExpr::Cast { expr, .. } = rhs else {
            panic!("expected cast, got {rhs:?}");
        };
        let PreHirExpr::Binary { lhs, rhs, .. } = expr.as_ref() else {
            panic!("expected mul, got {expr:?}");
        };
        assert_eq!(**lhs, zext_param(), "the left operand was narrowed");
        assert_eq!(**rhs, zext_param(), "the right operand was narrowed");
    }

    /// A local whose address only appears in another binding's initializer
    /// (the slot pass builds such aliases) is read and written at any width, so
    /// it is not narrowed and its zero-extended definition is kept.
    #[test]
    fn signed_return_narrowing_keeps_a_local_exposed_by_an_initializer() {
        let address = PreHirExpr::AddressOfLocal("r".into());
        let offset_form = PreHirExpr::Cast {
            ty: NirType::Ptr(Box::new(u64_t())),
            expr: Box::new(bin(
                PreHirBinaryOp::Add,
                address.clone(),
                PreHirExpr::Const(0, u64_t()),
                u64_t(),
            )),
        };
        for initializer in [address, offset_form] {
            let mut alias = make_binding("alias");
            alias.ty = NirType::Ptr(Box::new(u64_t()));
            alias.initializer = Some(initializer.clone());
            let mut func = narrowing_func(
                vec![make_binding("r"), alias],
                vec![PreHirStmt::If {
                    cond: PreHirExpr::Var("c2".into()),
                    then_body: std::rc::Rc::new(vec![make_assign("r", zext_param())]),
                    else_body: std::rc::Rc::new(vec![narrowing_join("r")]),
                    origin: Default::default(),
                }],
                "r",
            );
            super::apply_type_inference_pass(&mut func);
            assert_ne!(
                binding_ty(&func, "r"),
                i32_t(),
                "{initializer:?}: narrowed an exposed local"
            );
            let PreHirStmt::If { then_body, .. } = &func.body[0] else {
                panic!("expected if");
            };
            let PreHirStmt::Assign { rhs, .. } = &then_body[0] else {
                panic!("expected assign");
            };
            assert_eq!(*rhs, zext_param(), "{initializer:?}: definition rewritten");
        }
    }

    /// The shape of a magic-number unsigned division after `dec edi`: the
    /// multiply and the `>> 33` are live and read the full zero-extended value.
    #[test]
    fn signed_return_narrowing_keeps_the_magic_multiply_operands() {
        let i32_ty = i32_t();
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let mul = bin(
            PreHirBinaryOp::Mul,
            PreHirExpr::Var("xVar7".into()),
            PreHirExpr::Var("xVar2".into()),
            NirType::Int {
                bits: 64,
                signed: true,
            },
        );
        let shr = bin(
            PreHirBinaryOp::Shr,
            PreHirExpr::Var("xVar7".into()),
            PreHirExpr::Const(33, u32_ty.clone()),
            u64_t(),
        );
        let mut func = narrowing_func(
            vec![
                make_typed_binding("rdi", u32_ty.clone(), NirBindingOrigin::Temp),
                make_typed_binding(
                    "xVar2",
                    NirType::Int {
                        bits: 64,
                        signed: true,
                    },
                    NirBindingOrigin::Temp,
                ),
                make_typed_binding("xVar7", u64_t(), NirBindingOrigin::Temp),
                make_binding("xVar8"),
            ],
            vec![
                make_assign(
                    "rdi",
                    bin(
                        PreHirBinaryOp::Sub,
                        PreHirExpr::Var("param_1".into()),
                        PreHirExpr::Const(1, u32_ty.clone()),
                        i32_ty.clone(),
                    ),
                ),
                make_assign(
                    "xVar2",
                    PreHirExpr::Cast {
                        ty: u64_t(),
                        expr: Box::new(PreHirExpr::Var("rdi".into())),
                    },
                ),
                make_assign("xVar7", PreHirExpr::Const(0xaaaa_aaab, u64_t())),
                make_assign("xVar7", mul.clone()),
                make_assign("xVar7", shr.clone()),
                narrowing_join("xVar8"),
                make_assign("xVar8", as_int(PreHirExpr::Var("xVar7".into()))),
            ],
            "xVar8",
        );
        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, i32_ty, "narrowing must still run");
        let rhs_of = |idx: usize| match &func.body[idx] {
            PreHirStmt::Assign { rhs, .. } => rhs.clone(),
            other => panic!("expected assign, got {other:?}"),
        };
        assert_eq!(
            rhs_of(1),
            PreHirExpr::Cast {
                ty: u64_t(),
                expr: Box::new(PreHirExpr::Var("rdi".into()))
            }
        );
        assert_eq!(rhs_of(2), PreHirExpr::Const(0xaaaa_aaab, u64_t()));
        assert_eq!(rhs_of(3), mul);
        // The shift amount may be retyped (value-neutral); the 64-bit shift stays.
        assert!(
            matches!(rhs_of(4), PreHirExpr::Binary { op: PreHirBinaryOp::Shr, ty, .. } if ty == u64_t()),
            "{:?}",
            rhs_of(4)
        );
    }

    /// Narrowing the return to `int` rewrites only the definitions of the
    /// returned temporary. A zero-extension or a wide constant assigned to any
    /// other variable keeps its width: `xVar2 = (ulong)rdi` read as `(int)rdi`
    /// sign-extends into a later 64-bit multiply (a magic-number unsigned
    /// division after `dec edi`), and `0xaaaaaaabUL` read as `int` is negative.
    #[test]
    fn signed_return_narrowing_keeps_widths_of_non_returned_assignments() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let zext = PreHirExpr::Cast {
            ty: u64_ty.clone(),
            expr: Box::new(PreHirExpr::Var("param_1".into())),
        };
        let magic = PreHirExpr::Const(0xaaaa_aaab, u64_ty.clone());
        let mut func = PreHirFunction {
            name: "wide_non_returned".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![make_param("param_1", i32_ty.clone())],
            locals: vec![
                make_binding("xVar2"),
                make_binding("xVar7"),
                make_binding("xVar8"),
            ],
            return_type: u64_ty.clone(),
            surface_return_type_name: None,
            body: vec![
                make_assign("xVar2", zext.clone()),
                make_assign("xVar7", magic.clone()),
                // signum-shaped join: the -1 arm is the signed evidence that
                // narrows the return to `int`.
                make_assign(
                    "xVar8",
                    PreHirExpr::Select {
                        cond: Box::new(PreHirExpr::Var("c1".into())),
                        then_expr: Box::new(PreHirExpr::Const(1, u64_ty.clone())),
                        else_expr: Box::new(PreHirExpr::Const(4294967295, u64_ty.clone())),
                        ty: u64_ty.clone(),
                    },
                ),
                PreHirStmt::Return(Some(PreHirExpr::Var("xVar8".into())), Default::default()),
            ],
            ..Default::default()
        };
        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, i32_ty, "narrowing must still run");
        let rhs_of = |idx: usize| match &func.body[idx] {
            PreHirStmt::Assign { rhs, .. } => rhs.clone(),
            other => panic!("expected assign, got {other:?}"),
        };
        assert_eq!(rhs_of(0), zext, "zero-extension of a non-returned var");
        assert_eq!(rhs_of(1), magic, "wide constant of a non-returned var");
    }

    /// A small unsigned constant operand of a comparison reads the same as
    /// `int`, so the narrowing still retypes it (the flag-condition fold
    /// relies on that); a constant outside `0..=i32::MAX` keeps its type.
    #[test]
    fn signed_return_narrowing_retypes_only_value_neutral_compare_constants() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let compare = |value| PreHirExpr::Binary {
            op: PreHirBinaryOp::SLe,
            lhs: Box::new(PreHirExpr::Const(value, u64_ty.clone())),
            rhs: Box::new(PreHirExpr::Var("param_1".into())),
            ty: NirType::Bool,
        };
        let mut func = PreHirFunction {
            name: "compare_constants".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![make_param("param_1", i32_ty.clone())],
            locals: vec![
                make_binding("xVar8"),
                make_binding("xVar9"),
                make_binding("xVar10"),
            ],
            return_type: u64_ty.clone(),
            surface_return_type_name: None,
            body: vec![
                make_assign("xVar9", compare(0)),
                make_assign("xVar10", compare(0x8000_0000)),
                make_assign(
                    "xVar8",
                    PreHirExpr::Select {
                        cond: Box::new(PreHirExpr::Var("c1".into())),
                        then_expr: Box::new(PreHirExpr::Const(1, u64_ty.clone())),
                        else_expr: Box::new(PreHirExpr::Const(4294967295, u64_ty.clone())),
                        ty: u64_ty.clone(),
                    },
                ),
                PreHirStmt::Return(Some(PreHirExpr::Var("xVar8".into())), Default::default()),
            ],
            ..Default::default()
        };
        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, i32_ty);
        let lhs_const = |stmt: &PreHirStmt| match stmt {
            PreHirStmt::Assign {
                rhs: PreHirExpr::Binary { lhs, .. },
                ..
            } => match lhs.as_ref() {
                PreHirExpr::Const(value, ty) => (*value, ty.clone()),
                other => panic!("expected const, got {other:?}"),
            },
            other => panic!("expected compare assign, got {other:?}"),
        };
        assert_eq!(lhs_const(&func.body[0]), (0, i32_ty));
        assert_eq!(lhs_const(&func.body[1]), (0x8000_0000, u64_ty));
    }

    /// Inside an operand of a domain-reading operator, a value-neutral
    /// constant is retyped at any depth, so `x - 0u == 0` and `x - 0 < 0`
    /// stay structurally equal for the flag-condition folds; a cast in the
    /// same operand keeps its type.
    #[test]
    fn signed_return_narrowing_retypes_nested_neutral_constants_only() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let compare = PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Sub,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: u64_ty.clone(),
                    expr: Box::new(PreHirExpr::Var("param_1".into())),
                }),
                rhs: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
                ty: u64_ty.clone(),
            }),
            rhs: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
            ty: NirType::Bool,
        };
        let mut func = PreHirFunction {
            name: "nested_compare_constants".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![make_param("param_1", i32_ty.clone())],
            locals: vec![make_binding("xVar8"), make_binding("xVar9")],
            return_type: u64_ty.clone(),
            surface_return_type_name: None,
            body: vec![
                make_assign("xVar9", compare),
                make_assign(
                    "xVar8",
                    PreHirExpr::Select {
                        cond: Box::new(PreHirExpr::Var("c1".into())),
                        then_expr: Box::new(PreHirExpr::Const(1, u64_ty.clone())),
                        else_expr: Box::new(PreHirExpr::Const(4294967295, u64_ty.clone())),
                        ty: u64_ty.clone(),
                    },
                ),
                PreHirStmt::Return(Some(PreHirExpr::Var("xVar8".into())), Default::default()),
            ],
            ..Default::default()
        };
        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, i32_ty);
        let PreHirStmt::Assign {
            rhs: PreHirExpr::Binary { lhs, rhs, .. },
            ..
        } = &func.body[0]
        else {
            panic!("expected compare assign, got {:?}", func.body[0]);
        };
        assert_eq!(**rhs, PreHirExpr::Const(0, i32_ty.clone()));
        let PreHirExpr::Binary {
            lhs: cast,
            rhs: nested,
            ..
        } = lhs.as_ref()
        else {
            panic!("expected sub, got {lhs:?}");
        };
        assert_eq!(**nested, PreHirExpr::Const(0, i32_ty), "nested constant");
        assert!(
            matches!(cast.as_ref(), PreHirExpr::Cast { ty, .. } if *ty == u64_ty),
            "the cast keeps its domain: {cast:?}"
        );
    }

    #[test]
    fn modular_operators_alone_are_domain_neutral() {
        use PreHirBinaryOp::*;
        for op in [Add, Sub, Mul, And, Or, Xor, Shl] {
            assert!(!op.reads_operand_domain(), "{op:?}");
        }
        for op in [
            Div, Mod, Shr, Sar, Eq, Ne, Lt, Le, Gt, Ge, SLt, SLe, SGt, SGe, LogicalAnd, LogicalOr,
        ] {
            assert!(op.reads_operand_domain(), "{op:?}");
        }
    }

    /// saturating_add-style: multi-assign join temp with INT_MIN bit pattern.
    #[test]
    fn narrows_multi_assign_return_temp_with_int_min() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let mut func = PreHirFunction {
            name: "saturating_like".to_owned(),
            int_param_offsets: Vec::new(),
            params: vec![],
            locals: vec![make_binding("xVar39"), make_binding("local_4")],
            return_type: u64_ty.clone(),
            surface_return_type_name: None,
            body: vec![
                make_assign("local_4", PreHirExpr::Const(0, u64_ty.clone())),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("overflow_pos".into()),
                    then_body: vec![make_assign(
                        "xVar39",
                        PreHirExpr::Const(2147483647, u64_ty.clone()),
                    )]
                    .into(),
                    else_body: vec![].into(),
                },
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("overflow_neg".into()),
                    then_body: vec![make_assign(
                        "xVar39",
                        PreHirExpr::Const(2147483648u64 as i64, u64_ty.clone()),
                    )]
                    .into(),
                    else_body: vec![].into(),
                },
                make_assign("xVar39", PreHirExpr::Var("local_4".into())),
                PreHirStmt::Return(Some(PreHirExpr::Var("xVar39".into())), Default::default()),
            ],
            ..Default::default()
        };
        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.return_type, i32_ty);
        // INT_MIN arm rewritten
        let PreHirStmt::If { then_body, .. } = &func.body[2] else {
            panic!("expected second if");
        };
        let PreHirStmt::Assign {
            rhs: PreHirExpr::Const(v, ty),
            ..
        } = &then_body[0]
        else {
            panic!("expected const assign, got {:?}", then_body[0]);
        };
        assert_eq!(*v, i32::MIN as i64);
        assert_eq!(*ty, i32_ty);
    }
    #[test]
    fn demotes_len_param_used_as_pointer_add_offset() {
        let ptr_ty = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        // Start with a mistaken pointer type on the offset parameter.
        let mut buf = make_binding("edx");
        buf.ty = ptr_ty.clone();
        let mut end = make_binding("ecx");
        end.ty = u32_ty.clone();
        let body = vec![
            make_assign("edx", PreHirExpr::Var("param_1".into())),
            make_assign("ecx", PreHirExpr::Var("param_2".into())),
            make_assign(
                "ecx",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("param_2".into())),
                    rhs: Box::new(PreHirExpr::Cast {
                        ty: NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                        expr: Box::new(PreHirExpr::Var("edx".into())),
                    }),
                    ty: u32_ty.clone(),
                },
            ),
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Ne,
                    lhs: Box::new(PreHirExpr::Var("ecx".into())),
                    rhs: Box::new(PreHirExpr::Var("edx".into())),
                    ty: NirType::Bool,
                },
                then_body: vec![].into(),
                else_body: vec![].into(),
            },
            make_assign(
                "byte",
                PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("edx".into())),
                    ty: NirType::Int {
                        bits: 8,
                        signed: false,
                    },
                },
            ),
        ];
        let mut func = make_func(vec![buf, end, make_binding("byte")], body, NirType::Unknown);
        func.is_64bit = false;
        func.params = vec![
            make_param("param_1", ptr_ty.clone()),
            make_param("param_2", ptr_ty.clone()), // mistaken
        ];
        let _ = super::apply_type_inference_pass(&mut func);
        assert!(
            !matches!(func.params[1].ty, NirType::Ptr(_)),
            "param_2/len demoted, got {:?}",
            func.params[1].ty
        );
        assert!(matches!(func.params[0].ty, NirType::Ptr(_)));
    }

    #[test]
    fn promotes_signed_neutral_word_load_pointee_through_pointer_aliases() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let i64_ty = NirType::Int {
            bits: 64,
            signed: true,
        };
        let ptr_ty = NirType::Ptr(Box::new(u32_ty.clone()));
        let mut alias = make_binding("alias");
        alias.ty = ptr_ty.clone();
        let mut cursor = make_binding("cursor");
        cursor.ty = ptr_ty.clone();
        let mut acc = make_binding("acc");
        acc.ty = i64_ty.clone();
        let body = vec![
            make_assign("alias", PreHirExpr::Var("input".into())),
            make_assign("cursor", PreHirExpr::Var("alias".into())),
            make_assign(
                "acc",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("acc".into())),
                    rhs: Box::new(PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("cursor".into())),
                        ty: u32_ty,
                    }),
                    ty: i64_ty.clone(),
                },
            ),
        ];
        let mut func = make_func(vec![alias, cursor, acc], body, i64_ty);
        func.params = vec![make_param("input", ptr_ty)];

        assert!(super::apply_type_inference_pass(&mut func));

        for binding in func.params.iter().chain(func.locals.iter().take(2)) {
            assert!(
                matches!(
                    binding.ty,
                    NirType::Ptr(ref pointee)
                        if matches!(
                            pointee.as_ref(),
                            NirType::Int {
                                bits: 32,
                                signed: true,
                            }
                        )
                ),
                "{} should be pointer-to-signed-word, got {:?}",
                binding.name,
                binding.ty
            );
        }
    }

    #[test]
    fn demotes_affine_scalar_param_through_shifted_alias_chain() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let ptr_ty = NirType::Ptr(Box::new(u32_ty.clone()));
        let typed_local = |name: &str, ty: NirType| {
            let mut binding = make_binding(name);
            binding.ty = ty;
            binding
        };
        let body = vec![
            make_assign("base_alias", PreHirExpr::Var("base".into())),
            make_assign("offset", PreHirExpr::Var("count".into())),
            make_assign(
                "half",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shr,
                    lhs: Box::new(PreHirExpr::Cast {
                        ty: u64_ty.clone(),
                        expr: Box::new(PreHirExpr::Var("offset".into())),
                    }),
                    rhs: Box::new(PreHirExpr::Const(1, u64_ty.clone())),
                    ty: u64_ty.clone(),
                },
            ),
            make_assign(
                "offset",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sub,
                    lhs: Box::new(PreHirExpr::Var("offset".into())),
                    rhs: Box::new(PreHirExpr::Var("index".into())),
                    ty: u64_ty.clone(),
                },
            ),
            make_assign(
                "address",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("base_alias".into())),
                    rhs: Box::new(PreHirExpr::Cast {
                        ty: u64_ty.clone(),
                        expr: Box::new(PreHirExpr::Var("offset".into())),
                    }),
                    ty: ptr_ty.clone(),
                },
            ),
            make_assign(
                "value",
                PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("address".into())),
                    ty: u32_ty,
                },
            ),
        ];
        let mut func = make_func(
            vec![
                typed_local("base_alias", ptr_ty.clone()),
                typed_local("offset", ptr_ty.clone()),
                typed_local("address", ptr_ty.clone()),
                typed_local("half", u64_ty.clone()),
                typed_local("index", u64_ty.clone()),
                make_binding("value"),
            ],
            body,
            NirType::Unknown,
        );
        func.is_64bit = true;
        func.params = vec![
            make_param("base", ptr_ty.clone()),
            make_param("count", ptr_ty),
        ];

        assert!(super::apply_type_inference_pass(&mut func));
        assert!(matches!(func.params[0].ty, NirType::Ptr(_)));
        assert_eq!(func.params[1].ty, u64_ty);
    }

    #[test]
    fn keeps_pointer_param_when_reused_alias_later_holds_masked_load_value() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let ptr_ty = NirType::Ptr(Box::new(u8_ty.clone()));
        let typed_local = |name: &str, ty: NirType| {
            let mut binding = make_binding(name);
            binding.ty = ty;
            binding
        };
        let body = vec![
            make_assign("reused", PreHirExpr::Var("input".into())),
            make_assign(
                "address",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Cast {
                        ty: ptr_ty.clone(),
                        expr: Box::new(PreHirExpr::Var("index".into())),
                    }),
                    rhs: Box::new(PreHirExpr::Var("reused".into())),
                    ty: ptr_ty.clone(),
                },
            ),
            make_assign(
                "reused",
                PreHirExpr::Cast {
                    ty: u8_ty.clone(),
                    expr: Box::new(PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("address".into())),
                        ty: u8_ty,
                    }),
                },
            ),
            make_assign(
                "acc",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Mod,
                    lhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Var("acc".into())),
                        rhs: Box::new(PreHirExpr::Var("reused".into())),
                        ty: u64_ty.clone(),
                    }),
                    rhs: Box::new(PreHirExpr::Const(256, u64_ty.clone())),
                    ty: u64_ty.clone(),
                },
            ),
        ];
        let mut func = make_func(
            vec![
                typed_local("reused", ptr_ty.clone()),
                typed_local("address", ptr_ty.clone()),
                typed_local("index", u64_ty.clone()),
                typed_local("acc", u64_ty),
            ],
            body,
            NirType::Unknown,
        );
        func.params = vec![make_param("input", ptr_ty)];

        let _ = super::apply_type_inference_pass(&mut func);
        assert!(matches!(func.params[0].ty, NirType::Ptr(_)));
    }

    #[test]
    fn loaded_scalar_shift_does_not_demote_address_parameter() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let ptr_ty = NirType::Ptr(Box::new(u8_ty.clone()));
        let typed_local = |name: &str, ty: NirType| {
            let mut binding = make_binding(name);
            binding.ty = ty;
            binding
        };
        let body = vec![
            make_assign("cursor", PreHirExpr::Var("input".into())),
            make_assign(
                "loaded",
                PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("cursor".into())),
                    ty: u8_ty,
                },
            ),
            make_assign(
                "shifted",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shr,
                    lhs: Box::new(PreHirExpr::Var("loaded".into())),
                    rhs: Box::new(PreHirExpr::Const(1, u32_ty.clone())),
                    ty: u32_ty.clone(),
                },
            ),
        ];
        let mut func = make_func(
            vec![
                typed_local("cursor", ptr_ty.clone()),
                typed_local("loaded", u32_ty.clone()),
                typed_local("shifted", u32_ty),
            ],
            body,
            NirType::Unknown,
        );
        func.params = vec![make_param("input", ptr_ty)];

        let _ = super::apply_type_inference_pass(&mut func);
        assert!(matches!(func.params[0].ty, NirType::Ptr(_)));
    }

    #[test]
    fn demotes_affine_param_compared_with_scalar_induction_value() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let ptr_ty = NirType::Ptr(Box::new(u32_ty));
        let mut induction = make_binding("induction");
        induction.ty = u64_ty.clone();
        let body = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Lt,
                    lhs: Box::new(PreHirExpr::Var("induction".into())),
                    rhs: Box::new(PreHirExpr::Var("count".into())),
                    ty: NirType::Bool,
                },
                then_body: vec![].into(),
                else_body: vec![].into(),
            },
            make_assign(
                "value",
                PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("base".into())),
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                },
            ),
        ];
        let mut func = make_func(
            vec![induction, make_binding("value")],
            body,
            NirType::Unknown,
        );
        func.is_64bit = true;
        func.params = vec![
            make_param("base", ptr_ty.clone()),
            make_param("count", ptr_ty),
        ];

        assert!(super::apply_type_inference_pass(&mut func));
        assert!(matches!(func.params[0].ty, NirType::Ptr(_)));
        assert_eq!(func.params[1].ty, u64_ty);
    }

    #[test]
    fn copied_negated_induction_offset_is_not_promoted_by_pointer_context() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let ptr_ty = NirType::Ptr(Box::new(u8_ty.clone()));
        let negated_address = PreHirExpr::Unary {
            op: PreHirUnaryOp::Neg,
            expr: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Sub,
                lhs: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("buffer".into())),
                    rhs: Box::new(PreHirExpr::Var("count".into())),
                    ty: u64_ty.clone(),
                }),
                rhs: Box::new(PreHirExpr::Const(1, u64_ty.clone())),
                ty: u64_ty.clone(),
            }),
            ty: u64_ty.clone(),
        };
        let body = vec![
            make_assign("cursor", negated_address),
            make_assign("cursor_alias", PreHirExpr::Var("cursor".into())),
            make_assign(
                "address",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("buffer".into())),
                    rhs: Box::new(PreHirExpr::Var("cursor_alias".into())),
                    ty: u64_ty.clone(),
                },
            ),
            make_assign(
                "loaded",
                PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("address".into())),
                    ty: u32_ty,
                },
            ),
            PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Ne,
                    lhs: Box::new(PreHirExpr::Var("cursor".into())),
                    rhs: Box::new(PreHirExpr::Var("end".into())),
                    ty: NirType::Bool,
                },
                body: vec![make_assign(
                    "cursor",
                    PreHirExpr::PtrOffset {
                        base: Box::new(PreHirExpr::Var("cursor".into())),
                        offset: -4,
                    },
                )]
                .into(),
            },
        ];
        let mut func = make_func(
            vec![
                make_binding("cursor"),
                make_binding("cursor_alias"),
                make_binding("address"),
                make_binding("loaded"),
            ],
            body,
            NirType::Unknown,
        );
        func.is_64bit = true;
        func.params = vec![
            make_param("buffer", ptr_ty.clone()),
            make_param("count", u64_ty.clone()),
            make_param("end", ptr_ty),
        ];

        super::apply_type_inference_pass(&mut func);

        for name in ["cursor", "cursor_alias"] {
            assert_eq!(
                func.locals
                    .iter()
                    .find(|binding| binding.name == name)
                    .unwrap()
                    .ty,
                u64_ty,
                "{name} is the integer induction displacement, not an address"
            );
        }
        assert!(matches!(
            func.locals
                .iter()
                .find(|binding| binding.name == "address")
                .unwrap()
                .ty,
            NirType::Ptr(_)
        ));
    }

    #[test]
    fn pointer_roles_scalar_load_does_not_promote_compare_peer() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let ptr_to_i32 = NirType::Ptr(Box::new(i32_ty.clone()));

        let mut func = make_func(
            vec![
                make_typed_binding("y", i32_ty.clone(), NirBindingOrigin::Temp),
                make_typed_binding("p", ptr_to_i32.clone(), NirBindingOrigin::Temp),
            ],
            vec![PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    lhs: Box::new(PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("p".into())),
                        ty: i32_ty.clone(),
                    }),
                    rhs: Box::new(PreHirExpr::Var("y".into())),
                    ty: NirType::Bool,
                },
                then_body: vec![].into(),
                else_body: vec![].into(),
            }],
            NirType::Unknown,
        );

        super::apply_type_inference_pass(&mut func);

        let y_ty = &func
            .locals
            .iter()
            .find(|binding| binding.name == "y")
            .unwrap()
            .ty;
        assert_eq!(
            *y_ty, i32_ty,
            "comparing *p == y where *p is int must not promote y to pointer"
        );
    }

    #[test]
    fn rederive_return_type_prefers_pointer_over_null_zero() {
        let char_ptr = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        let mut func = make_func(
            vec![make_typed_binding(
                "p",
                char_ptr.clone(),
                NirBindingOrigin::Temp,
            )],
            vec![PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("cond".into()),
                then_body: vec![PreHirStmt::Return(
                    Some(PreHirExpr::Var("p".into())),
                    Default::default(),
                )]
                .into(),
                else_body: vec![PreHirStmt::Return(
                    Some(PreHirExpr::Const(
                        0,
                        NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                    )),
                    Default::default(),
                )]
                .into(),
            }],
            NirType::Unknown,
        );
        func.is_64bit = true;

        super::apply_type_inference_pass(&mut func);

        assert_eq!(
            func.return_type, char_ptr,
            "return consensus must prefer pointer over NULL zero constant"
        );
    }

    /// A function with two value returns, in the given text order.
    fn two_return_func(first: PreHirExpr, second: PreHirExpr) -> PreHirFunction {
        let mut func = make_func(
            vec![make_typed_binding(
                "x",
                NirType::Int {
                    bits: 64,
                    signed: true,
                },
                NirBindingOrigin::Temp,
            )],
            vec![PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("cond".into()),
                then_body: vec![PreHirStmt::Return(Some(first), Default::default())].into(),
                else_body: vec![PreHirStmt::Return(Some(second), Default::default())].into(),
            }],
            NirType::Unknown,
        );
        func.is_64bit = true;
        func
    }

    fn cast_to_i32_of_x() -> PreHirExpr {
        PreHirExpr::Cast {
            ty: int_ty(32, true),
            expr: Box::new(PreHirExpr::Var("x".into())),
        }
    }

    #[test]
    fn rederive_return_type_is_independent_of_return_order_for_a_literal() {
        // `return (int)x` against `return 4294967295`: the literal is the
        // 64-bit register image of `mov eax, -1`. It must not outvote the cast
        // by coming first.
        let literal = || PreHirExpr::Const(4_294_967_295, int_ty(64, false));
        let mut cast_first = two_return_func(cast_to_i32_of_x(), literal());
        let mut literal_first = two_return_func(literal(), cast_to_i32_of_x());

        super::apply_type_inference_pass(&mut cast_first);
        super::apply_type_inference_pass(&mut literal_first);

        assert_eq!(cast_first.return_type, int_ty(32, true));
        assert_eq!(
            literal_first.return_type, cast_first.return_type,
            "the return type must not follow which return is written first"
        );
    }

    #[test]
    fn rederive_return_type_widens_to_hold_a_literal_it_cannot_fit() {
        // 2^32 does not fit 32 bits in any interpretation, so the cast's width
        // cannot be kept, in either order.
        let literal = || PreHirExpr::Const(1 << 32, int_ty(64, false));
        let mut cast_first = two_return_func(cast_to_i32_of_x(), literal());
        let mut literal_first = two_return_func(literal(), cast_to_i32_of_x());

        super::apply_type_inference_pass(&mut cast_first);
        super::apply_type_inference_pass(&mut literal_first);

        assert_eq!(cast_first.return_type, int_ty(64, true));
        assert_eq!(literal_first.return_type, cast_first.return_type);
    }

    #[test]
    fn rederive_return_type_keeps_voting_when_every_return_is_a_literal() {
        // No non-literal return exists: nothing changes (this is the residual
        // order dependence the proposal records, not one it fixes).
        let mut func = two_return_func(
            PreHirExpr::Const(5, int_ty(32, true)),
            PreHirExpr::Const(1 << 32, int_ty(64, false)),
        );

        super::apply_type_inference_pass(&mut func);

        assert_eq!(func.return_type, int_ty(32, true));
    }

    fn load_of(ty: NirType) -> PreHirExpr {
        PreHirExpr::Load {
            ptr: Box::new(PreHirExpr::Var("p".into())),
            ty,
        }
    }

    /// The return type of `return first` / `return second`, which must not
    /// depend on which of the two is written first.
    fn return_type_in_both_orders(first: PreHirExpr, second: PreHirExpr) -> NirType {
        let mut forward = two_return_func(first.clone(), second.clone());
        let mut backward = two_return_func(second, first);
        super::apply_type_inference_pass(&mut forward);
        super::apply_type_inference_pass(&mut backward);
        assert_eq!(forward.return_type, backward.return_type);
        forward.return_type
    }

    /// `long long find(..)` returning an element or -1: `mov rax, -1` sets all
    /// 64 bits, so no narrower type holds it. A 32-bit register image does fit
    /// 32 bits.
    #[test]
    fn rederive_return_type_does_not_narrow_a_negative_64_bit_literal() {
        let minus_one = PreHirExpr::Const(-1, int_ty(64, false));
        assert_eq!(
            return_type_in_both_orders(load_of(int_ty(8, false)), minus_one),
            int_ty(64, true)
        );
        let eax_minus_one = PreHirExpr::Const(4_294_967_295, int_ty(32, false));
        assert_eq!(
            return_type_in_both_orders(load_of(int_ty(8, false)), eax_minus_one),
            int_ty(32, true)
        );
    }

    /// `long long f(..)` returning a byte or 0xffffffff: beside a byte the
    /// 64-bit literal is no evidence that the register was written at 32 bits,
    /// so it keeps its vote and is not cut to an `int`.
    #[test]
    fn rederive_return_type_does_not_cut_a_64_bit_literal_to_an_int_beside_a_byte() {
        let literal = PreHirExpr::Const(4_294_967_295, int_ty(64, false));
        let mut func = two_return_func(literal, load_of(int_ty(8, false)));
        super::apply_type_inference_pass(&mut func);
        assert_eq!(func.return_type, int_ty(64, false));
    }

    #[test]
    fn rederive_return_type_does_not_hand_back_200_as_a_signed_char() {
        let two_hundred = PreHirExpr::Const(200, int_ty(64, false));
        assert_eq!(
            return_type_in_both_orders(load_of(int_ty(8, true)), two_hundred),
            int_ty(32, true)
        );
    }

    #[test]
    fn rederive_return_type_does_not_call_a_flag_or_minus_one_a_bool() {
        let flag = PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs: Box::new(PreHirExpr::Var("a".into())),
            rhs: Box::new(PreHirExpr::Var("b".into())),
            ty: NirType::Bool,
        };
        let minus_one = PreHirExpr::Const(-1, int_ty(64, false));
        assert_eq!(
            return_type_in_both_orders(flag, minus_one),
            int_ty(64, true)
        );
    }

    /// Among returns that disagree (`uint`, `ulong`) the literal keeps its say:
    /// dropping it would let the `uint` cut the 64-bit call result.
    #[test]
    fn rederive_return_type_keeps_the_literal_vote_among_returns_that_disagree() {
        let mut func = make_func(
            vec![],
            vec![
                if_c_return(PreHirExpr::Const(0, int_ty(64, false))),
                if_c_return(PreHirExpr::Cast {
                    ty: int_ty(32, false),
                    expr: Box::new(PreHirExpr::Var("y".into())),
                }),
                return_expr(u64_call()),
            ],
            NirType::Unknown,
        );
        func.is_64bit = true;

        super::apply_type_inference_pass(&mut func);

        assert_eq!(func.return_type, int_ty(64, false));
    }

    /// Among returns that disagree too, an `int` function with `return -5`
    /// must not become `uint`.
    #[test]
    fn rederive_return_type_reads_a_negative_literal_as_signed_among_returns_that_disagree() {
        let mut func = make_func(
            vec![],
            vec![
                if_c_return(load_of(int_ty(8, false))),
                if_c_return(PreHirExpr::Cast {
                    ty: int_ty(32, false),
                    expr: Box::new(PreHirExpr::Var("y".into())),
                }),
                return_expr(PreHirExpr::Const(4_294_967_291, int_ty(64, false))),
            ],
            NirType::Unknown,
        );
        func.is_64bit = true;

        super::apply_type_inference_pass(&mut func);

        assert_eq!(func.return_type, int_ty(32, true));
    }

    /// `return x` where `x` is assigned a 64-bit call result on one path that
    /// returns early and a byte load on the path that reaches this `return`,
    /// with the early arm written first or last.
    fn returned_var_two_assignment_func(early_arm_first: bool) -> PreHirFunction {
        let u8_ty = int_ty(8, false);
        let call = PreHirExpr::Call {
            origin: None,
            target: "f".into(),
            args: vec![],
            ty: int_ty(64, false),
        };
        let load = PreHirExpr::Load {
            ptr: Box::new(PreHirExpr::Var("p".into())),
            ty: u8_ty.clone(),
        };
        let assign = |rhs: PreHirExpr| PreHirStmt::Assign {
            lhs: PreHirLValue::Var("x".into()),
            rhs,
            origin: Default::default(),
        };
        let ret = |e: PreHirExpr| PreHirStmt::Return(Some(e), Default::default());
        // A byte-typed computation of x: no cast or load at the top, so it is
        // no "genuine narrow evidence" by itself.
        let byte_op_of_x = PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(PreHirExpr::Cast {
                ty: u8_ty.clone(),
                expr: Box::new(PreHirExpr::Var("x".into())),
            }),
            rhs: Box::new(PreHirExpr::Const(1, u8_ty.clone())),
            ty: u8_ty.clone(),
        };
        let early = vec![assign(call), ret(byte_op_of_x)];
        let late = vec![assign(load), ret(PreHirExpr::Var("x".into()))];
        let (cond, then_body, rest) = if early_arm_first {
            (PreHirExpr::Var("c".into()), early, late)
        } else {
            (
                PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: Box::new(PreHirExpr::Var("c".into())),
                    ty: NirType::Bool,
                },
                late,
                early,
            )
        };
        let mut body = vec![PreHirStmt::If {
            origin: Default::default(),
            cond,
            then_body: then_body.into(),
            else_body: vec![].into(),
        }];
        body.extend(rest);
        let mut func = make_func(vec![], body, NirType::Unknown);
        func.is_64bit = true;
        func
    }

    #[test]
    fn rederive_return_type_types_a_returned_var_by_the_assignment_that_reaches_it() {
        let mut early_first = returned_var_two_assignment_func(true);
        let mut early_last = returned_var_two_assignment_func(false);

        super::apply_type_inference_pass(&mut early_first);
        super::apply_type_inference_pass(&mut early_last);

        assert_eq!(
            early_first.return_type, early_last.return_type,
            "the return type must not follow which assignment to x is written first"
        );
        assert_eq!(early_first.return_type, int_ty(8, false));
    }

    fn assign_var(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name.into()),
            rhs,
            origin: Default::default(),
        }
    }

    fn return_expr(expr: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Return(Some(expr), Default::default())
    }

    /// `r = (word)p; [r = last;] return r;` with `p` a pointer and an `int`
    /// return type.
    fn returned_pointer_alias_func(last: Option<i64>) -> PreHirFunction {
        let pointer = NirType::Ptr(Box::new(int_ty(8, false)));
        let word = |name: &str| make_typed_binding(name, int_ty(64, true), NirBindingOrigin::Temp);
        let mut body = vec![assign_var(
            "r",
            PreHirExpr::Cast {
                ty: int_ty(64, true),
                expr: Box::new(PreHirExpr::Var("p".into())),
            },
        )];
        body.extend(last.map(|value| assign_var("r", PreHirExpr::Const(value, int_ty(32, true)))));
        body.push(return_expr(PreHirExpr::Var("r".into())));
        let locals = vec![
            make_typed_binding("p", pointer, NirBindingOrigin::Temp),
            word("r"),
        ];
        let mut func = make_func(locals, body, int_ty(32, true));
        func.is_64bit = true;
        func
    }

    #[test]
    fn a_pointer_overwritten_by_a_literal_is_not_the_return_type() {
        // Two variables merged into one keep the first one's assignment, which
        // the return no longer reads.
        for (last, returns_pointer) in [(None, true), (Some(0), true), (Some(-1), false)] {
            let mut func = returned_pointer_alias_func(last);
            super::apply_type_inference_pass(&mut func);
            assert_eq!(
                matches!(func.return_type, NirType::Ptr(_)),
                returns_pointer,
                "last assignment {last:?}: {:?}",
                func.return_type
            );
        }
    }

    #[test]
    fn rederive_return_type_reads_a_variable_reached_only_by_a_literal_as_that_literal() {
        // r = 4294967295; if (c) return r; r = f(); return (int)x;
        // The first `return r` returns the literal (the register image of
        // `mov eax, -1`), however `r` is typed elsewhere: it constrains the
        // return type and does not outvote the cast by coming first.
        let mut func = make_func(
            vec![],
            vec![
                assign_var("r", PreHirExpr::Const(4_294_967_295, int_ty(64, false))),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("c".into()),
                    then_body: vec![return_expr(PreHirExpr::Var("r".into()))].into(),
                    else_body: vec![].into(),
                },
                assign_var(
                    "r",
                    PreHirExpr::Cast {
                        ty: int_ty(32, true),
                        expr: Box::new(PreHirExpr::Var("y".into())),
                    },
                ),
                return_expr(cast_to_i32_of_x()),
            ],
            NirType::Unknown,
        );
        func.is_64bit = true;

        super::apply_type_inference_pass(&mut func);

        assert_eq!(func.return_type, int_ty(32, true));
    }

    /// `rederive_return_type` alone on `func` (the later narrowing passes of
    /// the type pass can repair a small body that a real one does not).
    fn rederive_only(func: &mut PreHirFunction) {
        let mut defs = HashMap::default();
        super::scan_def_types(&func.body, &mut defs);
        let known = super::collect_known_binding_types(func);
        super::return_type::rederive_return_type(
            &mut func.return_type,
            &func.surface_return_type_name,
            &func.body,
            &func.params,
            &defs,
            &known,
        );
    }

    fn u64_call() -> PreHirExpr {
        PreHirExpr::Call {
            origin: None,
            target: "f".into(),
            args: vec![],
            ty: int_ty(64, false),
        }
    }

    fn if_c_return(expr: PreHirExpr) -> PreHirStmt {
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("c".into()),
            then_body: vec![return_expr(expr)].into(),
            else_body: vec![].into(),
        }
    }

    #[test]
    fn rederive_return_type_sees_through_a_zero_extending_self_view() {
        // r = 4294967295; if (c) return r; r = f();
        // v = (int)x - 3; v = (ulong)v; return v;
        // The view is the zero-extension of a 32-bit register write; the value
        // returned is the 32-bit one, and `return r` returns a literal.
        let mut func = make_func(
            vec![],
            vec![
                assign_var("r", PreHirExpr::Const(4_294_967_295, int_ty(64, false))),
                if_c_return(PreHirExpr::Var("r".into())),
                assign_var("r", u64_call()),
                assign_var(
                    "v",
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Sub,
                        lhs: Box::new(cast_to_i32_of_x()),
                        rhs: Box::new(PreHirExpr::Const(3, int_ty(32, false))),
                        ty: int_ty(32, true),
                    },
                ),
                assign_var(
                    "v",
                    PreHirExpr::Cast {
                        ty: int_ty(64, false),
                        expr: Box::new(PreHirExpr::Var("v".into())),
                    },
                ),
                return_expr(PreHirExpr::Var("v".into())),
            ],
            NirType::Unknown,
        );
        func.is_64bit = true;

        rederive_only(&mut func);

        assert_eq!(func.return_type, int_ty(32, true));
    }

    /// `int` functions with `mov eax, -5` on a path: the literal is a register
    /// image, printed as the `int` it is.
    #[test]
    fn a_32_bit_negative_literal_is_returned_as_a_signed_int() {
        for (other, bits) in [
            (load_of(int_ty(8, false)), 32),
            (cast_to_i32_of_x(), 32),
            (cast_to_i32_of_x(), 64),
        ] {
            let image = PreHirExpr::Const(4_294_967_291, int_ty(bits, false));
            let mut func = two_return_func(other, image);
            super::apply_type_inference_pass(&mut func);
            assert_eq!(func.return_type, int_ty(32, true));
            let PreHirStmt::If { else_body, .. } = &func.body[0] else {
                unreachable!()
            };
            assert_eq!(
                else_body[0],
                return_expr(PreHirExpr::Const(-5, int_ty(32, true)))
            );
        }
    }

    /// `r = *p; if (c) return 0; r = f(); return r;`: `defs` types `r` by the
    /// byte load, but the call result is what reaches `return r`. Without the
    /// literal's vote the function would hand back a part of it. A byte beside
    /// `return 0` alone makes an `int`.
    #[test]
    fn a_call_result_that_reaches_a_return_is_not_cut_to_an_earlier_byte() {
        let returned_with = |later: PreHirExpr| {
            let mut func = make_func(
                vec![make_typed_binding(
                    "r",
                    int_ty(64, false),
                    NirBindingOrigin::Temp,
                )],
                vec![
                    assign_var("r", load_of(int_ty(8, false))),
                    if_c_return(PreHirExpr::Const(0, int_ty(64, false))),
                    assign_var("r", later),
                    return_expr(PreHirExpr::Var("r".into())),
                ],
                NirType::Unknown,
            );
            rederive_only(&mut func);
            func.return_type
        };
        assert_eq!(returned_with(u64_call()), int_ty(64, false));
        assert_eq!(returned_with(load_of(int_ty(8, false))), int_ty(32, true));
    }

    /// `r = *p; if (c) { r = f(); return r; } return 0;`: the same with the call
    /// result returned first. A value not shown to fit keeps the literal's width
    /// whichever return comes first.
    #[test]
    fn a_call_result_returned_before_a_literal_is_not_cut_to_an_int() {
        let mut func = make_func(
            vec![make_typed_binding(
                "r",
                int_ty(64, false),
                NirBindingOrigin::Temp,
            )],
            vec![
                assign_var("r", load_of(int_ty(8, false))),
                PreHirStmt::If {
                    cond: PreHirExpr::Var("c".into()),
                    origin: Default::default(),
                    then_body: vec![
                        assign_var("r", u64_call()),
                        return_expr(PreHirExpr::Var("r".into())),
                    ]
                    .into(),
                    else_body: vec![].into(),
                },
                return_expr(PreHirExpr::Const(0, int_ty(64, false))),
            ],
            NirType::Unknown,
        );
        rederive_only(&mut func);
        assert_eq!(func.return_type, int_ty(64, false));
    }

    /// The pass runs more than once. The narrowing step reads the first
    /// assignment of `r` as a byte too, and gives up on a body with `goto` when
    /// it looks for wider writes. It must not cut, on any run, what was kept
    /// wide because the call result may not fit.
    #[test]
    fn a_return_kept_wide_is_not_narrowed_afterwards() {
        let mut func = make_func(
            vec![make_typed_binding(
                "r",
                int_ty(64, false),
                NirBindingOrigin::Temp,
            )],
            vec![
                assign_var("r", load_of(int_ty(8, false))),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("c".into()),
                    then_body: vec![PreHirStmt::Goto("out".into())].into(),
                    else_body: vec![].into(),
                },
                assign_var("r", u64_call()),
                return_expr(PreHirExpr::Var("r".into())),
                PreHirStmt::Label("out".into()),
                return_expr(PreHirExpr::Const(0, int_ty(64, false))),
            ],
            NirType::Unknown,
        );
        super::apply_type_inference_pass(&mut func);
        assert_eq!(func.return_type, int_ty(64, false));
        super::apply_type_inference_pass(&mut func);
        assert_eq!(func.return_type, int_ty(64, false));
    }

    /// `return *p; ... r = 4294967291; return r;`: a literal reached
    /// through a variable widens the type like one returned directly.
    #[test]
    fn a_literal_reached_through_a_variable_widens_a_byte() {
        let mut func = make_func(
            vec![],
            vec![
                assign_var("q", u64_call()),
                assign_var("q", load_of(int_ty(8, false))),
                if_c_return(PreHirExpr::Var("q".into())),
                assign_var("r", load_of(int_ty(8, false))),
                assign_var("r", PreHirExpr::Const(4_294_967_291, int_ty(32, false))),
                return_expr(PreHirExpr::Var("r".into())),
            ],
            NirType::Unknown,
        );
        rederive_only(&mut func);
        assert_eq!(func.return_type, int_ty(32, true));
    }

    /// Only what reaches a return has to fit: `r = f(); r = *p; return r;`
    /// returns the byte.
    #[test]
    fn a_value_overwritten_before_the_return_does_not_have_to_fit() {
        let mut func = make_func(
            vec![],
            vec![
                if_c_return(PreHirExpr::Const(0, int_ty(64, false))),
                assign_var("r", u64_call()),
                assign_var("r", load_of(int_ty(8, false))),
                if_c_return(PreHirExpr::Var("r".into())),
                return_expr(load_of(int_ty(8, false))),
            ],
            NirType::Unknown,
        );
        rederive_only(&mut func);
        assert_eq!(func.return_type, int_ty(32, true));
    }

    /// `if (c) return 0; if (c) p = *q; return p;` with a parameter `p`: the
    /// argument itself can be returned, so the byte load does not decide.
    #[test]
    fn an_argument_that_reaches_a_return_is_not_cut_to_a_byte_assigned_over_it() {
        let mut func = make_func(
            vec![],
            vec![
                if_c_return(PreHirExpr::Const(0, int_ty(64, false))),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("c".into()),
                    then_body: vec![assign_var("p", load_of(int_ty(8, false)))].into(),
                    else_body: vec![].into(),
                },
                return_expr(PreHirExpr::Var("p".into())),
            ],
            NirType::Unknown,
        );
        func.params = vec![make_typed_binding(
            "p",
            int_ty(64, false),
            NirBindingOrigin::Temp,
        )];
        rederive_only(&mut func);
        assert_eq!(func.return_type, int_ty(64, false));
    }

    /// `r = 4294967291; if (c) { r = (ulong)loaded; return (uint)r; } return r;`
    /// after the type pass, with a byte variable `b` in scope.
    fn literal_or_loaded(loaded: PreHirExpr) -> PreHirFunction {
        let zext = |bits, expr| PreHirExpr::Cast {
            ty: int_ty(bits, false),
            expr: Box::new(expr),
        };
        let r = || PreHirExpr::Var("r".into());
        let mut func = make_func(
            vec![
                make_typed_binding("r", int_ty(64, false), NirBindingOrigin::Temp),
                make_typed_binding("b", int_ty(8, false), NirBindingOrigin::Temp),
            ],
            vec![
                assign_var("b", load_of(int_ty(8, false))),
                assign_var("r", PreHirExpr::Const(4_294_967_291, int_ty(64, false))),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("c".into()),
                    then_body: vec![
                        assign_var("r", zext(64, loaded)),
                        return_expr(zext(32, r())),
                    ]
                    .into(),
                    else_body: vec![].into(),
                },
                return_expr(r()),
            ],
            NirType::Unknown,
        );
        func.is_64bit = true;
        super::apply_type_inference_pass(&mut func);
        func
    }

    /// Once the function is an `int`, the temporary it returns is one too and
    /// holds -5.
    #[test]
    fn a_temporary_holding_a_negative_literal_is_narrowed_with_the_return() {
        let func = literal_or_loaded(load_of(int_ty(32, false)));
        assert_eq!(func.return_type, int_ty(32, true));
        assert_eq!(func.locals[0].ty, int_ty(32, true));
        assert_eq!(
            func.body[1],
            assign_var("r", PreHirExpr::Const(-5, int_ty(32, true)))
        );
    }

    /// `movzx eax, byte [p]` beside `mov eax, -5` in an `int` function: a cast
    /// to a wider signed type sign-extends, so the byte keeps an unsigned one.
    /// `(int)(char)*p` would hand back -128 for 0x80.
    #[test]
    fn narrowing_a_return_keeps_a_zero_extended_byte_zero_extended() {
        for byte in [load_of(int_ty(8, false)), PreHirExpr::Var("b".into())] {
            let func = literal_or_loaded(byte.clone());
            assert_eq!(func.return_type, int_ty(32, true));
            let PreHirStmt::If { then_body, .. } = &func.body[2] else {
                unreachable!()
            };
            let kept = PreHirExpr::Cast {
                ty: int_ty(32, false),
                expr: Box::new(byte),
            };
            assert_eq!(then_body[0], assign_var("r", kept));
        }
    }

    /// `r = f(); if (c) return 0; r = 4294967274; return r;`: only the literal
    /// reaches `return r`, so the wide call result says nothing about it.
    #[test]
    fn a_return_that_only_a_32_bit_literal_reaches_does_not_keep_the_function_wide() {
        let literal = |value| PreHirExpr::Const(value, int_ty(64, false));
        let return_of = |first: PreHirExpr, reaching: PreHirExpr| {
            let mut func = make_func(
                vec![make_typed_binding(
                    "r",
                    int_ty(64, false),
                    NirBindingOrigin::Temp,
                )],
                vec![
                    assign_var("r", u64_call()),
                    if_c_return(first),
                    assign_var("r", reaching),
                    return_expr(PreHirExpr::Var("r".into())),
                ],
                int_ty(64, false),
            );
            func.is_64bit = true;
            super::apply_type_inference_pass(&mut func);
            func.return_type
        };
        let (int, wide) = (int_ty(32, true), int_ty(64, false));
        let negative = || literal(4_294_967_274);
        assert_eq!(return_of(literal(0), negative()), int);
        assert_eq!(return_of(negative(), literal(0)), int);
        // Without a negative literal it may be an address in a 64-bit register.
        assert_eq!(return_of(literal(0), literal(0x0056_41c0)), wide);
        assert_eq!(return_of(negative(), literal(1 << 32)), wide);
        assert_eq!(return_of(negative(), u64_call()), wide);
    }

    /// `tmp = p2 / 128; tmp = (T)tmp; rax = p2 ? tmp + 1 : p2 ^ 7; return rax`:
    /// zero-extending `tmp` in place adds nothing, but `cdqe` adds sign bits
    /// that are part of the result.
    #[test]
    fn a_register_sign_extended_in_place_stays_as_wide_as_it_was_made() {
        for (signed, bits) in [(true, 64), (false, 32)] {
            let mut func = join_return_func(int_ty(32, false));
            func.locals.push(make_typed_binding(
                "tmp",
                int_ty(64, signed),
                NirBindingOrigin::Temp,
            ));
            let PreHirStmt::Assign { rhs, .. } = &mut func.body[1] else {
                unreachable!()
            };
            let PreHirExpr::Select { then_expr, ty, .. } = rhs else {
                unreachable!()
            };
            *ty = int_ty(64, signed);
            **then_expr = PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var("tmp".into())),
                rhs: Box::new(PreHirExpr::Const(1, int_ty(32, false))),
                ty: int_ty(64, signed),
            };
            let PreHirStmt::Assign { rhs: quotient, .. } = func.body[0].clone() else {
                unreachable!()
            };
            let widened = PreHirExpr::Cast {
                ty: int_ty(64, signed),
                expr: Box::new(PreHirExpr::Var("tmp".into())),
            };
            func.body.insert(0, assign_var("tmp", quotient));
            func.body.insert(1, assign_var("tmp", widened));

            super::apply_type_inference_pass(&mut func);

            assert!(
                matches!(func.return_type, NirType::Int { bits: b, .. } if b == bits),
                "signed {signed}: {:?}",
                func.return_type
            );
        }
    }

    /// A return whose type is unknown can be as wide as the literals: they keep
    /// their vote, as on the first assignment reading.
    #[test]
    fn rederive_return_type_keeps_the_literal_vote_beside_an_untyped_return() {
        let mut func = make_func(
            vec![],
            vec![
                if_c_return(PreHirExpr::Const(0, int_ty(64, false))),
                if_c_return(load_of(int_ty(8, false))),
                return_expr(PreHirExpr::Var("untyped".into())),
            ],
            NirType::Unknown,
        );

        rederive_only(&mut func);

        assert_eq!(func.return_type, int_ty(64, false));
    }

    /// `if (c) { x = f(); return; } x = *p; if (c) return x; return (uint)y;`:
    /// the byte that reaches `return x` is written first, and must not cut `y`.
    #[test]
    fn a_reaching_assignment_does_not_cut_what_another_return_hands_back() {
        let early = vec![
            assign_var("x", u64_call()),
            PreHirStmt::Return(None, Default::default()),
        ];
        let mut func = make_func(
            vec![],
            vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("c".into()),
                    then_body: early.into(),
                    else_body: vec![].into(),
                },
                assign_var("x", load_of(int_ty(8, false))),
                if_c_return(PreHirExpr::Var("x".into())),
                return_expr(PreHirExpr::Cast {
                    ty: int_ty(32, false),
                    expr: Box::new(PreHirExpr::Var("y".into())),
                }),
            ],
            NirType::Unknown,
        );

        rederive_only(&mut func);

        assert_eq!(func.return_type, int_ty(32, false));
    }

    #[test]
    fn rederive_return_type_keeps_the_first_definition_reading_where_it_agrees() {
        // x = a != b; if (c) return x; x = f(); return x;
        // Typed by its first assignment, every return votes `bool`: no order
        // dependence to remove, so the reaching reading (`bool`, `ulong`) is
        // not used and the answer stays `bool`.
        let mut func = make_func(
            vec![],
            vec![
                assign_var(
                    "x",
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Ne,
                        lhs: Box::new(PreHirExpr::Var("a".into())),
                        rhs: Box::new(PreHirExpr::Var("b".into())),
                        ty: NirType::Bool,
                    },
                ),
                if_c_return(PreHirExpr::Var("x".into())),
                assign_var("x", u64_call()),
                return_expr(PreHirExpr::Var("x".into())),
            ],
            NirType::Unknown,
        );
        func.is_64bit = true;

        rederive_only(&mut func);

        assert_eq!(func.return_type, NirType::Bool);
    }

    #[test]
    fn rederive_return_type_infers_address_of_local_and_global() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let mut func = make_func(
            vec![make_typed_binding(
                "local_var",
                i32_ty.clone(),
                NirBindingOrigin::StackOffset(4),
            )],
            vec![PreHirStmt::Return(
                Some(PreHirExpr::AddressOfLocal("local_var".into())),
                Default::default(),
            )],
            NirType::Unknown,
        );
        super::apply_type_inference_pass(&mut func);
        assert_eq!(
            func.return_type,
            NirType::Ptr(Box::new(i32_ty)),
            "return &local_var must infer Ptr(local_ty)"
        );

        let mut func_global = make_func(
            vec![],
            vec![PreHirStmt::Return(
                Some(PreHirExpr::AddressOfGlobal("s_msg".into())),
                Default::default(),
            )],
            NirType::Unknown,
        );
        super::apply_type_inference_pass(&mut func_global);
        assert_eq!(
            func_global.return_type,
            NirType::Ptr(Box::new(NirType::Int {
                bits: 8,
                signed: false,
            })),
            "return s_msg must infer Ptr(u8)"
        );
    }

    #[test]
    fn preserve_genuine_sub32_return_type_from_load() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let ptr_to_u8 = NirType::Ptr(Box::new(u8_ty.clone()));

        let mut func = make_func(
            vec![make_typed_binding(
                "ptr",
                ptr_to_u8.clone(),
                NirBindingOrigin::Temp,
            )],
            vec![PreHirStmt::Return(
                Some(PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("ptr".into())),
                    ty: u8_ty.clone(),
                }),
                Default::default(),
            )],
            u8_ty.clone(),
        );

        super::apply_type_inference_pass(&mut func);

        assert_eq!(
            func.return_type, u8_ty,
            "genuine narrow return from u8 load must not be promoted to 32 bits"
        );
    }

    #[test]
    fn scaled_param_offset_and_narrow_stack_slot_are_not_promoted_to_pointer() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let i64_ty = NirType::Int {
            bits: 64,
            signed: true,
        };
        let body = vec![
            make_assign("local_4", PreHirExpr::Const(0, u32_ty.clone())),
            make_assign(
                "scaled",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Mul,
                    lhs: Box::new(PreHirExpr::Cast {
                        ty: i64_ty.clone(),
                        expr: Box::new(PreHirExpr::Var("param_1".into())),
                    }),
                    rhs: Box::new(PreHirExpr::Const(4, i64_ty)),
                    ty: u64_ty.clone(),
                },
            ),
            make_assign(
                "addr",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::AddressOfGlobal("table".into())),
                    rhs: Box::new(PreHirExpr::Var("scaled".into())),
                    ty: u64_ty.clone(),
                },
            ),
            make_assign(
                "loaded",
                PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("addr".into())),
                    ty: u32_ty.clone(),
                },
            ),
            make_assign(
                "indirect",
                PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("local_4".into())),
                    ty: u32_ty.clone(),
                },
            ),
        ];
        let mut func = make_func(
            vec![
                make_typed_binding("local_4", u32_ty.clone(), NirBindingOrigin::StackOffset(4)),
                make_binding("scaled"),
                make_binding("addr"),
                make_binding("loaded"),
                make_binding("indirect"),
            ],
            body,
            NirType::Unknown,
        );
        func.is_64bit = true;
        func.params = vec![make_param("param_1", u32_ty.clone())];

        super::apply_type_inference_pass(&mut func);

        assert_eq!(func.params[0].ty, u32_ty);
        assert_eq!(func.locals[0].ty, u32_ty);
    }

    #[test]
    fn reused_scratch_with_multiple_param_assignments_does_not_promote_all_params() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let body = vec![
            make_assign("scratch", PreHirExpr::Const(0, u64_ty.clone())),
            make_assign("scratch", PreHirExpr::Var("param_1".into())),
            make_assign("scratch", PreHirExpr::Var("param_2".into())),
            make_assign(
                "loaded",
                PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Var("scratch".into())),
                        rhs: Box::new(PreHirExpr::Const(0x1000, u64_ty.clone())),
                        ty: u64_ty.clone(),
                    }),
                    ty: u8_ty,
                },
            ),
        ];
        let mut func = make_func(
            vec![make_binding("scratch"), make_binding("loaded")],
            body,
            NirType::Unknown,
        );
        func.is_64bit = true;
        func.params = vec![
            make_param("param_1", u32_ty.clone()),
            make_param("param_2", u32_ty.clone()),
        ];

        super::apply_type_inference_pass(&mut func);

        assert_eq!(func.params[0].ty, u32_ty);
        assert_eq!(func.params[1].ty, u32_ty);
    }
}
