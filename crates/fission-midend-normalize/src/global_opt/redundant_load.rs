//! Redundant load elimination (RLE) for non-escaping stack locations.
//!
//! Within each sequentially executed region, if two `Load` operations read the
//! same provenance-verified, non-escaped [`MemoryAddressSpace::StackFrame`]
//! location with no intervening aliasing store or variable redefinition,
//! the second load is replaced with the variable that holds the first load’s
//! result.
//!
//! Aliasing and disjointness queries go through the canonical
//! [`AliasAnalysisContext`] contract instead of variable-spelling heuristics.
//! At `if` / `while` / `switch` boundaries the cache is conservatively reset
//! so we do not assume memory state merges across joins.
use crate::analysis::defuse::collect_expr_vars;
use crate::memory::{AliasAnalysisContext, AliasResult, MemoryAccessDescriptor};
use crate::prelude::*;

#[derive(Debug, Clone)]
struct CachedLoad {
    desc: MemoryAccessDescriptor,
    var_desc: Option<MemoryAccessDescriptor>,
    ty: NirType,
    var: String,
    referenced_vars: crate::HashSet<String>,
}

/// Apply RLE to the function. Returns `true` if any `Load` was replaced.
pub fn apply_redundant_load_elimination(func: &mut PreHirFunction) -> bool {
    let alias_ctx = AliasAnalysisContext::for_function(func);
    let mut cache = Vec::new();
    rle_stmts(&mut func.body, &alias_ctx, &mut cache)
}

fn rle_stmts(
    stmts: &mut Vec<PreHirStmt>,
    alias_ctx: &AliasAnalysisContext,
    cache: &mut Vec<CachedLoad>,
) -> bool {
    let mut changed = false;
    for stmt in stmts.iter_mut() {
        if rle_stmt(stmt, alias_ctx, cache) {
            changed = true;
        }
    }
    changed
}

fn rle_stmt(
    stmt: &mut PreHirStmt,
    alias_ctx: &AliasAnalysisContext,
    cache: &mut Vec<CachedLoad>,
) -> bool {
    let mut changed = false;
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            rewrite_loads_in_expr(rhs, alias_ctx, cache, &mut changed);
            if expr_has_call(rhs) {
                cache.clear();
            }
            match lhs {
                PreHirLValue::Deref { ptr, ty } => {
                    if expr_has_call(ptr) {
                        cache.clear();
                    } else {
                        let store_desc = alias_ctx.describe_deref(ptr, ty);
                        invalidate_load_cache(cache, alias_ctx, &store_desc);
                    }
                }
                PreHirLValue::FieldAccess {
                    base, offset, ty, ..
                } => {
                    if expr_has_call(base) {
                        cache.clear();
                    } else {
                        let store_desc = alias_ctx.describe_field_access(base, *offset, ty);
                        invalidate_load_cache(cache, alias_ctx, &store_desc);
                    }
                }
                PreHirLValue::Index {
                    base,
                    index,
                    elem_ty,
                } => {
                    if expr_has_call(base) || expr_has_call(index) {
                        cache.clear();
                    } else {
                        let store_desc = alias_ctx.describe_index_access(base, index, elem_ty);
                        invalidate_load_cache(cache, alias_ctx, &store_desc);
                    }
                }
                PreHirLValue::Var(name) => {
                    cache.retain(|entry| {
                        entry.var != *name && !entry.referenced_vars.contains(name.as_str())
                    });
                    let store_desc = alias_ctx.describe_var_access(name);
                    if let Some(ref store_desc) = store_desc {
                        invalidate_load_cache(cache, alias_ctx, store_desc);
                    }
                    if let PreHirExpr::Load { ptr, ty } = &*rhs {
                        let desc = alias_ctx.describe_load(ptr.as_ref(), ty);
                        let mut referenced_vars = crate::HashSet::default();
                        collect_expr_vars(ptr.as_ref(), &mut referenced_vars);
                        // `p = *(p + 8)` reads through the old `p`; assigning
                        // to `p` invalidates the pointer expression before use.
                        // Similarly, if `name`'s own frame slot aliases the load,
                        // storing the result into `name` mutates that slot.
                        let dst_aliases_load = store_desc
                            .as_ref()
                            .is_some_and(|s| alias_ctx.alias(s, &desc) != AliasResult::NoAlias);
                        if desc.is_rle_cacheable()
                            && !referenced_vars.contains(name.as_str())
                            && !dst_aliases_load
                        {
                            cache.retain(|entry| {
                                !(entry.ty == *ty
                                    && alias_ctx.alias(&desc, &entry.desc)
                                        == AliasResult::MustAlias)
                            });
                            cache.push(CachedLoad {
                                desc,
                                var_desc: store_desc,
                                ty: ty.clone(),
                                var: name.clone(),
                                referenced_vars,
                            });
                        }
                    }
                }
            }
        }
        PreHirStmt::VaStart { va_list, .. } => {
            rewrite_loads_in_expr(va_list, alias_ctx, cache, &mut changed);
            if expr_has_call(va_list) {
                cache.clear();
            }
        }
        PreHirStmt::Expr(e, _) | PreHirStmt::Return(Some(e), _) => {
            rewrite_loads_in_expr(e, alias_ctx, cache, &mut changed);
            if expr_has_call(e) {
                cache.clear();
            }
        }
        PreHirStmt::Return(None, _) => {
            cache.clear();
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            rewrite_loads_in_expr(cond, alias_ctx, cache, &mut changed);
            if expr_has_call(cond) {
                cache.clear();
            }
            let mut tc = Vec::new();
            let mut ec = Vec::new();
            if rle_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                alias_ctx,
                &mut tc,
            ) {
                changed = true;
            }
            if rle_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                alias_ctx,
                &mut ec,
            ) {
                changed = true;
            }
            cache.clear();
        }
        PreHirStmt::While { cond: _, body, .. } => {
            // The condition is evaluated again after every iteration of the
            // body, so a value cached before the loop is not the value it
            // reads the second time round. It is left as it is.
            let mut inner = Vec::new();
            if rle_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                alias_ctx,
                &mut inner,
            ) {
                changed = true;
            }
            cache.clear();
        }
        PreHirStmt::DoWhile { body, .. } => {
            cache.clear();
            let mut inner = Vec::new();
            if rle_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                alias_ctx,
                &mut inner,
            ) {
                changed = true;
            }
            cache.clear();
        }
        PreHirStmt::For {
            init,
            cond: _,
            update,
            body,
            ..
        } => {
            if let Some(s) = init {
                if rle_stmt(s, alias_ctx, cache) {
                    changed = true;
                }
            }
            // As for `while`, the condition runs after every iteration and is
            // not rewritten from what was cached before the loop. The update
            // runs after the body, so it sees the body's own end state -- an
            // `if` in the body clears that, which also covers a `continue`.
            let mut inner = Vec::new();
            if rle_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                alias_ctx,
                &mut inner,
            ) {
                changed = true;
            }
            if let Some(s) = update {
                if rle_stmt(s, alias_ctx, &mut inner) {
                    changed = true;
                }
            }
            cache.clear();
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            rewrite_loads_in_expr(expr, alias_ctx, cache, &mut changed);
            for case in cases.iter_mut() {
                let mut c = Vec::new();
                if rle_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    alias_ctx,
                    &mut c,
                ) {
                    changed = true;
                }
            }
            let mut d = Vec::new();
            if rle_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                alias_ctx,
                &mut d,
            ) {
                changed = true;
            }
            cache.clear();
        }
        PreHirStmt::Block(body) => {
            if rle_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                alias_ctx,
                cache,
            ) {
                changed = true;
            }
        }
        PreHirStmt::Label(_) | PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue => {
            cache.clear();
        }
    }
    changed
}

fn invalidate_load_cache(
    cache: &mut Vec<CachedLoad>,
    alias_ctx: &AliasAnalysisContext,
    store_desc: &MemoryAccessDescriptor,
) {
    cache.retain(|entry| {
        alias_ctx.alias(store_desc, &entry.desc) == AliasResult::NoAlias
            && entry
                .var_desc
                .as_ref()
                .is_none_or(|vd| alias_ctx.alias(store_desc, vd) == AliasResult::NoAlias)
    });
}

fn expr_has_call(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Call { .. } => true,
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => expr_has_call(inner),
        PreHirExpr::Binary { lhs, rhs, .. } => expr_has_call(lhs) || expr_has_call(rhs),
        PreHirExpr::Index { base, index, .. } => expr_has_call(base) || expr_has_call(index),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => expr_has_call(cond) || expr_has_call(then_expr) || expr_has_call(else_expr),
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
    }
}

fn rewrite_loads_in_expr(
    expr: &mut PreHirExpr,
    alias_ctx: &AliasAnalysisContext,
    cache: &[CachedLoad],
    changed: &mut bool,
) {
    match expr {
        PreHirExpr::Load { ptr, ty } => {
            let desc = alias_ctx.describe_load(ptr, ty);
            if desc.is_rle_cacheable()
                && let Some(hit) = cache.iter().rev().find(|entry| {
                    entry.ty == *ty && alias_ctx.alias(&desc, &entry.desc) == AliasResult::MustAlias
                })
            {
                *expr = PreHirExpr::Var(hit.var.clone());
                *changed = true;
                return;
            }
            rewrite_loads_in_expr(ptr.as_mut(), alias_ctx, cache, changed);
        }
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            rewrite_loads_in_expr(inner.as_mut(), alias_ctx, cache, changed)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            rewrite_loads_in_expr(lhs.as_mut(), alias_ctx, cache, changed);
            rewrite_loads_in_expr(rhs.as_mut(), alias_ctx, cache, changed);
        }
        PreHirExpr::Call { args, .. } => {
            for a in args.iter_mut() {
                rewrite_loads_in_expr(a, alias_ctx, cache, changed);
            }
        }
        PreHirExpr::PtrOffset { base, .. } => {
            rewrite_loads_in_expr(base.as_mut(), alias_ctx, cache, changed)
        }
        PreHirExpr::Index { base, index, .. } => {
            rewrite_loads_in_expr(base.as_mut(), alias_ctx, cache, changed);
            rewrite_loads_in_expr(index.as_mut(), alias_ctx, cache, changed);
        }
        PreHirExpr::AggregateCopy { src, .. } => {
            rewrite_loads_in_expr(src.as_mut(), alias_ctx, cache, changed)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            rewrite_loads_in_expr(cond.as_mut(), alias_ctx, cache, changed);
            rewrite_loads_in_expr(then_expr.as_mut(), alias_ctx, cache, changed);
            rewrite_loads_in_expr(else_expr.as_mut(), alias_ctx, cache, changed);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }

    #[test]
    fn invalidates_cache_when_cached_variable_is_reassigned() {
        let mut func = PreHirFunction {
            name: "rle_reassign".into(),
            locals: vec![
                PreHirBinding {
                    name: "slot".into(),
                    ty: NirType::Ptr(Box::new(u32_ty())),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::StackOffset(-0x10)),
                    initializer: None,
                },
                PreHirBinding {
                    name: "v".into(),
                    ty: u32_ty(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
                PreHirBinding {
                    name: "w".into(),
                    ty: u32_ty(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("v".into()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("slot".into())),
                        ty: u32_ty(),
                    },
                },
                // v is reassigned with a different value
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("v".into()),
                    rhs: PreHirExpr::Const(99, u32_ty()),
                },
                // Subsequent load of slot must NOT be replaced with v
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("w".into()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("slot".into())),
                        ty: u32_ty(),
                    },
                },
            ],
            ..Default::default()
        };

        apply_redundant_load_elimination(&mut func);
        // The third statement must remain a Load, not Var("v")
        let PreHirStmt::Assign { rhs, .. } = &func.body[2] else {
            panic!()
        };
        assert!(
            matches!(rhs, PreHirExpr::Load { .. }),
            "reassigned v must not be substituted for later load"
        );
    }
    fn loop_fixture(body: Vec<PreHirStmt>) -> PreHirFunction {
        let local = |name: &str, ty: NirType, origin| PreHirBinding {
            name: name.into(),
            ty,
            surface_type_name: None,
            origin,
            initializer: None,
        };
        PreHirFunction {
            name: "rle_loop".into(),
            locals: vec![
                local(
                    "local_10",
                    u32_ty(),
                    Some(NirBindingOrigin::StackOffset(-0x10)),
                ),
                local("w", u32_ty(), None),
                local("v", u32_ty(), None),
            ],
            body,
            ..Default::default()
        }
    }

    fn load_slot() -> PreHirExpr {
        PreHirExpr::Load {
            ptr: Box::new(PreHirExpr::AddressOfLocal("local_10".into())),
            ty: u32_ty(),
        }
    }

    fn store_slot(value: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::AddressOfLocal("local_10".into())),
                ty: u32_ty(),
            },
            rhs: value,
        }
    }

    fn cache_v() -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("v".into()),
            rhs: load_slot(),
        }
    }

    fn lt_ten(lhs: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Lt,
            lhs: Box::new(lhs),
            rhs: Box::new(PreHirExpr::Const(10, u32_ty())),
            ty: NirType::Bool,
        }
    }

    fn mentions_v(expr: &PreHirExpr) -> bool {
        format!("{expr:?}").contains("Var(\"v\")")
    }

    /// `v = *slot; while (*slot < 10) { *slot = 5; }` -- the condition is
    /// evaluated again after every body, so it must keep reading the slot.
    #[test]
    fn a_while_condition_is_not_rewritten_from_before_the_loop() {
        let mut func = loop_fixture(vec![
            cache_v(),
            PreHirStmt::While {
                origin: Default::default(),
                cond: lt_ten(load_slot()),
                body: std::rc::Rc::new(vec![store_slot(PreHirExpr::Const(5, u32_ty()))]),
            },
        ]);
        apply_redundant_load_elimination(&mut func);
        let PreHirStmt::While { cond, .. } = &func.body[1] else {
            panic!()
        };
        assert!(!mentions_v(cond), "the body rewrites the slot: {cond:?}");
    }

    /// The update runs after the body, so it sees the body's stores.
    #[test]
    fn a_for_update_sees_the_stores_of_the_body() {
        let mut func = loop_fixture(vec![PreHirStmt::For {
            origin: Default::default(),
            init: Some(Box::new(cache_v())),
            cond: Some(lt_ten(PreHirExpr::Var("v".into()))),
            update: Some(Box::new(PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("v".into()),
                rhs: load_slot(),
            })),
            body: std::rc::Rc::new(vec![store_slot(PreHirExpr::Const(5, u32_ty()))]),
        }]);
        apply_redundant_load_elimination(&mut func);
        let PreHirStmt::For { update, .. } = &func.body[0] else {
            panic!()
        };
        let Some(update) = update else { panic!() };
        let PreHirStmt::Assign { rhs, .. } = update.as_ref() else {
            panic!()
        };
        assert!(
            matches!(rhs, PreHirExpr::Load { .. }),
            "the body stores to the slot before the update runs: {rhs:?}"
        );
    }

    /// A loop that never touches the slot still lets its body reuse nothing
    /// from before it, but must not break the straight-line case.
    #[test]
    fn straight_line_reload_after_the_loop_is_not_reused_across_it() {
        let mut func = loop_fixture(vec![
            cache_v(),
            PreHirStmt::While {
                origin: Default::default(),
                cond: lt_ten(PreHirExpr::Var("v".into())),
                body: std::rc::Rc::new(vec![store_slot(PreHirExpr::Const(5, u32_ty()))]),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("v".into()),
                rhs: load_slot(),
            },
        ]);
        apply_redundant_load_elimination(&mut func);
        let PreHirStmt::Assign { rhs, .. } = &func.body[2] else {
            panic!()
        };
        assert!(matches!(rhs, PreHirExpr::Load { .. }));
    }

    /// Positive control: without it the loop tests could pass because nothing
    /// is ever cached.
    #[test]
    fn control_a_straight_line_reload_is_reused() {
        let mut func = loop_fixture(vec![
            cache_v(),
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("w".into()),
                rhs: load_slot(),
            },
        ]);
        apply_redundant_load_elimination(&mut func);
        let PreHirStmt::Assign { rhs, .. } = &func.body[1] else {
            panic!()
        };
        assert!(
            matches!(rhs, PreHirExpr::Var(name) if name == "v"),
            "{rhs:?}"
        );
    }

    /// `local_10 = *(local_10 + 8); w = *(local_10 + 8);` walks a list: the
    /// second load reads through the *new* `local_10`. Caching the first load
    /// under `local_10` would turn the second into `w = local_10`. A bare
    /// `Var` is the value held in the slot, so its pointee is never a cacheable
    /// frame location; the control uses the slot address (`&local_10 + 8`).
    #[test]
    fn load_through_its_own_destination_is_not_cached() {
        let next = || PreHirExpr::Load {
            ptr: Box::new(PreHirExpr::PtrOffset {
                base: Box::new(PreHirExpr::Var("local_10".into())),
                offset: 8,
            }),
            ty: u32_ty(),
        };
        let mut func = loop_fixture(vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("local_10".into()),
                rhs: next(),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("w".into()),
                rhs: next(),
            },
        ]);
        apply_redundant_load_elimination(&mut func);
        let PreHirStmt::Assign { rhs, origin, .. } = &func.body[1] else {
            panic!()
        };
        assert!(matches!(rhs, PreHirExpr::Load { .. }), "{rhs:?}");

        // Control: the same pair over the frame slot address is reused.
        let slot_next = || PreHirExpr::Load {
            ptr: Box::new(PreHirExpr::PtrOffset {
                base: Box::new(PreHirExpr::AddressOfLocal("local_10".into())),
                offset: 8,
            }),
            ty: u32_ty(),
        };
        let mut func = loop_fixture(vec![
            PreHirStmt::Assign {
                origin: *origin,
                lhs: PreHirLValue::Var("w1".into()),
                rhs: slot_next(),
            },
            PreHirStmt::Assign {
                origin: *origin,
                lhs: PreHirLValue::Var("w".into()),
                rhs: slot_next(),
            },
        ]);
        apply_redundant_load_elimination(&mut func);
        let PreHirStmt::Assign { rhs, .. } = &func.body[1] else {
            panic!()
        };
        assert!(matches!(rhs, PreHirExpr::Var(v) if v == "w1"), "{rhs:?}");
    }

    #[test]
    fn field_access_and_index_stores_invalidate_overlapping_or_dynamic_cached_loads() {
        let local_20_plus_4 = || PreHirExpr::PtrOffset {
            base: Box::new(PreHirExpr::AddressOfLocal("local_20".into())),
            offset: 4,
        };
        let load_plus_4 = |dst: &str| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(dst.into()),
            rhs: PreHirExpr::Load {
                ptr: Box::new(local_20_plus_4()),
                ty: u32_ty(),
            },
        };

        // Case 1: local_20.field_4 = 99 overlaps *(local_20 + 4), whereas local_20.field_0 does not.
        for (offset, expect_cached) in [(0u32, true), (4u32, false)] {
            let mut func = loop_fixture(vec![
                load_plus_4("w1"),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::FieldAccess {
                        base: Box::new(PreHirExpr::AddressOfLocal("local_20".into())),
                        field_name: format!("field_{offset}"),
                        offset,
                        ty: u32_ty(),
                    },
                    rhs: PreHirExpr::Const(99, u32_ty()),
                },
                load_plus_4("w2"),
            ]);
            apply_redundant_load_elimination(&mut func);
            let PreHirStmt::Assign { rhs, .. } = &func.body[2] else {
                panic!()
            };
            if expect_cached {
                assert!(matches!(rhs, PreHirExpr::Var(v) if v == "w1"), "{rhs:?}");
            } else {
                assert!(
                    matches!(rhs, PreHirExpr::Load { .. }),
                    "field_4 store must invalidate *(local_20 + 4): {rhs:?}"
                );
            }
        }

        // Case 2: local_20[1] = 99 (const index overlapping +4) and local_20[i] = 99 (dynamic index)
        // both invalidate *(local_20 + 4), whereas local_20[0] = 99 preserves it.
        for (index, expect_cached) in [
            (PreHirExpr::Const(0, u32_ty()), true),
            (PreHirExpr::Const(1, u32_ty()), false),
            (PreHirExpr::Var("i".into()), false),
        ] {
            let mut func = loop_fixture(vec![
                load_plus_4("w1"),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Index {
                        base: Box::new(PreHirExpr::AddressOfLocal("local_20".into())),
                        index: Box::new(index.clone()),
                        elem_ty: u32_ty(),
                    },
                    rhs: PreHirExpr::Const(99, u32_ty()),
                },
                load_plus_4("w2"),
            ]);
            apply_redundant_load_elimination(&mut func);
            let PreHirStmt::Assign { rhs, .. } = &func.body[2] else {
                panic!()
            };
            if expect_cached {
                assert!(matches!(rhs, PreHirExpr::Var(v) if v == "w1"), "{rhs:?}");
            } else {
                assert!(
                    matches!(rhs, PreHirExpr::Load { .. }),
                    "index {index:?} store must invalidate *(local_20 + 4): {rhs:?}"
                );
            }
        }
    }

    fn u64_ty() -> NirType {
        NirType::Int {
            bits: 64,
            signed: false,
        }
    }

    fn local_binding(name: &str, ty: NirType, origin: Option<NirBindingOrigin>) -> PreHirBinding {
        PreHirBinding {
            name: name.into(),
            ty,
            surface_type_name: None,
            origin,
            initializer: None,
        }
    }

    fn addr_local_plus(name: &str, offset: i64) -> PreHirExpr {
        let base = PreHirExpr::AddressOfLocal(name.into());
        if offset == 0 {
            base
        } else {
            PreHirExpr::PtrOffset {
                base: Box::new(base),
                offset,
            }
        }
    }

    /// Issue #1573: `local_10` spans `[-0x10, -0x8)` and `local_c` spans `[-0xc, -0x8)`.
    /// Caching `*(&local_10 + 4)` reads `[-0xc, -0x8)`; a direct store `local_c = 99`
    /// must invalidate that cached load even though the binding names differ.
    #[test]
    fn overlapping_named_local_store_invalidates_cached_frame_load() {
        let load_hi = || PreHirExpr::Load {
            ptr: Box::new(addr_local_plus("local_10", 4)),
            ty: u32_ty(),
        };
        let mut func = PreHirFunction {
            name: "rle_overlap_local_c".into(),
            is_64bit: true,
            locals: vec![
                local_binding(
                    "local_10",
                    u64_ty(),
                    Some(NirBindingOrigin::StackOffset(-0x10)),
                ),
                local_binding(
                    "local_c",
                    u32_ty(),
                    Some(NirBindingOrigin::StackOffset(-0xc)),
                ),
                local_binding("v1", u32_ty(), None),
                local_binding("v2", u32_ty(), None),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("v1".into()),
                    rhs: load_hi(),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("local_c".into()),
                    rhs: PreHirExpr::Const(99, u32_ty()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("v2".into()),
                    rhs: load_hi(),
                },
            ],
            ..Default::default()
        };

        assert!(!apply_redundant_load_elimination(&mut func));
        let PreHirStmt::Assign { rhs, .. } = &func.body[2] else {
            panic!()
        };
        assert!(
            matches!(rhs, PreHirExpr::Load { .. }),
            "store to overlapping local_c must invalidate cached *(&local_10 + 4): {rhs:?}"
        );
    }

    #[test]
    fn overlapping_named_local_store_invalidates_partial_and_unknown_width_and_preserves_disjoint()
    {
        // Case 1: wider store (`local_10` u64 @ [-0x10, -0x8)) invalidates `*(&local_c)` (u32 @ [-0xc, -0x8)).
        let mut func_wider = PreHirFunction {
            name: "rle_wider_store".into(),
            is_64bit: true,
            locals: vec![
                local_binding(
                    "local_10",
                    u64_ty(),
                    Some(NirBindingOrigin::StackOffset(-0x10)),
                ),
                local_binding(
                    "local_c",
                    u32_ty(),
                    Some(NirBindingOrigin::StackOffset(-0xc)),
                ),
                local_binding("v1", u32_ty(), None),
                local_binding("v2", u32_ty(), None),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("v1".into()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(addr_local_plus("local_c", 0)),
                        ty: u32_ty(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("local_10".into()),
                    rhs: PreHirExpr::Const(0x1122_3344_5566_7788, u64_ty()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("v2".into()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(addr_local_plus("local_c", 0)),
                        ty: u32_ty(),
                    },
                },
            ],
            ..Default::default()
        };
        assert!(!apply_redundant_load_elimination(&mut func_wider));
        assert!(matches!(
            &func_wider.body[2],
            PreHirStmt::Assign {
                rhs: PreHirExpr::Load { .. },
                ..
            }
        ));

        // Case 2: narrower store (`local_c` u32 @ [-0xc, -0x8)) invalidates `*(&local_10)` (u64 @ [-0x10, -0x8)).
        let mut func_narrower = PreHirFunction {
            name: "rle_narrower_store".into(),
            is_64bit: true,
            locals: vec![
                local_binding(
                    "local_10",
                    u64_ty(),
                    Some(NirBindingOrigin::StackOffset(-0x10)),
                ),
                local_binding(
                    "local_c",
                    u32_ty(),
                    Some(NirBindingOrigin::StackOffset(-0xc)),
                ),
                local_binding("v1", u64_ty(), None),
                local_binding("v2", u64_ty(), None),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("v1".into()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(addr_local_plus("local_10", 0)),
                        ty: u64_ty(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("local_c".into()),
                    rhs: PreHirExpr::Const(55, u32_ty()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("v2".into()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(addr_local_plus("local_10", 0)),
                        ty: u64_ty(),
                    },
                },
            ],
            ..Default::default()
        };
        assert!(!apply_redundant_load_elimination(&mut func_narrower));
        assert!(matches!(
            &func_narrower.body[2],
            PreHirStmt::Assign {
                rhs: PreHirExpr::Load { .. },
                ..
            }
        ));

        // Case 3: unknown-width stack local store conservatively invalidates cached frame load.
        let mut func_unknown = PreHirFunction {
            name: "rle_unknown_width_store".into(),
            is_64bit: true,
            locals: vec![
                local_binding(
                    "local_10",
                    u32_ty(),
                    Some(NirBindingOrigin::StackOffset(-0x10)),
                ),
                local_binding(
                    "local_unk",
                    NirType::Unknown,
                    Some(NirBindingOrigin::StackOffset(-0x20)),
                ),
                local_binding("v1", u32_ty(), None),
                local_binding("v2", u32_ty(), None),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("v1".into()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(addr_local_plus("local_10", 0)),
                        ty: u32_ty(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("local_unk".into()),
                    rhs: PreHirExpr::Const(1, NirType::Unknown),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("v2".into()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(addr_local_plus("local_10", 0)),
                        ty: u32_ty(),
                    },
                },
            ],
            ..Default::default()
        };
        assert!(!apply_redundant_load_elimination(&mut func_unknown));
        assert!(matches!(
            &func_unknown.body[2],
            PreHirStmt::Assign {
                rhs: PreHirExpr::Load { .. },
                ..
            }
        ));

        // Case 4 (positive control): disjoint stack local store preserves cached load.
        let mut func_disjoint = PreHirFunction {
            name: "rle_disjoint_store".into(),
            is_64bit: true,
            locals: vec![
                local_binding(
                    "local_10",
                    u32_ty(),
                    Some(NirBindingOrigin::StackOffset(-0x10)),
                ),
                local_binding(
                    "local_c",
                    u32_ty(),
                    Some(NirBindingOrigin::StackOffset(-0xc)),
                ),
                local_binding("v1", u32_ty(), None),
                local_binding("v2", u32_ty(), None),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("v1".into()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(addr_local_plus("local_10", 0)),
                        ty: u32_ty(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("local_c".into()),
                    rhs: PreHirExpr::Const(99, u32_ty()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("v2".into()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(addr_local_plus("local_10", 0)),
                        ty: u32_ty(),
                    },
                },
            ],
            ..Default::default()
        };
        assert!(apply_redundant_load_elimination(&mut func_disjoint));
        let PreHirStmt::Assign { rhs, .. } = &func_disjoint.body[2] else {
            panic!()
        };
        assert!(
            matches!(rhs, PreHirExpr::Var(v) if v == "v1"),
            "disjoint store to local_c should preserve cached *(&local_10): {rhs:?}"
        );
    }

    #[test]
    fn deref_store_to_stack_backed_cache_var_invalidates_cached_load() {
        let load_20 = || PreHirExpr::Load {
            ptr: Box::new(addr_local_plus("local_20", 0)),
            ty: u32_ty(),
        };
        let mut func = PreHirFunction {
            name: "rle_deref_var_slot".into(),
            is_64bit: true,
            locals: vec![
                local_binding(
                    "local_10",
                    u32_ty(),
                    Some(NirBindingOrigin::StackOffset(-0x10)),
                ),
                local_binding(
                    "local_20",
                    u32_ty(),
                    Some(NirBindingOrigin::StackOffset(-0x20)),
                ),
                local_binding("w", u32_ty(), None),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("local_10".into()),
                    rhs: load_20(),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(addr_local_plus("local_10", 0)),
                        ty: u32_ty(),
                    },
                    rhs: PreHirExpr::Const(99, u32_ty()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("w".into()),
                    rhs: load_20(),
                },
            ],
            ..Default::default()
        };

        assert!(!apply_redundant_load_elimination(&mut func));
        let PreHirStmt::Assign { rhs, .. } = &func.body[2] else {
            panic!()
        };
        assert!(
            matches!(rhs, PreHirExpr::Load { .. }),
            "mutating local_10's stack slot via *(&local_10) must invalidate cached entry: {rhs:?}"
        );
    }
}
