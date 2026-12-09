//! Variant casts inserted where an aggregate layout is adopted.

use super::*;

/// Where two layouts of one size stayed split, pointers to two different
/// struct types meet in C only through a cast. Wherever they meet at a place
/// with an expected type (an assignment, initializer or return destination, a
/// parameter of this very function, the second operand of a binary operation,
/// whose expected type is the first operand's, the common type of a select),
/// the value is cast to that type. Types and casts
/// only: no effect changes.
///
/// A call to another function has no declared parameter types; its prototype
/// is derived from the calls (see `collect_called_externs`) and only when the
/// arguments of one slot all print as one type. Where one slot of such a callee
/// receives pointers to several layouts of one size, the slot takes the lowest
/// layout among them and the others are cast to it, so the prototype is typed
/// rather than lost. `prototype_is_inferred(target, sites)` says whether the
/// callee's prototype would be derived from `sites`; a declared, variadic or
/// modeled callee keeps its own parameter types and gets no cast.
pub(super) fn insert_variant_casts(
    hir: &mut HirFunction,
    layouts: &AggregateLayouts,
    prototype_is_inferred: &dyn Fn(&str, &[&[HirExpr]]) -> bool,
) {
    if !layouts.has_conflicting_layouts() {
        return;
    }
    let mut ctx = VariantCasts {
        vars: hir
            .params
            .iter()
            .chain(hir.locals.iter())
            .map(|binding| (binding.name.clone(), binding.ty.clone()))
            .collect(),
        ret: hir.return_type.clone(),
        name: hir.name.clone(),
        params: hir
            .params
            .iter()
            .map(|binding| binding.ty.clone())
            .collect(),
        callee_slots: BTreeMap::new(),
        layouts,
    };
    ctx.callee_slots = ctx.callee_slot_types(hir, prototype_is_inferred);
    for binding in &mut hir.locals {
        let ty = binding.ty.clone();
        if let Some(initializer) = binding.initializer.as_mut() {
            ctx.coerce(&ty, initializer);
            ctx.walk_expr(initializer);
        }
    }
    ctx.walk_stmts(&mut hir.body);
}

pub(super) struct VariantCasts<'a> {
    vars: HashMap<String, NirType>,
    ret: NirType,
    /// This function's own name and parameter types: a call to itself has an
    /// expected type for every argument.
    name: String,
    params: Vec<NirType>,
    /// Per callee other than this function, the layout each argument slot is
    /// cast to (`None`: the slot needs no cast).
    callee_slots: BTreeMap<String, Vec<Option<NirType>>>,
    layouts: &'a AggregateLayouts,
}

impl VariantCasts<'_> {
    fn variant_of(&self, ty: &NirType) -> Option<(usize, u32, u32)> {
        let mut depth = 0;
        let mut current = ty;
        while let NirType::Ptr(inner) = current {
            depth += 1;
            current = inner;
        }
        match current {
            NirType::Aggregate { size, fields } if depth > 0 && !fields.is_empty() => self
                .layouts
                .variants
                .get(&(*size, aggregate_shape_key(fields)))
                .map(|variant| (depth, *size, *variant)),
            _ => None,
        }
    }

    /// The layout each slot of each inferred-prototype callee is cast to: a
    /// slot whose arguments are all pointers to layouts of one size and depth,
    /// at least two of them different, takes the lowest layout (the first such
    /// argument in statement order among equals).
    fn callee_slot_types(
        &self,
        hir: &HirFunction,
        prototype_is_inferred: &dyn Fn(&str, &[&[HirExpr]]) -> bool,
    ) -> BTreeMap<String, Vec<Option<NirType>>> {
        let mut plan = BTreeMap::new();
        for (target, call) in collect_called_externs(hir) {
            let sites = &call.arguments;
            let Some(first) = sites.first() else {
                continue;
            };
            // Different arities have no prototype at all.
            if sites.iter().any(|args| args.len() != first.len())
                || !prototype_is_inferred(&target, sites)
            {
                continue;
            }
            let slots = (0..first.len())
                .map(|index| {
                    let mut chosen: Option<(u32, NirType)> = None;
                    let mut kinds = BTreeSet::new();
                    let mut shape = None;
                    for args in sites {
                        let ty = self.type_of(&args[index]);
                        let (depth, size, variant) = self.variant_of(&ty)?;
                        if *shape.get_or_insert((depth, size)) != (depth, size) {
                            return None;
                        }
                        kinds.insert(variant);
                        if chosen.as_ref().is_none_or(|(best, _)| variant < *best) {
                            chosen = Some((variant, ty));
                        }
                    }
                    chosen.filter(|_| kinds.len() > 1).map(|(_, ty)| ty)
                })
                .collect::<Vec<_>>();
            if slots.iter().any(Option::is_some) {
                plan.insert(target, slots);
            }
        }
        plan
    }

    fn type_of(&self, expr: &HirExpr) -> NirType {
        match expr {
            HirExpr::Var(name) => self.vars.get(name).cloned().unwrap_or(NirType::Unknown),
            other => expr_type(other),
        }
    }

    /// Cast `expr` to `dest` when both are pointers to different layouts of
    /// one size.
    fn coerce(&self, dest: &NirType, expr: &mut HirExpr) {
        // A select that names no type of its own is as typed as its arms: the
        // arms are what meets the destination.
        if let HirExpr::Select {
            then_expr,
            else_expr,
            ty,
            ..
        } = expr
            && self.variant_of(ty).is_none()
            && self.variant_of(dest).is_some()
        {
            self.coerce(dest, then_expr);
            self.coerce(dest, else_expr);
            return;
        }
        let (Some(to), Some(from)) = (self.variant_of(dest), self.variant_of(&self.type_of(expr)))
        else {
            return;
        };
        if to.0 == from.0 && to.1 == from.1 && to.2 != from.2 {
            let mut inner = std::mem::replace(expr, HirExpr::Var(String::new()));
            // A pointer cast of a pointer cast is one cast to the last type.
            while let HirExpr::Cast {
                ty: NirType::Ptr(_),
                expr: operand,
            } = inner
            {
                inner = *operand;
            }
            *expr = HirExpr::Cast {
                ty: dest.clone(),
                expr: Box::new(inner),
            };
        }
    }

    pub(super) fn lvalue_type(&self, lhs: &HirLValue) -> NirType {
        match lhs {
            HirLValue::Var(name) => self.vars.get(name).cloned().unwrap_or(NirType::Unknown),
            HirLValue::Deref { ty, .. } | HirLValue::FieldAccess { ty, .. } => ty.clone(),
            HirLValue::Index { elem_ty, .. } => elem_ty.clone(),
        }
    }

    fn walk_stmts(&self, stmts: &mut [HirStmt]) {
        for stmt in stmts {
            self.walk_stmt(stmt);
        }
    }

    fn walk_stmt(&self, stmt: &mut HirStmt) {
        match stmt {
            HirStmt::Assign { lhs, rhs, .. } => {
                let dest = self.lvalue_type(lhs);
                self.coerce(&dest, rhs);
                self.walk_expr(rhs);
            }
            HirStmt::Return(Some(expr), _) => {
                self.coerce(&self.ret, expr);
                self.walk_expr(expr);
            }
            HirStmt::Expr(expr, _) | HirStmt::VaStart { va_list: expr, .. } => self.walk_expr(expr),
            HirStmt::Block(body) => self.walk_stmts(body),
            HirStmt::While { cond, body, .. } | HirStmt::DoWhile { cond, body, .. } => {
                self.walk_expr(cond);
                self.walk_stmts(body);
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.walk_expr(cond);
                self.walk_stmts(then_body);
                self.walk_stmts(else_body);
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    self.walk_stmt(init);
                }
                if let Some(cond) = cond {
                    self.walk_expr(cond);
                }
                if let Some(update) = update {
                    self.walk_stmt(update);
                }
                self.walk_stmts(body);
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                self.walk_expr(expr);
                for case in cases {
                    self.walk_stmts(&mut case.body);
                }
                self.walk_stmts(default);
            }
            HirStmt::Label(_)
            | HirStmt::Goto(_)
            | HirStmt::Return(None, _)
            | HirStmt::Break
            | HirStmt::Continue => {}
        }
    }

    fn walk_expr(&self, expr: &mut HirExpr) {
        match expr {
            HirExpr::Var(_)
            | HirExpr::AddressOfGlobal(_)
            | HirExpr::AddressOfLocal(_)
            | HirExpr::Const(_, _) => {}
            HirExpr::Cast { expr, .. }
            | HirExpr::Unary { expr, .. }
            | HirExpr::Load { ptr: expr, .. } => self.walk_expr(expr),
            HirExpr::Binary { lhs, rhs, .. } => {
                // The second operand of any binary operation (a comparison, a
                // difference) has the type of the first.
                let first = self.type_of(lhs);
                self.coerce(&first, rhs);
                self.walk_expr(lhs);
                self.walk_expr(rhs);
            }
            HirExpr::Call { args, target, .. } => {
                if *target == self.name {
                    for (arg, param) in args.iter_mut().zip(&self.params) {
                        self.coerce(param, arg);
                    }
                } else if let Some(slots) = self.callee_slots.get(target.as_str()) {
                    for (arg, slot) in args.iter_mut().zip(slots) {
                        if let Some(slot) = slot {
                            self.coerce(slot, arg);
                        }
                    }
                }
                for arg in args {
                    self.walk_expr(arg);
                }
            }
            HirExpr::PtrOffset { base, .. } | HirExpr::FieldAccess { base, .. } => {
                self.walk_expr(base)
            }
            HirExpr::Index { base, index, .. } => {
                self.walk_expr(base);
                self.walk_expr(index);
            }
            HirExpr::AggregateCopy { src, .. } => self.walk_expr(src),
            HirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ty,
            } => {
                // The select's own type when it names a layout, else the
                // first arm's: both arms then have one type.
                let common = if self.variant_of(ty).is_some() {
                    ty.clone()
                } else {
                    self.type_of(then_expr)
                };
                self.coerce(&common, then_expr);
                self.coerce(&common, else_expr);
                self.walk_expr(cond);
                self.walk_expr(then_expr);
                self.walk_expr(else_expr);
            }
        }
    }
}
