//! Every name a [`HirFunction`] spells, visited in one place.

use fission_midend_core::ir::{HirExpr, HirFunction, HirLValue, HirStmt};

/// What a visited name stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameSite {
    /// A parameter or local: its declaration, a read, a write or `&name`.
    Variable,
    /// `&name` of a file-scope object.
    Global,
    /// A call's target: a function name, the name of a variable called
    /// through, or `((code *)expr)` with `expr` printed as text.
    CallTarget,
    /// A struct member.
    Field,
    /// A label or the target of a `goto`.
    Label,
}

/// Call `visit` on every name in `func`: parameters, locals, their
/// initializers and the body.
pub(crate) fn for_each_name_mut(
    func: &mut HirFunction,
    visit: &mut impl FnMut(NameSite, &mut String),
) {
    for binding in func.params.iter_mut().chain(func.locals.iter_mut()) {
        visit(NameSite::Variable, &mut binding.name);
        if let Some(initializer) = binding.initializer.as_mut() {
            visit_expr(initializer, visit);
        }
    }
    visit_stmts(&mut func.body, visit);
}

fn visit_stmts(stmts: &mut [HirStmt], visit: &mut impl FnMut(NameSite, &mut String)) {
    for stmt in stmts {
        visit_stmt(stmt, visit);
    }
}

fn visit_stmt(stmt: &mut HirStmt, visit: &mut impl FnMut(NameSite, &mut String)) {
    match stmt {
        HirStmt::Assign { lhs, rhs, .. } => {
            visit_lvalue(lhs, visit);
            visit_expr(rhs, visit);
        }
        HirStmt::Expr(expr, _) | HirStmt::Return(Some(expr), _) => visit_expr(expr, visit),
        HirStmt::VaStart {
            va_list,
            last_named_param,
        } => {
            visit_expr(va_list, visit);
            visit(NameSite::Variable, last_named_param);
        }
        HirStmt::Label(label) | HirStmt::Goto(label) => visit(NameSite::Label, label),
        HirStmt::Return(None, _) | HirStmt::Break | HirStmt::Continue => {}
        HirStmt::Block(body) => visit_stmts(body, visit),
        HirStmt::While { cond, body, .. } => {
            visit_expr(cond, visit);
            visit_stmts(body, visit);
        }
        HirStmt::DoWhile { body, cond, .. } => {
            visit_stmts(body, visit);
            visit_expr(cond, visit);
        }
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            visit_expr(cond, visit);
            visit_stmts(then_body, visit);
            visit_stmts(else_body, visit);
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                visit_stmt(init, visit);
            }
            if let Some(cond) = cond {
                visit_expr(cond, visit);
            }
            if let Some(update) = update {
                visit_stmt(update, visit);
            }
            visit_stmts(body, visit);
        }
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            visit_expr(expr, visit);
            for case in cases {
                visit_stmts(&mut case.body, visit);
            }
            visit_stmts(default, visit);
        }
    }
}

fn visit_lvalue(lvalue: &mut HirLValue, visit: &mut impl FnMut(NameSite, &mut String)) {
    match lvalue {
        HirLValue::Var(name) => visit(NameSite::Variable, name),
        HirLValue::Deref { ptr, .. } => visit_expr(ptr, visit),
        HirLValue::Index { base, index, .. } => {
            visit_expr(base, visit);
            visit_expr(index, visit);
        }
        HirLValue::FieldAccess {
            base, field_name, ..
        } => {
            visit_expr(base, visit);
            visit(NameSite::Field, field_name);
        }
    }
}

fn visit_expr(expr: &mut HirExpr, visit: &mut impl FnMut(NameSite, &mut String)) {
    match expr {
        HirExpr::Var(name) | HirExpr::AddressOfLocal(name) => visit(NameSite::Variable, name),
        HirExpr::AddressOfGlobal(name) => visit(NameSite::Global, name),
        HirExpr::Const(_, _) => {}
        HirExpr::Cast { expr, .. } | HirExpr::Unary { expr, .. } => visit_expr(expr, visit),
        HirExpr::Binary { lhs, rhs, .. } => {
            visit_expr(lhs, visit);
            visit_expr(rhs, visit);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            visit_expr(cond, visit);
            visit_expr(then_expr, visit);
            visit_expr(else_expr, visit);
        }
        HirExpr::Call { target, args, .. } => {
            visit(NameSite::CallTarget, target);
            for arg in args {
                visit_expr(arg, visit);
            }
        }
        HirExpr::Load { ptr, .. }
        | HirExpr::PtrOffset { base: ptr, .. }
        | HirExpr::AggregateCopy { src: ptr, .. } => visit_expr(ptr, visit),
        HirExpr::FieldAccess {
            base, field_name, ..
        } => {
            visit_expr(base, visit);
            visit(NameSite::Field, field_name);
        }
        HirExpr::Index { base, index, .. } => {
            visit_expr(base, visit);
            visit_expr(index, visit);
        }
    }
}
