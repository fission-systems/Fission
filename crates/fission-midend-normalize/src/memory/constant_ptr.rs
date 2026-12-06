use crate::pipeline::GLOBAL_SYMBOL_CONTEXT;
use crate::pipeline::GlobalSymbolContext;
use crate::prelude::*;

pub fn apply_constant_ptr_recovery_pass(func: &mut PreHirFunction) -> bool {
    GLOBAL_SYMBOL_CONTEXT.with(|ctx| {
        let borrow = ctx.borrow();
        let Some(context) = borrow.as_ref() else {
            return false;
        };
        if context.names.is_empty() {
            return false;
        }
        let mut lookup = SymbolLookup::new(context);
        let mut changed = false;
        process_statement_list(&mut func.body, &mut lookup, &mut changed);
        changed
    })
}

fn process_statement_list(
    stmts: &mut [PreHirStmt],
    lookup: &mut SymbolLookup<'_>,
    changed: &mut bool,
) {
    for stmt in stmts {
        process_stmt(stmt, lookup, changed);
    }
}

fn process_stmt(stmt: &mut PreHirStmt, lookup: &mut SymbolLookup<'_>, changed: &mut bool) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            process_lvalue(lhs, lookup, changed);
            process_expr(rhs, lookup, changed);
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            process_expr(expr, lookup, changed);
        }
        PreHirStmt::VaStart { va_list, .. } => {
            process_expr(va_list, lookup, changed);
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => {
            process_statement_list(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                lookup,
                changed,
            );
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            process_expr(cond, lookup, changed);
            process_statement_list(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                lookup,
                changed,
            );
            process_statement_list(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                lookup,
                changed,
            );
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            process_expr(expr, lookup, changed);
            for case in cases {
                process_statement_list(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    lookup,
                    changed,
                );
            }
            process_statement_list(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                lookup,
                changed,
            );
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                process_stmt(init, lookup, changed);
            }
            if let Some(cond) = cond {
                process_expr(cond, lookup, changed);
            }
            if let Some(update) = update {
                process_stmt(update, lookup, changed);
            }
            process_statement_list(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                lookup,
                changed,
            );
        }
        PreHirStmt::Return(None, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

fn process_lvalue(lval: &mut PreHirLValue, lookup: &mut SymbolLookup<'_>, changed: &mut bool) {
    match lval {
        PreHirLValue::Deref { ptr, .. } => {
            process_expr(ptr, lookup, changed);
        }
        PreHirLValue::Index { base, index, .. } => {
            process_expr(base, lookup, changed);
            process_expr(index, lookup, changed);
        }
        PreHirLValue::Var(_) => {}
        PreHirLValue::FieldAccess { base, .. } => {
            process_expr(base, lookup, changed);
        }
    }
}

fn process_expr(expr: &mut PreHirExpr, lookup: &mut SymbolLookup<'_>, changed: &mut bool) {
    // Walk inner expressions first
    match expr {
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            process_expr(inner, lookup, changed);
        }
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            process_expr(lhs, lookup, changed);
            process_expr(rhs, lookup, changed);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                process_expr(arg, lookup, changed);
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            process_expr(cond, lookup, changed);
            process_expr(then_expr, lookup, changed);
            process_expr(else_expr, lookup, changed);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }

    // Rewrite constant pointers if applicable
    if let PreHirExpr::Const(val, _) = expr {
        let addr = *val as u64;
        if addr != 0
            && let Some((global_addr, global_name)) = lookup.find_symbol(addr)
        {
            if addr == global_addr {
                *expr = PreHirExpr::AddressOfGlobal(global_name);
            } else {
                let offset = (addr - global_addr) as i64;
                *expr = PreHirExpr::PtrOffset {
                    base: Box::new(PreHirExpr::AddressOfGlobal(global_name)),
                    offset,
                };
            }
            *changed = true;
        }
    }
}

/// Borrowed lookup over [`GlobalSymbolContext`] that builds a sorted interval
/// index lazily on the first non-exact constant lookup, avoiding cloning the
/// global symbol table per function and replacing O(|globals|) linear fallback
/// scans per constant with an O(1) bounds reject + binary search.
struct SymbolLookup<'a> {
    context: &'a GlobalSymbolContext,
    ranges_built: bool,
    min_start: u64,
    max_end: u64,
    max_size: u64,
    /// `(start_addr, end_addr, name)` sorted ascending by `start_addr`.
    ranges: Vec<(u64, u64, &'a str)>,
}

impl<'a> SymbolLookup<'a> {
    fn new(context: &'a GlobalSymbolContext) -> Self {
        Self {
            context,
            ranges_built: false,
            min_start: u64::MAX,
            max_end: 0,
            max_size: 0,
            ranges: Vec::new(),
        }
    }

    fn ensure_ranges(&mut self) {
        if self.ranges_built {
            return;
        }
        self.ranges_built = true;
        if self.context.sizes.is_empty() {
            return;
        }
        self.ranges.reserve(self.context.sizes.len());
        for (&symbol_addr, &size) in &self.context.sizes {
            if symbol_addr == 0 || size == 0 {
                continue;
            }
            let Some(name) = self.context.names.get(&symbol_addr) else {
                continue;
            };
            let end = symbol_addr.saturating_add(size);
            self.min_start = self.min_start.min(symbol_addr);
            self.max_end = self.max_end.max(end);
            self.max_size = self.max_size.max(size);
            self.ranges.push((symbol_addr, end, name.as_str()));
        }
        self.ranges.sort_unstable_by_key(|&(start, _, _)| start);
    }

    fn find_symbol(&mut self, addr: u64) -> Option<(u64, String)> {
        if let Some(name) = self.context.names.get(&addr) {
            return Some((addr, name.clone()));
        }
        self.ensure_ranges();
        if self.ranges.is_empty() || addr <= self.min_start || addr >= self.max_end {
            return None;
        }
        let idx = self.ranges.partition_point(|&(start, _, _)| start < addr);
        for &(start, end, name) in self.ranges[..idx].iter().rev() {
            if addr - start >= self.max_size {
                break;
            }
            if addr < end {
                return Some((start, name.to_owned()));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{NormalizeContext, NormalizeContextGuard};
    use std::collections::HashMap;

    #[test]
    fn constant_ptr_recovers_exact_and_highest_interior_symbol() {
        let mut names = HashMap::new();
        names.insert(0x40_1000, "g_buf".to_owned());
        names.insert(0x40_1010, "g_inner".to_owned());
        names.insert(0x40_2000, "g_unsized".to_owned());

        let mut sizes = HashMap::new();
        sizes.insert(0x40_1000, 0x40);
        sizes.insert(0x40_1010, 0x20);
        sizes.insert(0x40_2000, 0);

        let ctx = NormalizeContext::new(
            GlobalSymbolContext {
                names,
                sizes,
                storage_names: Default::default(),
                string_literal_alternates: Default::default(),
            },
            std::iter::empty(),
        );
        let _guard = NormalizeContextGuard::install(&ctx);

        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let mut func = PreHirFunction {
            name: "f".to_owned(),
            body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".to_owned()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Const(0x40_1018, u64_ty.clone())),
                    rhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Const(0x40_2000, u64_ty.clone())),
                        rhs: Box::new(PreHirExpr::Const(42, u64_ty.clone())),
                        ty: u64_ty.clone(),
                    }),
                    ty: u64_ty,
                },
            }],
            ..Default::default()
        };

        assert!(apply_constant_ptr_recovery_pass(&mut func));
        let PreHirStmt::Assign {
            rhs: PreHirExpr::Binary { lhs, rhs, .. },
            ..
        } = &func.body[0]
        else {
            panic!("expected binary assign");
        };
        assert_eq!(
            lhs.as_ref(),
            &PreHirExpr::PtrOffset {
                base: Box::new(PreHirExpr::AddressOfGlobal("g_inner".to_owned())),
                offset: 8,
            }
        );
        let PreHirExpr::Binary {
            lhs: inner_lhs,
            rhs: inner_rhs,
            ..
        } = rhs.as_ref()
        else {
            panic!("expected inner binary");
        };
        assert_eq!(
            inner_lhs.as_ref(),
            &PreHirExpr::AddressOfGlobal("g_unsized".to_owned())
        );
        assert!(matches!(inner_rhs.as_ref(), PreHirExpr::Const(42, _)));
    }
}
