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
        let mut changed = false;
        let mut index = None;
        process_statement_list(&mut func.body, context, &mut index, &mut changed);
        changed
    })
}

fn process_statement_list<'a>(
    stmts: &mut [PreHirStmt],
    context: &'a GlobalSymbolContext,
    index: &mut Option<SizedGlobalIndex<'a>>,
    changed: &mut bool,
) {
    for stmt in stmts {
        process_stmt(stmt, context, index, changed);
    }
}

fn process_stmt<'a>(
    stmt: &mut PreHirStmt,
    context: &'a GlobalSymbolContext,
    index: &mut Option<SizedGlobalIndex<'a>>,
    changed: &mut bool,
) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            process_lvalue(lhs, context, index, changed);
            process_expr(rhs, context, index, changed);
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            process_expr(expr, context, index, changed);
        }
        PreHirStmt::VaStart { va_list, .. } => {
            process_expr(va_list, context, index, changed);
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => {
            process_statement_list(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                context,
                index,
                changed,
            );
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            process_expr(cond, context, index, changed);
            process_statement_list(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                context,
                index,
                changed,
            );
            process_statement_list(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                context,
                index,
                changed,
            );
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            process_expr(expr, context, index, changed);
            for case in cases {
                process_statement_list(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    context,
                    index,
                    changed,
                );
            }
            process_statement_list(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                context,
                index,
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
                process_stmt(init, context, index, changed);
            }
            if let Some(cond) = cond {
                process_expr(cond, context, index, changed);
            }
            if let Some(update) = update {
                process_stmt(update, context, index, changed);
            }
            process_statement_list(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                context,
                index,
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

fn process_lvalue<'a>(
    lval: &mut PreHirLValue,
    context: &'a GlobalSymbolContext,
    index: &mut Option<SizedGlobalIndex<'a>>,
    changed: &mut bool,
) {
    match lval {
        PreHirLValue::Deref { ptr, .. } => {
            process_expr(ptr, context, index, changed);
        }
        PreHirLValue::Index {
            base,
            index: idx_expr,
            ..
        } => {
            process_expr(base, context, index, changed);
            process_expr(idx_expr, context, index, changed);
        }
        PreHirLValue::Var(_) => {}
        PreHirLValue::FieldAccess { base, .. } => {
            process_expr(base, context, index, changed);
        }
    }
}

fn process_expr<'a>(
    expr: &mut PreHirExpr,
    context: &'a GlobalSymbolContext,
    index: &mut Option<SizedGlobalIndex<'a>>,
    changed: &mut bool,
) {
    // Walk inner expressions first
    match expr {
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            process_expr(inner, context, index, changed);
        }
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            process_expr(lhs, context, index, changed);
            process_expr(rhs, context, index, changed);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                process_expr(arg, context, index, changed);
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            process_expr(cond, context, index, changed);
            process_expr(then_expr, context, index, changed);
            process_expr(else_expr, context, index, changed);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }

    // Rewrite constant pointers if applicable
    if let PreHirExpr::Const(val, _) = expr {
        let addr = *val as u64;
        if addr != 0 {
            if let Some((global_addr, global_name)) =
                find_global_symbol_indexed(addr, context, index)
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
}

struct SizedGlobalIndex<'a> {
    entries: Vec<(u64, u64, &'a str)>,
    min_start: u64,
    max_end: u64,
    max_size: u64,
}

impl<'a> SizedGlobalIndex<'a> {
    fn build(context: &'a GlobalSymbolContext) -> Self {
        let mut entries = Vec::new();
        let mut max_size = 0u64;
        let mut max_end = 0u64;
        for (&symbol_addr, &size) in &context.sizes {
            if symbol_addr == 0 || size == 0 {
                continue;
            }
            if let Some(name) = context.names.get(&symbol_addr) {
                let end = symbol_addr.saturating_add(size);
                max_size = max_size.max(size);
                max_end = max_end.max(end);
                entries.push((symbol_addr, end, name.as_str()));
            }
        }
        entries.sort_unstable_by_key(|&(start, _, _)| start);
        let min_start = entries.first().map_or(0, |&(start, _, _)| start);
        Self {
            entries,
            min_start,
            max_end,
            max_size,
        }
    }

    fn find_containing(&self, addr: u64) -> Option<(u64, &'a str)> {
        if self.entries.is_empty() || addr <= self.min_start || addr >= self.max_end {
            return None;
        }
        let end_pos = self.entries.partition_point(|&(start, _, _)| start < addr);
        for &(start, end, name) in self.entries[..end_pos].iter().rev() {
            if addr.saturating_sub(start) >= self.max_size {
                break;
            }
            if addr < end {
                return Some((start, name));
            }
        }
        None
    }
}

fn find_global_symbol_indexed<'a>(
    addr: u64,
    context: &'a GlobalSymbolContext,
    index: &mut Option<SizedGlobalIndex<'a>>,
) -> Option<(u64, String)> {
    if let Some(name) = context.names.get(&addr) {
        return Some((addr, name.clone()));
    }
    if context.sizes.is_empty() {
        return None;
    }
    let idx = index.get_or_insert_with(|| SizedGlobalIndex::build(context));
    idx.find_containing(addr)
        .map(|(start, name)| (start, name.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find_global_symbol_ref(addr: u64, context: &GlobalSymbolContext) -> Option<(u64, String)> {
        if let Some(name) = context.names.get(&addr) {
            return Some((addr, name.clone()));
        }
        let mut best_match: Option<(u64, String)> = None;
        for (&symbol_addr, name) in &context.names {
            if symbol_addr == 0 {
                continue;
            }
            let size = context.sizes.get(&symbol_addr).copied().unwrap_or(0);
            if size > 0 && addr > symbol_addr && addr < symbol_addr + size {
                match best_match {
                    None => best_match = Some((symbol_addr, name.clone())),
                    Some((best_addr, _)) if symbol_addr > best_addr => {
                        best_match = Some((symbol_addr, name.clone()));
                    }
                    _ => {}
                }
            }
        }
        best_match
    }

    #[test]
    fn sized_global_index_matches_linear_scan_including_nested_and_zero_cases() {
        let mut ctx = GlobalSymbolContext::default();
        ctx.names.insert(0x0, "null_sym".to_string());
        ctx.sizes.insert(0x0, 0x100);
        ctx.names.insert(0x1000, "outer".to_string());
        ctx.sizes.insert(0x1000, 0x200);
        ctx.names.insert(0x1080, "inner".to_string());
        ctx.sizes.insert(0x1080, 0x20);
        ctx.names.insert(0x2000, "zero_sized".to_string());
        ctx.sizes.insert(0x2000, 0);

        let mut index = None;
        for addr in [
            0x0, 0x50, 0x1000, 0x1004, 0x1080, 0x1090, 0x10a0, 0x11ff, 0x1200, 0x2000, 0x2004,
        ] {
            assert_eq!(
                find_global_symbol_indexed(addr, &ctx, &mut index),
                find_global_symbol_ref(addr, &ctx),
                "addr {addr:#x}"
            );
        }
    }
}
