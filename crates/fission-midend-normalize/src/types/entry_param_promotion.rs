//! Promote entry-block spills `tmp = <abi param reg>` to canonical `param_k` names.
//!
//! Uses the same provider-backed ABI carrier assignment as preview building.
//! Conservatively only renames when the RHS is a plain (or cast-wrapped) hardware register
//! for a parameter slot and the assignment appears in the leading linear prefix of the body.

use crate::HashSet;
use crate::analysis::defuse::DefUseMap;
use fission_midend_core::ir::{NirBindingOrigin, NirType};
use fission_midend_core::{AbiState, CallingConvention};
use fission_midend_prehir::util::rename_vars_in_function_refs;
use fission_midend_prehir::{PreHirBinding, PreHirExpr, PreHirFunction, PreHirLValue, PreHirStmt};
use std::collections::BTreeSet;

use fission_midend_core::wave_stats::add_entry_param_promotions;

fn abi_pointer_size(is_64bit: bool, abi: CallingConvention) -> u32 {
    if is_64bit
        || matches!(
            abi,
            CallingConvention::LoongArch64
                | CallingConvention::Mips64
                | CallingConvention::PowerPc64
                | CallingConvention::RiscV64
        )
    {
        8
    } else {
        4
    }
}

fn abi_is_32bit_register_set(abi: CallingConvention) -> bool {
    matches!(
        abi,
        CallingConvention::Arm32
            | CallingConvention::LoongArch32
            | CallingConvention::Mips32
            | CallingConvention::PowerPc32
            | CallingConvention::RiscV32
    )
}

fn param_slot_for_hw_register(reg: &str, abi: CallingConvention, is_64bit: bool) -> Option<usize> {
    AbiState::new(abi, is_64bit, abi_pointer_size(is_64bit, abi), 0).param_slot_for_name(reg)
}

fn peel_var_name<'a>(expr: &'a PreHirExpr) -> Option<&'a str> {
    match expr {
        PreHirExpr::Var(s) => Some(s.as_str()),
        PreHirExpr::Cast { expr, .. } => peel_var_name(expr),
        _ => None,
    }
}

fn collect_entry_linear_prefix<'a>(stmts: &'a [PreHirStmt], out: &mut Vec<&'a PreHirStmt>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Label(_) => continue,
            PreHirStmt::Block(inner) if out.is_empty() => {
                collect_entry_linear_prefix(inner, out);
                return;
            }
            PreHirStmt::Assign { .. } => out.push(stmt),
            _ => break,
        }
    }
}

fn stmt_contains_rhs_var(stmt: &PreHirStmt, target: &str) -> bool {
    match stmt {
        PreHirStmt::Assign { rhs, .. }
        | PreHirStmt::Expr(rhs, _)
        | PreHirStmt::Return(Some(rhs), _) => expr_contains_var(rhs, target),
        PreHirStmt::VaStart { va_list, .. } => expr_contains_var(va_list, target),
        PreHirStmt::Block(stmts)
        | PreHirStmt::While { body: stmts, .. }
        | PreHirStmt::DoWhile { body: stmts, .. }
        | PreHirStmt::For { body: stmts, .. } => {
            stmts.iter().any(|stmt| stmt_contains_rhs_var(stmt, target))
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_contains_var(cond, target)
                || then_body
                    .iter()
                    .any(|stmt| stmt_contains_rhs_var(stmt, target))
                || else_body
                    .iter()
                    .any(|stmt| stmt_contains_rhs_var(stmt, target))
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            expr_contains_var(expr, target)
                || cases.iter().any(|case| {
                    case.body
                        .iter()
                        .any(|stmt| stmt_contains_rhs_var(stmt, target))
                })
                || default
                    .iter()
                    .any(|stmt| stmt_contains_rhs_var(stmt, target))
        }
        PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Return(None, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => false,
    }
}

/// True if every appearance of `target` as a read anywhere in `stmts` is a
/// bare, direct store of the whole register straight to memory (`*ptr =
/// target;`, with `target` as nothing more than the stored value), and it's
/// never read in any other form. That's the ARM32 `push {rN, lr}` prologue
/// idiom -- an alignment-padding register spilled once and never read back,
/// as itself or through the memory it was spilled to -- which shouldn't
/// count as evidence of a genuine incoming argument the way a real
/// parameter (later read back from its home slot, or used directly) would.
///
/// The read-back half of that is what separates the two, and it is a
/// question about the *slot*, not the register: at `-O0` an argument
/// register is spilled to its home slot in the prologue and every later use
/// reads the slot, so the register itself appears exactly once, as a store
/// value. `usart_set_databits(int, int)` arrives that way --
///
/// ```text
/// *sp = r1;        // spilled
/// uVar5 = *sp;     // and read straight back
/// ```
///
/// -- and testing only the register said "padding", losing the second of two
/// parameters and, with it, every match the metric's argument pass could
/// have made for it.
fn only_used_as_bare_store_value(stmts: &[PreHirStmt], target: &str) -> bool {
    let mut found_other_use = false;
    let mut found_store_use = false;
    walk_rhs_var_uses(stmts, target, &mut found_other_use, &mut found_store_use);
    if !found_store_use || found_other_use {
        return false;
    }
    let mut spilled_to = Vec::new();
    collect_spill_addresses(stmts, target, &mut spilled_to);
    !spilled_to
        .iter()
        .any(|addr| stmts_read_through_address(stmts, addr))
}

/// True when every bare store of `target` writes through a *parameter*
/// pointer rather than the frame.
///
/// `only_used_as_bare_store_value` exists for the ARM32 `push {rN, lr}`
/// padding idiom, where the register is spilled to its home slot and never
/// read back. That idiom is about the *frame*: `void store(double *out,
/// double v) { *out = v; }` has the same one-store-no-read shape, but the
/// address is the incoming out-pointer, so the store is the whole point of
/// the function and its value register is a genuine argument.
fn stored_through_param_pointer(func: &PreHirFunction, target: &str) -> bool {
    let mut spilled_to = Vec::new();
    collect_spill_addresses(&func.body, target, &mut spilled_to);
    if spilled_to.is_empty() {
        return false;
    }
    let abi = abi_state_for_func(func);
    spilled_to.iter().all(|addr| {
        let mut saw_var = false;
        let ok = expr_all_vars_are_params(addr, &mut saw_var, &abi, func);
        saw_var && ok
    })
}

fn expr_all_vars_are_params(
    expr: &PreHirExpr,
    saw_var: &mut bool,
    abi: &AbiState,
    func: &PreHirFunction,
) -> bool {
    match expr {
        PreHirExpr::Var(name) | PreHirExpr::AddressOfLocal(name) => {
            *saw_var = true;
            abi.param_slot_for_name(name).is_some()
                || abi.float_param_slot_for_name(name).is_some()
                || func.params.iter().any(|p| &p.name == name)
                || name.starts_with("param_")
        }
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            expr_all_vars_are_params(inner, saw_var, abi, func)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            expr_all_vars_are_params(lhs, saw_var, abi, func)
                && expr_all_vars_are_params(rhs, saw_var, abi, func)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_all_vars_are_params(cond, saw_var, abi, func)
                && expr_all_vars_are_params(then_expr, saw_var, abi, func)
                && expr_all_vars_are_params(else_expr, saw_var, abi, func)
        }
        PreHirExpr::Call { args, .. } => args
            .iter()
            .all(|arg| expr_all_vars_are_params(arg, saw_var, abi, func)),
        PreHirExpr::Index { base, index, .. } => {
            expr_all_vars_are_params(base, saw_var, abi, func)
                && expr_all_vars_are_params(index, saw_var, abi, func)
        }
        PreHirExpr::Const(_, _) | PreHirExpr::AddressOfGlobal(_) => true,
    }
}

/// Addresses `target` was stored to as a bare value (`*addr = target;`).
fn collect_spill_addresses<'a>(
    stmts: &'a [PreHirStmt],
    target: &str,
    out: &mut Vec<&'a PreHirExpr>,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Deref { ptr, .. },
                rhs: PreHirExpr::Var(name),
                ..
            } if name == target => out.push(ptr.as_ref()),
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => collect_spill_addresses(body, target, out),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_spill_addresses(then_body, target, out);
                collect_spill_addresses(else_body, target, out);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_spill_addresses(&case.body, target, out);
                }
                collect_spill_addresses(default, target, out);
            }
            _ => {}
        }
    }
}

/// Whether anything loads through `addr`.
///
/// Matched structurally, so an address reached by a different spelling is
/// not recognized. That errs toward leaving the register unpromoted, which
/// is the behaviour this predicate had for every register before.
fn stmts_read_through_address(stmts: &[PreHirStmt], addr: &PreHirExpr) -> bool {
    fn in_expr(expr: &PreHirExpr, addr: &PreHirExpr) -> bool {
        match expr {
            PreHirExpr::Load { ptr, .. } if ptr.as_ref() == addr => true,
            PreHirExpr::Load { ptr, .. } => in_expr(ptr, addr),
            PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => in_expr(expr, addr),
            PreHirExpr::Binary { lhs, rhs, .. } => in_expr(lhs, addr) || in_expr(rhs, addr),
            PreHirExpr::Index { base, index, .. } => in_expr(base, addr) || in_expr(index, addr),
            PreHirExpr::PtrOffset { base, .. } => in_expr(base, addr),
            PreHirExpr::FieldAccess { base, .. } => in_expr(base, addr),
            PreHirExpr::Call { args, .. } => args.iter().any(|a| in_expr(a, addr)),
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => in_expr(cond, addr) || in_expr(then_expr, addr) || in_expr(else_expr, addr),
            _ => false,
        }
    }
    fn in_stmts(stmts: &[PreHirStmt], addr: &PreHirExpr) -> bool {
        stmts.iter().any(|stmt| match stmt {
            PreHirStmt::Assign { rhs, .. } => in_expr(rhs, addr),
            PreHirStmt::Expr(e, _) | PreHirStmt::Return(Some(e), _) => in_expr(e, addr),
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => in_stmts(body, addr),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => in_expr(cond, addr) || in_stmts(then_body, addr) || in_stmts(else_body, addr),
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                in_expr(expr, addr)
                    || cases.iter().any(|c| in_stmts(&c.body, addr))
                    || in_stmts(default, addr)
            }
            _ => false,
        })
    }
    in_stmts(stmts, addr)
}

fn walk_rhs_var_uses(
    stmts: &[PreHirStmt],
    target: &str,
    found_other: &mut bool,
    found_store: &mut bool,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                if lvalue_address_contains_var(lhs, target) {
                    *found_other = true;
                }
                if matches!(lhs, PreHirLValue::Deref { .. })
                    && matches!(rhs, PreHirExpr::Var(name) if name == target)
                {
                    *found_store = true;
                } else if expr_contains_var(rhs, target) {
                    *found_other = true;
                }
            }
            PreHirStmt::Expr(e, _) | PreHirStmt::Return(Some(e), _) => {
                if expr_contains_var(e, target) {
                    *found_other = true;
                }
            }
            PreHirStmt::VaStart { va_list, .. } => {
                if expr_contains_var(va_list, target) {
                    *found_other = true;
                }
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                walk_rhs_var_uses(body, target, found_other, found_store);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                if expr_contains_var(cond, target) {
                    *found_other = true;
                }
                walk_rhs_var_uses(then_body, target, found_other, found_store);
                walk_rhs_var_uses(else_body, target, found_other, found_store);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                if expr_contains_var(expr, target) {
                    *found_other = true;
                }
                for case in cases {
                    walk_rhs_var_uses(&case.body, target, found_other, found_store);
                }
                walk_rhs_var_uses(default, target, found_other, found_store);
            }
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(None, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

fn lvalue_address_contains_var(lvalue: &PreHirLValue, target: &str) -> bool {
    match lvalue {
        PreHirLValue::Var(_) => false,
        PreHirLValue::Deref { ptr, .. } => expr_contains_var(ptr, target),
        PreHirLValue::Index { base, index, .. } => {
            expr_contains_var(base, target) || expr_contains_var(index, target)
        }
        PreHirLValue::FieldAccess { base, .. } => expr_contains_var(base, target),
    }
}

fn lvalue_contains_call(lvalue: &PreHirLValue) -> bool {
    match lvalue {
        PreHirLValue::Var(_) => false,
        PreHirLValue::Deref { ptr, .. } => expr_contains_call(ptr),
        PreHirLValue::Index { base, index, .. } => {
            expr_contains_call(base) || expr_contains_call(index)
        }
        PreHirLValue::FieldAccess { base, .. } => expr_contains_call(base),
    }
}

fn expr_contains_call(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Call { .. } => true,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. } => expr_contains_call(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => expr_contains_call(lhs) || expr_contains_call(rhs),
        PreHirExpr::Index { base, index, .. } => {
            expr_contains_call(base) || expr_contains_call(index)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_contains_call(cond)
                || expr_contains_call(then_expr)
                || expr_contains_call(else_expr)
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
    }
}

fn expr_contains_var(expr: &PreHirExpr, target: &str) -> bool {
    match expr {
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfGlobal(name)
        | PreHirExpr::AddressOfLocal(name) => name == target,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => expr_contains_var(expr, target),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            expr_contains_var(lhs, target) || expr_contains_var(rhs, target)
        }
        PreHirExpr::Call { args, .. } => args.iter().any(|arg| expr_contains_var(arg, target)),
        PreHirExpr::PtrOffset { base, .. } => expr_contains_var(base, target),
        PreHirExpr::Index { base, index, .. } => {
            expr_contains_var(base, target) || expr_contains_var(index, target)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_contains_var(cond, target)
                || expr_contains_var(then_expr, target)
                || expr_contains_var(else_expr, target)
        }
        PreHirExpr::Const(_, _) => false,
    }
}

fn stmt_assigns_var(stmt: &PreHirStmt, target: &str) -> bool {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            ..
        } => name == target,
        PreHirStmt::Block(stmts)
        | PreHirStmt::While { body: stmts, .. }
        | PreHirStmt::DoWhile { body: stmts, .. }
        | PreHirStmt::For { body: stmts, .. } => {
            stmts.iter().any(|stmt| stmt_assigns_var(stmt, target))
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            then_body.iter().any(|stmt| stmt_assigns_var(stmt, target))
                || else_body.iter().any(|stmt| stmt_assigns_var(stmt, target))
        }
        PreHirStmt::Switch { cases, default, .. } => {
            cases
                .iter()
                .any(|case| case.body.iter().any(|stmt| stmt_assigns_var(stmt, target)))
                || default.iter().any(|stmt| stmt_assigns_var(stmt, target))
        }
        _ => false,
    }
}

fn detect_variadic_register_save(func: &PreHirFunction) -> bool {
    fn stmt_has_variadic_shape(stmt: &PreHirStmt) -> bool {
        match stmt {
            PreHirStmt::Assign {
                rhs: PreHirExpr::Call { args, .. },
                ..
            }
            | PreHirStmt::Expr(PreHirExpr::Call { args, .. }, _) => args.len() > 4,
            PreHirStmt::VaStart { .. } => true,
            PreHirStmt::Block(stmts)
            | PreHirStmt::While { body: stmts, .. }
            | PreHirStmt::DoWhile { body: stmts, .. }
            | PreHirStmt::For { body: stmts, .. } => stmts.iter().any(stmt_has_variadic_shape),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                then_body.iter().any(stmt_has_variadic_shape)
                    || else_body.iter().any(stmt_has_variadic_shape)
            }
            PreHirStmt::Switch { cases, default, .. } => {
                cases
                    .iter()
                    .any(|case| case.body.iter().any(stmt_has_variadic_shape))
                    || default.iter().any(stmt_has_variadic_shape)
            }
            _ => stmt_contains_rhs_var(stmt, "r8") || stmt_contains_rhs_var(stmt, "r9"),
        }
    }

    func.body.iter().any(stmt_has_variadic_shape)
}

fn param_ty_for_abi(func: &PreHirFunction) -> NirType {
    NirType::Int {
        bits: abi_pointer_size(func.is_64bit, func.calling_convention) * 8,
        signed: true,
    }
}

fn promote_existing_param_name_reads(func: &mut PreHirFunction) -> usize {
    let mut promotions = 0usize;
    let named_param_limit = func
        .variadic_fixed_arity
        .unwrap_or(func.int_param_offsets.len())
        .min(func.int_param_offsets.len());
    for slot in 0..named_param_limit {
        let param_name = format!("param_{}", slot + 1);
        if !func
            .body
            .iter()
            .any(|stmt| stmt_contains_rhs_var(stmt, &param_name))
        {
            continue;
        }
        let had_param = func.params.iter().any(|p| p.name == param_name);
        let had_local = func.locals.iter().any(|b| b.name == param_name);
        ensure_param_binding(func, slot, param_ty_for_abi(func));
        remove_local_binding(func, &param_name);
        if !had_param || had_local {
            promotions += 1;
        }
    }
    promotions
}

fn promote_direct_param_register_reads(func: &mut PreHirFunction) -> usize {
    let abi = func.calling_convention;
    let variadic_evidence =
        abi == CallingConvention::WindowsX64 && detect_variadic_register_save(func);
    let max_fixed_slot = if let Some(fixed_arity) = func.variadic_fixed_arity {
        fixed_arity.min(func.int_param_offsets.len())
    } else if variadic_evidence {
        2
    } else {
        func.int_param_offsets.len()
    };
    let mut renames = Vec::new();
    let mut promotions = 0usize;
    // Collected at the first slot and read at every later one: the loop adds
    // formals, and no register name of a slot depends on a binding.
    let mut registers: Option<ParamRegistersInBody> = None;
    for slot in 0..max_fixed_slot {
        let hw_names = registers
            .get_or_insert_with(|| ParamRegistersInBody::of(func))
            .names_for_slot(slot);
        debug_assert_eq!(
            hw_names,
            hardware_names_for_slot(func, slot),
            "the registers collected at the first slot are not the body's at slot {slot}"
        );
        if hw_names.is_empty() {
            continue;
        }
        let param_name = format!("param_{}", slot + 1);
        let mut promoted = false;
        for hw in hw_names {
            if func.body.iter().any(|stmt| stmt_assigns_var(stmt, &hw)) {
                continue;
            }
            if !func
                .body
                .iter()
                .any(|stmt| stmt_contains_rhs_var(stmt, &hw))
            {
                continue;
            }
            if only_used_as_bare_store_value(&func.body, &hw)
                && !stored_through_param_pointer(func, &hw)
            {
                continue;
            }
            let abi = abi_state_for_func(func);
            let ty = match abi.float_param_bits_for_name(&hw) {
                Some(bits @ (32 | 64)) if abi.float_param_slot_for_name(&hw).is_some() => {
                    NirType::Float { bits }
                }
                _ => param_ty_for_abi(func),
            };
            ensure_param_binding(func, slot, ty);
            renames.push((hw, param_name.clone()));
            promoted = true;
        }
        if promoted {
            promotions += 1;
        }
    }
    if !renames.is_empty() {
        rename_vars_in_function_refs(func, &renames);
    }
    promotions += promote_independent_float_param_registers(func);
    promotions
}

fn next_formal_param_slot(func: &PreHirFunction) -> usize {
    func.params
        .iter()
        .filter_map(|binding| match binding.origin {
            Some(NirBindingOrigin::ParamIndex(index)) => Some(index),
            _ => binding
                .name
                .strip_prefix("param_")
                .and_then(|suffix| suffix.parse::<usize>().ok())
                .map(|index| index.saturating_sub(1)),
        })
        .max()
        .map_or(0, |slot| slot.saturating_add(1))
        .max(func.params.len())
}

fn expr_is_simple_var_use(expr: &PreHirExpr, target: &str) -> bool {
    match expr {
        PreHirExpr::Var(_) | PreHirExpr::Const(_, _) => true,
        PreHirExpr::Cast { expr, .. } => expr_is_simple_var_use(expr, target),
        PreHirExpr::Call { args, .. } => args.iter().all(|arg| expr_is_simple_var_use(arg, target)),
        PreHirExpr::AddressOfGlobal(name) | PreHirExpr::AddressOfLocal(name) => name != target,
        _ => !expr_contains_var(expr, target),
    }
}

fn stmt_has_complex_var_use(stmt: &PreHirStmt, target: &str) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            lvalue_address_contains_var(lhs, target) || !expr_is_simple_var_use(rhs, target)
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            !expr_is_simple_var_use(expr, target)
        }
        PreHirStmt::VaStart { va_list, .. } => !expr_is_simple_var_use(va_list, target),
        PreHirStmt::Block(body) => body
            .iter()
            .any(|stmt| stmt_has_complex_var_use(stmt, target)),
        PreHirStmt::While { cond, body, .. } => {
            !expr_is_simple_var_use(cond, target)
                || body
                    .iter()
                    .any(|stmt| stmt_has_complex_var_use(stmt, target))
        }
        PreHirStmt::DoWhile { body, cond, .. } => {
            body.iter()
                .any(|stmt| stmt_has_complex_var_use(stmt, target))
                || !expr_is_simple_var_use(cond, target)
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref()
                .is_some_and(|stmt| stmt_has_complex_var_use(stmt, target))
                || cond
                    .as_ref()
                    .is_some_and(|cond| !expr_is_simple_var_use(cond, target))
                || update
                    .as_deref()
                    .is_some_and(|stmt| stmt_has_complex_var_use(stmt, target))
                || body
                    .iter()
                    .any(|stmt| stmt_has_complex_var_use(stmt, target))
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            !expr_is_simple_var_use(cond, target)
                || then_body
                    .iter()
                    .any(|stmt| stmt_has_complex_var_use(stmt, target))
                || else_body
                    .iter()
                    .any(|stmt| stmt_has_complex_var_use(stmt, target))
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            !expr_is_simple_var_use(expr, target)
                || cases.iter().any(|case| {
                    case.body
                        .iter()
                        .any(|stmt| stmt_has_complex_var_use(stmt, target))
                })
                || default
                    .iter()
                    .any(|stmt| stmt_has_complex_var_use(stmt, target))
        }
        PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Return(None, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => false,
    }
}

struct IndependentFloatParamGroup {
    end: u64,
    bits: u32,
    /// Smallest bank position of any member; orders the formals.
    bank_index: usize,
    /// Every aliased register read, with its own scalar width.
    names: BTreeSet<(String, u32)>,
}

/// Promote entry reads of scalar float registers in an independent-bank ABI.
///
/// The integer and float register banks advance independently (SysV AMD64,
/// AAPCS64, ARM hard-float), so a float carrier's bank index is not a shared C
/// parameter position. Order the used carrier groups by register-space offset
/// and append them after any already-recovered formals. Overlapping scalar
/// aliases of one register (for example ARM `s0`/`d0` or AArch64 `s0`/`d0`)
/// collapse into one group.
///
/// Groups are found by byte-range overlap, but formals are ordered by each
/// group's bank position: a big-endian register file lays the bank out at
/// decreasing addresses, so ascending offset would reverse the arguments.
///
/// Aliases share bytes, not values: `s0` is the low 32 bits of `d0`, not the
/// double converted to float. The formal takes the group's widest width and
/// only reads of that width are renamed to it; a narrower alias read stays a
/// register read rather than being rewritten to a value of the wrong type.
fn promote_independent_float_param_registers(func: &mut PreHirFunction) -> usize {
    if func.float_param_offsets.is_empty() || func.float_shares_int_slots {
        return 0;
    }
    let abi = abi_state_for_func(func);
    let mut body_vars = HashSet::default();
    for stmt in &func.body {
        collect_var_names_in_stmt(stmt, &mut body_vars);
    }
    let mut carriers = Vec::new();
    for name in body_vars {
        if name.starts_with("param_") || func.params.iter().any(|param| param.name == name) {
            continue;
        }
        let Some(carrier) = abi.independent_float_param_carrier_for_name(name) else {
            continue;
        };
        if !matches!(carrier.bits, 32 | 64) {
            continue;
        }
        if func.body.iter().any(|stmt| stmt_assigns_var(stmt, name)) {
            continue;
        }
        let Some(local) = func.locals.iter().find(|binding| binding.name == name) else {
            continue;
        };
        let scalar_width_matches = match local.ty {
            NirType::Float { bits } => bits == carrier.bits,
            NirType::Int { bits, .. } => {
                bits == carrier.bits
                    && !func
                        .body
                        .iter()
                        .any(|stmt| stmt_has_complex_var_use(stmt, name))
            }
            _ => false,
        };
        if !scalar_width_matches {
            continue;
        }
        carriers.push((
            carrier.offset,
            carrier.bits,
            carrier.bank_index,
            name.to_string(),
        ));
    }
    if carriers.is_empty() {
        return 0;
    }
    carriers.sort_by(|lhs, rhs| {
        lhs.0
            .cmp(&rhs.0)
            .then_with(|| rhs.1.cmp(&lhs.1))
            .then_with(|| lhs.3.cmp(&rhs.3))
    });
    let mut groups: Vec<IndependentFloatParamGroup> = Vec::new();
    for (offset, bits, bank_index, name) in carriers {
        let Some(end) = offset.checked_add(u64::from(bits / 8)) else {
            continue;
        };
        if let Some(last) = groups.last_mut()
            && offset < last.end
        {
            last.end = last.end.max(end);
            last.bits = last.bits.max(bits);
            last.bank_index = last.bank_index.min(bank_index);
            last.names.insert((name, bits));
            continue;
        }
        let mut names = BTreeSet::new();
        names.insert((name, bits));
        groups.push(IndependentFloatParamGroup {
            end,
            bits,
            bank_index,
            names,
        });
    }
    groups.sort_by_key(|group| group.bank_index);

    let mut slot = next_formal_param_slot(func);
    let mut renames = Vec::new();
    let mut promotions = 0usize;
    for group in groups {
        if func
            .variadic_fixed_arity
            .is_some_and(|fixed_arity| slot >= fixed_arity)
        {
            break;
        }
        let param_name = format!("param_{}", slot + 1);
        ensure_param_binding(func, slot, NirType::Float { bits: group.bits });
        for (name, bits) in group.names {
            if bits != group.bits {
                continue;
            }
            remove_local_binding(func, &name);
            renames.push((name, param_name.clone()));
        }
        promotions += 1;
        slot += 1;
    }
    if !renames.is_empty() {
        rename_vars_in_function_refs(func, &renames);
    }
    promotions
}

fn sort_params_by_index(params: &mut [fission_midend_prehir::PreHirBinding]) {
    params.sort_by_key(|b| {
        b.name
            .strip_prefix("param_")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(999)
    });
}

fn ensure_param_binding(func: &mut PreHirFunction, slot: usize, ty: NirType) {
    let name = format!("param_{}", slot + 1);
    if let Some(p) = func.params.iter_mut().find(|p| p.name == name) {
        if matches!(p.ty, NirType::Unknown) && !matches!(ty, NirType::Unknown) {
            p.ty = ty;
        }
        return;
    }
    func.params.push(PreHirBinding {
        name,
        ty,
        surface_type_name: None,
        origin: Some(NirBindingOrigin::ParamIndex(slot)),
        initializer: None,
    });
    sort_params_by_index(&mut func.params);
}

fn remove_local_binding(func: &mut PreHirFunction, name: &str) {
    if let Some(pos) = func.locals.iter().position(|b| b.name == name) {
        func.locals.remove(pos);
    }
}

fn trim_unused_variadic_tail_params(func: &mut PreHirFunction) -> bool {
    if func.calling_convention != CallingConvention::WindowsX64
        || !detect_variadic_register_save(func)
        || func.params.len() <= 2
    {
        return false;
    }

    let removable = func.params.iter().skip(2).all(|param| {
        !func
            .body
            .iter()
            .any(|stmt| stmt_contains_rhs_var(stmt, &param.name))
    });
    if !removable {
        return false;
    }
    func.params.truncate(2);
    true
}

fn abi_state_for_func(func: &PreHirFunction) -> AbiState {
    AbiState::new_with_cspec(
        func.calling_convention,
        func.is_64bit,
        abi_pointer_size(func.is_64bit, func.calling_convention),
        0,
        Some(func.int_param_offsets.clone()),
        None,
        None,
    )
    .with_float_params(
        Some(func.float_param_offsets.clone()),
        func.float_shares_int_slots,
    )
    .with_float_param_regs(
        (!func.float_param_regs.is_empty()).then(|| func.float_param_regs.clone()),
    )
}

fn hw_name_for_slot(func: &PreHirFunction, slot: usize) -> Option<String> {
    abi_state_for_func(func).param_hw_name(slot)
}

/// The parameter registers a function's body reads, with the slots the ABI
/// gives each.
///
/// Which names a slot has follows from the body and from the ABI fields of
/// the function, and from no binding, so one walk of the body answers for
/// every slot while the promotion adds its formals.
struct ParamRegistersInBody {
    abi: AbiState,
    /// Each register name read, with its integer slot and its float slot.
    read: Vec<(String, Option<usize>, Option<usize>)>,
}

impl ParamRegistersInBody {
    fn of(func: &PreHirFunction) -> Self {
        #[cfg(test)]
        REGISTER_NAME_WALKS.set(REGISTER_NAME_WALKS.get() + 1);
        let abi = abi_state_for_func(func);
        let mut body_vars = HashSet::default();
        for stmt in &func.body {
            collect_var_names_in_stmt(stmt, &mut body_vars);
        }
        let read = body_vars
            .into_iter()
            .filter_map(|name| {
                let slot = abi.param_slot_for_name(name);
                let float_slot = abi.float_param_slot_for_name(name);
                (slot.is_some() || float_slot.is_some())
                    .then(|| (name.to_owned(), slot, float_slot))
            })
            .collect();
        Self { abi, read }
    }

    /// The hardware names of `slot` in name order: the ABI's own, and every
    /// spelling of them the body reads.
    fn names_for_slot(&self, slot: usize) -> Vec<String> {
        let mut names = BTreeSet::new();
        if let Some(hw) = self.abi.param_hw_name(slot) {
            names.insert(hw);
        }
        names.extend(self.abi.float_param_hw_names(slot));
        for (name, int_slot, float_slot) in &self.read {
            if *int_slot == Some(slot) || *float_slot == Some(slot) {
                names.insert(name.clone());
            }
        }
        names.into_iter().collect()
    }
}

#[cfg(test)]
thread_local! {
    /// How often this thread walked a body for its parameter registers.
    static REGISTER_NAME_WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The reference for [`ParamRegistersInBody::names_for_slot`]: the names of
/// one slot from a walk of the body of its own.
fn hardware_names_for_slot(func: &PreHirFunction, slot: usize) -> Vec<String> {
    let abi = abi_state_for_func(func);
    let mut names = BTreeSet::new();
    if let Some(hw) = abi.param_hw_name(slot) {
        names.insert(hw);
    }
    names.extend(abi.float_param_hw_names(slot));
    let mut body_vars = HashSet::default();
    for stmt in &func.body {
        collect_var_names_in_stmt(stmt, &mut body_vars);
    }
    for name in body_vars {
        if abi.param_slot_for_name(name) == Some(slot)
            || abi.float_param_slot_for_name(name) == Some(slot)
        {
            names.insert(name.to_string());
        }
    }
    names.into_iter().collect()
}

fn collect_var_names_in_stmt<'a>(stmt: &'a PreHirStmt, vars: &mut HashSet<&'a str>) {
    match stmt {
        PreHirStmt::Assign { rhs, .. } => collect_var_names_in_expr(rhs, vars),
        PreHirStmt::Return(Some(expr), _) => collect_var_names_in_expr(expr, vars),
        PreHirStmt::Expr(expr, _) => collect_var_names_in_expr(expr, vars),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            collect_var_names_in_expr(cond, vars);
            for s in then_body.iter() {
                collect_var_names_in_stmt(s, vars);
            }
            for s in else_body.iter() {
                collect_var_names_in_stmt(s, vars);
            }
        }
        PreHirStmt::Block(stmts) => {
            for s in stmts.iter() {
                collect_var_names_in_stmt(s, vars);
            }
        }
        _ => {}
    }
}

fn collect_var_names_in_expr<'a>(expr: &'a PreHirExpr, vars: &mut HashSet<&'a str>) {
    match expr {
        PreHirExpr::Var(name) | PreHirExpr::AddressOfLocal(name) => {
            vars.insert(name.as_str());
        }
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => collect_var_names_in_expr(inner, vars),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_var_names_in_expr(lhs, vars);
            collect_var_names_in_expr(rhs, vars);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_var_names_in_expr(cond, vars);
            collect_var_names_in_expr(then_expr, vars);
            collect_var_names_in_expr(else_expr, vars);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_var_names_in_expr(arg, vars);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_var_names_in_expr(base, vars);
            collect_var_names_in_expr(index, vars);
        }
        PreHirExpr::Const(_, _) | PreHirExpr::AddressOfGlobal(_) => {}
    }
}

/// Remove `param_k = <hw>` copies where `<hw>` is the incoming register for slot `k`.
fn remove_redundant_param_hw_copies(
    body: &mut Vec<PreHirStmt>,
    abi: CallingConvention,
    is_64bit: bool,
) {
    body.retain_mut(|stmt| match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(lhs_name),
            rhs,
            ..
        } => {
            if let Some(slot) = lhs_name
                .strip_prefix("param_")
                .and_then(|s| s.parse::<usize>().ok())
                .map(|n| n.saturating_sub(1))
            {
                if let Some(hw) = peel_var_name(rhs)
                    && param_slot_for_hw_register(hw, abi, is_64bit) == Some(slot)
                {
                    return false;
                }
            }
            true
        }
        PreHirStmt::Block(stmts) => {
            remove_redundant_param_hw_copies(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(stmts),
                abi,
                is_64bit,
            );
            true
        }
        PreHirStmt::While { body: stmts, .. } | PreHirStmt::DoWhile { body: stmts, .. } => {
            remove_redundant_param_hw_copies(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(stmts),
                abi,
                is_64bit,
            );
            true
        }
        PreHirStmt::For { body: stmts, .. } => {
            remove_redundant_param_hw_copies(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(stmts),
                abi,
                is_64bit,
            );
            true
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for c in cases.iter_mut() {
                remove_redundant_param_hw_copies(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut c.body),
                    abi,
                    is_64bit,
                );
            }
            remove_redundant_param_hw_copies(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                abi,
                is_64bit,
            );
            true
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            remove_redundant_param_hw_copies(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                abi,
                is_64bit,
            );
            remove_redundant_param_hw_copies(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                abi,
                is_64bit,
            );
            true
        }
        _ => true,
    });
}

pub fn apply_entry_param_promotion_pass(func: &mut PreHirFunction) -> bool {
    if (!func.is_64bit
        && !matches!(
            func.calling_convention,
            CallingConvention::Arm32
                | CallingConvention::PowerPc32
                | CallingConvention::LoongArch32
                | CallingConvention::Mips32
                | CallingConvention::RiscV32
                | CallingConvention::Generic
        ))
        || func.suppress_entry_register_params
    {
        return false;
    }
    let abi = func.calling_convention;
    let mut promotions = promote_existing_param_name_reads(func);
    let mut prefix = Vec::new();
    collect_entry_linear_prefix(&func.body, &mut prefix);

    let mut seen_lhs = HashSet::default();
    let mut spill_to_slot: Vec<(String, usize, NirType)> = Vec::new();
    let definitions = DefUseMap::build(&func.body);
    let mut overwritten_regs: HashSet<String> = HashSet::default();
    let mut overwritten_slots: HashSet<usize> = HashSet::default();
    let abi_state = abi_state_for_func(func);

    for stmt in &prefix {
        let PreHirStmt::Assign { lhs, rhs, .. } = stmt else {
            continue;
        };
        if expr_contains_call(rhs) || lvalue_contains_call(lhs) {
            break;
        }
        let PreHirLValue::Var(lhs_name) = lhs else {
            continue;
        };

        let mut candidate = None;
        if !lhs_name.starts_with("param_")
            && func.locals.iter().any(|b| &b.name == lhs_name)
            && definitions.def_count.get(lhs_name).copied() == Some(1)
            && let Some(rhs_name) = peel_var_name(rhs)
            && !overwritten_regs.contains(rhs_name)
            && let Some(slot) = param_slot_for_hw_register(rhs_name, abi, func.is_64bit)
            && !overwritten_slots.contains(&slot)
            && !func
                .variadic_fixed_arity
                .is_some_and(|fixed_arity| slot >= fixed_arity)
        {
            candidate = Some((rhs_name, slot));
        }

        // Record register overwrites AFTER evaluating this statement's RHS so a
        // subsequent statement reading the overwritten register/slot is not
        // treated as reading an entry ABI parameter.
        overwritten_regs.insert(lhs_name.clone());
        if let Some(written_slot) = param_slot_for_hw_register(lhs_name, abi, func.is_64bit)
            .or_else(|| abi_state.param_slot_for_name(lhs_name))
            .or_else(|| abi_state.float_param_slot_for_name(lhs_name))
        {
            overwritten_slots.insert(written_slot);
        }

        let Some((_rhs_name, slot)) = candidate else {
            continue;
        };
        if !seen_lhs.insert(lhs_name.clone()) {
            continue;
        }
        let ty = match rhs {
            PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) => {
                NirType::Int {
                    bits: if func.is_64bit { 64 } else { 32 },
                    signed: true,
                }
            }
            PreHirExpr::Cast { ty, .. } => ty.clone(),
            _ => NirType::Unknown,
        };
        spill_to_slot.push((lhs_name.clone(), slot, ty));
    }

    // One local name per slot (first wins); drop conflicting mappings.
    let mut used_slots = HashSet::default();
    spill_to_slot.retain(|(_, slot, _)| {
        if used_slots.contains(slot) {
            return false;
        }
        used_slots.insert(*slot);
        true
    });

    if spill_to_slot.is_empty() {
        promotions += promote_direct_param_register_reads(func);
        if promotions == 0 {
            return trim_unused_variadic_tail_params(func);
        }
        let _ = trim_unused_variadic_tail_params(func);
        add_entry_param_promotions(promotions);
        return true;
    }

    let mut renames = Vec::new();
    for (local_name, slot, ty) in &spill_to_slot {
        let param_name = format!("param_{}", slot + 1);
        renames.push((local_name.clone(), param_name));
        ensure_param_binding(func, *slot, ty.clone());
        remove_local_binding(func, local_name);
        promotions += 1;
    }

    rename_vars_in_function_refs(func, &renames);
    remove_redundant_param_hw_copies(&mut func.body, abi, func.is_64bit);
    promotions += promote_direct_param_register_reads(func);
    let _ = trim_unused_variadic_tail_params(func);
    add_entry_param_promotions(promotions);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spill(name: &str, register: &str) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_string()),
            rhs: PreHirExpr::Var(register.to_string()),
        }
    }

    fn register_save_function(variadic_fixed_arity: Option<usize>) -> PreHirFunction {
        let slots = [
            ("home_28", "RCX", 0x28),
            ("home_30", "RDX", 0x30),
            ("home_38", "R8", 0x38),
            ("home_40", "R9", 0x40),
        ];
        PreHirFunction {
            name: "defined_variadic".to_string(),
            locals: slots
                .iter()
                .map(|(name, _, offset)| PreHirBinding {
                    name: (*name).to_string(),
                    ty: NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::HomeSlot(*offset)),
                    initializer: None,
                })
                .collect(),
            body: slots
                .iter()
                .map(|(name, register, _)| spill(name, register))
                .collect(),
            calling_convention: CallingConvention::WindowsX64,
            is_64bit: true,
            int_param_offsets: vec![0x08, 0x10, 0x80, 0x88],
            variadic_fixed_arity,
            ..Default::default()
        }
    }

    #[test]
    fn declared_variadic_prefix_does_not_promote_register_save_slots() {
        let mut func = register_save_function(Some(1));

        assert!(apply_entry_param_promotion_pass(&mut func));
        assert_eq!(
            func.params
                .iter()
                .map(|param| param.name.as_str())
                .collect::<Vec<_>>(),
            ["param_1"]
        );
        for name in ["home_30", "home_38", "home_40"] {
            assert!(func.locals.iter().any(|local| local.name == name), "{name}");
        }
    }

    #[test]
    fn fixed_arity_register_save_function_still_promotes_all_used_slots() {
        let mut func = register_save_function(None);

        assert!(apply_entry_param_promotion_pass(&mut func));
        assert_eq!(
            func.params
                .iter()
                .map(|param| param.name.as_str())
                .collect::<Vec<_>>(),
            ["param_1", "param_2", "param_3", "param_4"]
        );
    }

    #[test]
    fn redefined_entry_snapshot_keeps_its_local_lifetime() {
        let mut func = register_save_function(None);
        func.body.push(PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("home_28".into()),
            rhs: PreHirExpr::Const(
                0x1234_5678_9abc_def0,
                NirType::Int {
                    bits: 64,
                    signed: false,
                },
            ),
        });
        func.body.push(PreHirStmt::Return(
            Some(PreHirExpr::Var("home_28".into())),
            Default::default(),
        ));
        apply_entry_param_promotion_pass(&mut func);
        assert!(func.locals.iter().any(|binding| binding.name == "home_28"));
        assert!(
            matches!(func.body.last(), Some(PreHirStmt::Return(Some(PreHirExpr::Var(name)), _)) if name == "home_28")
        );
        assert!(!func.body.iter().any(|stmt| matches!(stmt, PreHirStmt::Assign { lhs: PreHirLValue::Var(name), rhs: PreHirExpr::Const(_, _), .. } if name == "param_1")));
    }

    #[test]
    fn conditionally_redefined_entry_snapshot_is_not_a_formal() {
        let mut func = register_save_function(None);
        func.body.push(PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("condition".into()),
            then_body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("home_28".into()),
                rhs: PreHirExpr::Const(
                    17,
                    NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                ),
            }]
            .into(),
            else_body: Vec::new().into(),
        });
        apply_entry_param_promotion_pass(&mut func);
        assert!(func.locals.iter().any(|binding| binding.name == "home_28"));
    }

    #[test]
    fn entry_param_promotion_uses_32bit_types_on_32bit_abis() {
        let mut func = PreHirFunction {
            name: "arm_func".to_string(),
            locals: vec![PreHirBinding {
                name: "uVar1".to_string(),
                ty: NirType::Unknown,
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            body: vec![spill("uVar1", "r0")],
            calling_convention: CallingConvention::Arm32,
            is_64bit: false,
            int_param_offsets: vec![0x20, 0x24, 0x28, 0x2c],
            ..Default::default()
        };
        assert!(apply_entry_param_promotion_pass(&mut func));
        let param_1 = func
            .params
            .iter()
            .find(|p| p.name == "param_1")
            .expect("param_1 promoted");
        assert_eq!(
            param_1.ty,
            NirType::Int {
                bits: 32,
                signed: true,
            },
            "promoted param on 32-bit ABI must have 32-bit type, not 64-bit"
        );
    }

    #[test]
    fn overwritten_abi_register_in_prefix_is_not_promoted() {
        let i64_ty = NirType::Int {
            bits: 64,
            signed: true,
        };
        let mut func = PreHirFunction {
            name: "overwritten_abi_reg".to_string(),
            locals: vec![PreHirBinding {
                name: "uVar1".to_string(),
                ty: i64_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("rcx".to_string()),
                    rhs: PreHirExpr::Const(0, i64_ty),
                },
                spill("uVar1", "rcx"),
                PreHirStmt::Return(
                    Some(PreHirExpr::Var("uVar1".to_string())),
                    Default::default(),
                ),
            ],
            calling_convention: CallingConvention::WindowsX64,
            is_64bit: true,
            int_param_offsets: vec![0x08],
            ..Default::default()
        };

        assert!(!apply_entry_param_promotion_pass(&mut func));
        assert!(func.params.is_empty());
        assert!(func.locals.iter().any(|b| b.name == "uVar1"));
    }

    #[test]
    fn promoted_param_rewrites_local_initializer_refs() {
        let ptr_ty = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        let func = PreHirFunction {
            name: "promoted_with_slot_init".to_string(),
            locals: vec![PreHirBinding {
                name: "slot_8".to_string(),
                ty: ptr_ty,
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: Some(PreHirExpr::PtrOffset {
                    base: Box::new(PreHirExpr::Var("rcx".to_string())),
                    offset: 8,
                }),
            }],
            body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("slot_8".to_string())),
                    ty: NirType::Int {
                        bits: 8,
                        signed: false,
                    },
                }),
                Default::default(),
            )],
            calling_convention: CallingConvention::WindowsX64,
            is_64bit: true,
            int_param_offsets: vec![0x08],
            ..Default::default()
        };
        assert_eq!(
            func.locals[0].initializer,
            Some(PreHirExpr::PtrOffset {
                base: Box::new(PreHirExpr::Var("rcx".to_string())),
                offset: 8,
            })
        );
        // Simulate direct register promotion when an entry register feeds both body and initializer.
        let mut promoted = func.clone();
        promoted.body.insert(
            0,
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("uVar1".to_string()),
                rhs: PreHirExpr::Var("rcx".to_string()),
            },
        );
        assert!(apply_entry_param_promotion_pass(&mut promoted));
        assert!(promoted.params.iter().any(|p| p.name == "param_1"));
        assert_eq!(
            promoted.locals[0].initializer,
            Some(PreHirExpr::PtrOffset {
                base: Box::new(PreHirExpr::Var("param_1".to_string())),
                offset: 8,
            })
        );
    }

    fn arm_float_param_offsets() -> Vec<u64> {
        (0..16).map(|index| 0x300 + 4 * index).collect()
    }

    fn float_binding(name: &str, bits: u32) -> PreHirBinding {
        PreHirBinding {
            name: name.to_string(),
            ty: NirType::Float { bits },
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }
    }

    fn store_from(register: &str) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::Var("p".to_string())),
                ty: NirType::Unknown,
            },
            rhs: PreHirExpr::Var(register.to_string()),
        }
    }

    #[test]
    fn arm_hard_float_double_read_promotes_to_double_formal() {
        let mut func = PreHirFunction {
            name: "round_to_int".to_string(),
            locals: vec![PreHirBinding {
                name: "d0".to_string(),
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
                surface_type_name: None,
                origin: Some(NirBindingOrigin::TempPreserved),
                initializer: None,
            }],
            body: vec![
                store_from("d0"),
                PreHirStmt::Return(None, Default::default()),
            ],
            calling_convention: CallingConvention::Arm32,
            is_64bit: false,
            int_param_offsets: vec![0x20, 0x24, 0x28, 0x2c],
            float_param_offsets: arm_float_param_offsets(),
            float_shares_int_slots: false,
            ..Default::default()
        };

        assert!(apply_entry_param_promotion_pass(&mut func));
        assert_eq!(func.params.len(), 1);
        assert_eq!(func.params[0].name, "param_1");
        assert_eq!(func.params[0].ty, NirType::Float { bits: 64 });
        assert_eq!(func.params[0].origin, Some(NirBindingOrigin::ParamIndex(0)));
        assert!(!func.locals.iter().any(|binding| binding.name == "d0"));
        assert!(matches!(
            &func.body[0],
            PreHirStmt::Assign { rhs: PreHirExpr::Var(name), .. } if name == "param_1"
        ));
    }

    #[test]
    fn written_float_register_is_not_promoted_as_entry_formal() {
        let mut func = PreHirFunction {
            name: "written".to_string(),
            locals: vec![float_binding("d0", 64)],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("d0".to_string()),
                    rhs: PreHirExpr::Const(0, NirType::Float { bits: 64 }),
                },
                PreHirStmt::Return(Some(PreHirExpr::Var("d0".to_string())), Default::default()),
            ],
            calling_convention: CallingConvention::Arm32,
            is_64bit: false,
            int_param_offsets: vec![0x20, 0x24, 0x28, 0x2c],
            float_param_offsets: arm_float_param_offsets(),
            ..Default::default()
        };

        assert!(!apply_entry_param_promotion_pass(&mut func));
        assert!(func.params.is_empty());
        assert!(func.locals.iter().any(|binding| binding.name == "d0"));
    }

    #[test]
    fn independent_float_formals_follow_existing_integer_formals() {
        let mut func = PreHirFunction {
            name: "mixed".to_string(),
            locals: vec![float_binding("d0", 64)],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Var("r0".to_string()),
                },
                store_from("d0"),
                PreHirStmt::Return(None, Default::default()),
            ],
            calling_convention: CallingConvention::Arm32,
            is_64bit: false,
            int_param_offsets: vec![0x20, 0x24, 0x28, 0x2c],
            float_param_offsets: arm_float_param_offsets(),
            float_shares_int_slots: false,
            ..Default::default()
        };

        assert!(apply_entry_param_promotion_pass(&mut func));
        assert_eq!(
            func.params
                .iter()
                .map(|param| (param.name.as_str(), param.ty.clone()))
                .collect::<Vec<_>>(),
            vec![
                (
                    "param_1",
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                ),
                ("param_2", NirType::Float { bits: 64 }),
            ]
        );
        assert!(matches!(
            &func.body[0],
            PreHirStmt::Assign { rhs: PreHirExpr::Var(name), .. } if name == "param_1"
        ));
        assert!(matches!(
            &func.body[1],
            PreHirStmt::Assign { rhs: PreHirExpr::Var(name), .. } if name == "param_2"
        ));
    }

    #[test]
    fn overlapping_scalar_aliases_are_one_float_formal_of_the_widest_width() {
        let mut func = PreHirFunction {
            name: "aliases".to_string(),
            locals: vec![
                float_binding("d0", 64),
                PreHirBinding {
                    name: "s0".to_string(),
                    ty: NirType::Float { bits: 32 },
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::Temp),
                    initializer: None,
                },
            ],
            body: vec![
                store_from("d0"),
                store_from("s0"),
                PreHirStmt::Return(None, Default::default()),
            ],
            calling_convention: CallingConvention::Arm32,
            is_64bit: false,
            int_param_offsets: vec![0x20, 0x24, 0x28, 0x2c],
            float_param_offsets: arm_float_param_offsets(),
            float_shares_int_slots: false,
            ..Default::default()
        };

        assert!(apply_entry_param_promotion_pass(&mut func));
        assert_eq!(func.params.len(), 1);
        assert_eq!(func.params[0].name, "param_1");
        assert_eq!(func.params[0].ty, NirType::Float { bits: 64 });
        assert!(matches!(
            &func.body[0],
            PreHirStmt::Assign { rhs: PreHirExpr::Var(name), .. } if name == "param_1"
        ));
        // `s0` is the low 32 bits of `d0`, not the double's value: it must not
        // be rewritten to the double formal.
        assert!(matches!(
            &func.body[1],
            PreHirStmt::Assign { rhs: PreHirExpr::Var(name), .. } if name == "s0"
        ));
        assert!(func.locals.iter().any(|binding| binding.name == "s0"));
    }

    fn big_endian_arm_float_param_offsets() -> Vec<u64> {
        (0..16).map(|index| 0x37c - 4 * index).collect()
    }

    #[test]
    fn big_endian_arm_float_formals_follow_bank_order_not_address_order() {
        let mut func = PreHirFunction {
            name: "be_singles".to_string(),
            // Listed out of order on purpose.
            locals: vec![float_binding("s1", 32), float_binding("s0", 32)],
            body: vec![
                store_from("s1"),
                store_from("s0"),
                PreHirStmt::Return(None, Default::default()),
            ],
            calling_convention: CallingConvention::Arm32,
            is_64bit: false,
            int_param_offsets: vec![0x20, 0x24, 0x28, 0x2c],
            float_param_offsets: big_endian_arm_float_param_offsets(),
            float_shares_int_slots: false,
            ..Default::default()
        };

        assert!(apply_entry_param_promotion_pass(&mut func));
        assert_eq!(func.params.len(), 2);
        // s0 is the first float argument even though it has the higher address.
        assert!(matches!(
            &func.body[0],
            PreHirStmt::Assign { rhs: PreHirExpr::Var(name), .. } if name == "param_2"
        ));
        assert!(matches!(
            &func.body[1],
            PreHirStmt::Assign { rhs: PreHirExpr::Var(name), .. } if name == "param_1"
        ));
    }

    #[test]
    fn big_endian_arm_double_read_promotes_to_double_formal() {
        let mut func = PreHirFunction {
            name: "be_double".to_string(),
            locals: vec![float_binding("d0", 64)],
            body: vec![
                store_from("d0"),
                PreHirStmt::Return(None, Default::default()),
            ],
            calling_convention: CallingConvention::Arm32,
            is_64bit: false,
            int_param_offsets: vec![0x20, 0x24, 0x28, 0x2c],
            float_param_offsets: big_endian_arm_float_param_offsets(),
            float_shares_int_slots: false,
            ..Default::default()
        };

        assert!(apply_entry_param_promotion_pass(&mut func));
        assert_eq!(func.params.len(), 1);
        assert_eq!(func.params[0].ty, NirType::Float { bits: 64 });
        assert!(matches!(
            &func.body[0],
            PreHirStmt::Assign { rhs: PreHirExpr::Var(name), .. } if name == "param_1"
        ));
    }

    #[test]
    fn aggregate_float_register_save_is_not_a_scalar_formal() {
        let mut func = PreHirFunction {
            name: "variadic_save".to_string(),
            locals: vec![PreHirBinding {
                name: "xmm0_qa".to_string(),
                ty: NirType::Aggregate {
                    size: 16,
                    fields: Vec::new(),
                },
                surface_type_name: None,
                origin: Some(NirBindingOrigin::TempPreserved),
                initializer: None,
            }],
            body: vec![
                store_from("xmm0_qa"),
                PreHirStmt::Return(None, Default::default()),
            ],
            calling_convention: CallingConvention::SystemVAmd64,
            is_64bit: true,
            int_param_offsets: vec![0x38, 0x30, 0x10, 0x08, 0x80, 0x88],
            float_param_offsets: vec![0x1200, 0x1240],
            float_shares_int_slots: false,
            ..Default::default()
        };

        assert!(!apply_entry_param_promotion_pass(&mut func));
        assert!(func.params.is_empty());
        assert!(func.locals.iter().any(|binding| binding.name == "xmm0_qa"));
    }

    #[test]
    fn integer_typed_float_register_used_in_expression_is_not_promoted() {
        let mut func = PreHirFunction {
            name: "self_compare".to_string(),
            locals: vec![PreHirBinding {
                name: "xmm2_da".to_string(),
                ty: NirType::Int {
                    bits: 32,
                    signed: true,
                },
                surface_type_name: None,
                origin: Some(NirBindingOrigin::TempPreserved),
                initializer: None,
            }],
            body: vec![
                PreHirStmt::Expr(
                    PreHirExpr::Binary {
                        op: fission_midend_prehir::PreHirBinaryOp::Eq,
                        lhs: Box::new(PreHirExpr::Var("xmm2_da".to_string())),
                        rhs: Box::new(PreHirExpr::Var("xmm2_da".to_string())),
                        ty: NirType::Bool,
                    },
                    Default::default(),
                ),
                PreHirStmt::Return(None, Default::default()),
            ],
            calling_convention: CallingConvention::SystemVAmd64,
            is_64bit: true,
            int_param_offsets: vec![0x38, 0x30, 0x10, 0x08, 0x80, 0x88],
            float_param_offsets: vec![0x1200, 0x1240, 0x1280],
            float_shares_int_slots: false,
            ..Default::default()
        };

        assert!(!apply_entry_param_promotion_pass(&mut func));
        assert!(func.params.is_empty());
        assert!(func.locals.iter().any(|binding| binding.name == "xmm2_da"));
    }

    #[test]
    fn grouped_non_x86_float_param_regs_promote_with_cspec_bit_width() {
        use fission_midend_core::FloatParamReg;

        let mut func = PreHirFunction {
            name: "mips_float_add".to_string(),
            body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Binary {
                    op: fission_midend_prehir::PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("f12".to_string())),
                    rhs: Box::new(PreHirExpr::Var("f13".to_string())),
                    ty: NirType::Float { bits: 64 },
                }),
                Default::default(),
            )],
            calling_convention: CallingConvention::Mips64,
            is_64bit: true,
            int_param_offsets: vec![0x10, 0x18],
            float_param_offsets: vec![0x1060, 0x1068],
            float_param_regs: vec![
                vec![
                    FloatParamReg {
                        name: "f12".to_string(),
                        bits: 64,
                    },
                    FloatParamReg {
                        name: "f12_s".to_string(),
                        bits: 32,
                    },
                    FloatParamReg {
                        name: "q12".to_string(),
                        bits: 128,
                    },
                ],
                vec![FloatParamReg {
                    name: "f13".to_string(),
                    bits: 32,
                }],
            ],
            float_shares_int_slots: true,
            ..Default::default()
        };

        assert!(apply_entry_param_promotion_pass(&mut func));
        assert_eq!(func.params.len(), 2);
        assert_eq!(func.params[0].name, "param_1");
        assert_eq!(func.params[0].ty, NirType::Float { bits: 64 });
        assert_eq!(func.params[1].name, "param_2");
        assert_eq!(func.params[1].ty, NirType::Float { bits: 32 });
    }

    fn register_name_walks(run: impl FnOnce()) -> usize {
        let before = REGISTER_NAME_WALKS.get();
        run();
        REGISTER_NAME_WALKS.get() - before
    }

    #[test]
    fn a_promotion_reads_the_bodys_registers_once_for_all_its_slots() {
        // Four spilled registers, four slots to ask about.
        let mut func = register_save_function(None);
        let walks = register_name_walks(|| {
            assert!(apply_entry_param_promotion_pass(&mut func));
        });
        assert_eq!(func.params.len(), 4);
        assert_eq!(walks, 1);

        // No fixed slot, nothing to ask.
        let mut func = register_save_function(Some(0));
        let walks = register_name_walks(|| {
            apply_entry_param_promotion_pass(&mut func);
        });
        assert_eq!(walks, 0);
    }

    #[test]
    fn a_parameter_register_written_in_a_branch_is_not_an_entry_formal() {
        let word = NirType::Int {
            bits: 64,
            signed: false,
        };
        // `if (condition) { rdx = 0; } return rcx + rdx;`
        let mut func = PreHirFunction {
            name: "written_in_a_branch".to_string(),
            body: vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("condition".to_string()),
                    then_body: vec![PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("rdx".to_string()),
                        rhs: PreHirExpr::Const(0, word.clone()),
                    }]
                    .into(),
                    else_body: Vec::new().into(),
                },
                PreHirStmt::Return(
                    Some(PreHirExpr::Binary {
                        op: fission_midend_prehir::PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Var("rcx".to_string())),
                        rhs: Box::new(PreHirExpr::Var("rdx".to_string())),
                        ty: word,
                    }),
                    Default::default(),
                ),
            ],
            calling_convention: CallingConvention::WindowsX64,
            is_64bit: true,
            int_param_offsets: vec![0x08, 0x10],
            ..Default::default()
        };

        assert!(apply_entry_param_promotion_pass(&mut func));
        assert_eq!(
            func.params
                .iter()
                .map(|param| param.name.as_str())
                .collect::<Vec<_>>(),
            ["param_1"]
        );
        let Some(PreHirStmt::Return(Some(PreHirExpr::Binary { lhs, rhs, .. }), _)) =
            func.body.last()
        else {
            panic!("the return is gone");
        };
        assert_eq!(**lhs, PreHirExpr::Var("param_1".to_string()));
        assert_eq!(**rhs, PreHirExpr::Var("rdx".to_string()));
    }

    /// xorshift64*: one fixed sequence per seed, so a failure names its seed.
    struct Rng(u64);

    impl Rng {
        fn new(seed: u64) -> Self {
            Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
        }

        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % bound as u64) as usize
        }
    }

    /// The ABI fields of a function over an empty body: an independent float
    /// bank, a grouped one, a grouped one named by a cspec register table,
    /// and two register sets without float parameters.
    fn abi_shapes() -> Vec<PreHirFunction> {
        use fission_midend_core::FloatParamReg;

        let xmm: Vec<u64> = (0..4).map(|index| 0x1200 + 0x40 * index).collect();
        let float_reg = |name: &str, bits: u32| FloatParamReg {
            name: name.to_string(),
            bits,
        };
        vec![
            PreHirFunction {
                calling_convention: CallingConvention::SystemVAmd64,
                is_64bit: true,
                int_param_offsets: vec![0x38, 0x30, 0x10, 0x08, 0x80, 0x88],
                float_param_offsets: xmm.clone(),
                ..Default::default()
            },
            PreHirFunction {
                calling_convention: CallingConvention::WindowsX64,
                is_64bit: true,
                int_param_offsets: vec![0x08, 0x10, 0x80, 0x88],
                float_param_offsets: xmm,
                float_shares_int_slots: true,
                ..Default::default()
            },
            PreHirFunction {
                calling_convention: CallingConvention::Mips64,
                is_64bit: true,
                int_param_offsets: vec![0x10, 0x18],
                float_param_offsets: vec![0x1060, 0x1068],
                float_param_regs: vec![
                    vec![float_reg("f12", 64), float_reg("f12_s", 32)],
                    vec![float_reg("f13", 32)],
                ],
                float_shares_int_slots: true,
                ..Default::default()
            },
            PreHirFunction {
                calling_convention: CallingConvention::AArch64,
                is_64bit: true,
                int_param_offsets: (0..8).map(|index| 0x4000 + 8 * index).collect(),
                ..Default::default()
            },
            PreHirFunction {
                calling_convention: CallingConvention::Arm32,
                is_64bit: false,
                int_param_offsets: vec![0x20, 0x24, 0x28, 0x2c],
                ..Default::default()
            },
        ]
    }

    /// Parameter registers of those ABIs, in the spellings the register model
    /// gives and in ones only the case-blind lookup accepts, among names that
    /// are a parameter register nowhere.
    const NAMES: [&str; 36] = [
        "RDI",
        "edi",
        "Dil",
        "rsi",
        "RDX",
        "ecx",
        "Rcx",
        "R8",
        "r9d",
        "RAX",
        "XMM0_Qa",
        "Xmm0_qA",
        "xmm1_da",
        "xMM1_DA",
        "Xmm2_QA",
        "xmm3_qa",
        "Xmm3_Da",
        "XMM5_Qa",
        "x0",
        "W1",
        "x7",
        "w3",
        "r0",
        "R2",
        "r3",
        "f12",
        "F12_S",
        "f13",
        "F13",
        "a0",
        "A1",
        "uVar1",
        "local_10",
        "param_1",
        "condition",
        "RSP",
    ];

    fn register_read(rng: &mut Rng) -> PreHirExpr {
        let name = NAMES[rng.below(NAMES.len())].to_string();
        let word = NirType::Int {
            bits: 64,
            signed: false,
        };
        match rng.below(6) {
            0 => PreHirExpr::AddressOfLocal(name),
            1 => PreHirExpr::Cast {
                ty: word,
                expr: Box::new(PreHirExpr::Var(name)),
            },
            2 => PreHirExpr::Binary {
                op: fission_midend_prehir::PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var(name)),
                rhs: Box::new(register_read(rng)),
                ty: word,
            },
            _ => PreHirExpr::Var(name),
        }
    }

    fn statement_reading_registers(rng: &mut Rng, depth: usize) -> PreHirStmt {
        let nested = |rng: &mut Rng| -> std::rc::Rc<Vec<PreHirStmt>> {
            (0..rng.below(3))
                .map(|_| statement_reading_registers(rng, depth - 1))
                .collect::<Vec<_>>()
                .into()
        };
        match rng.below(if depth == 0 { 4 } else { 7 }) {
            0 => spill("uVar1", NAMES[rng.below(NAMES.len())]),
            1 => PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(register_read(rng)),
                    ty: NirType::Unknown,
                },
                rhs: register_read(rng),
            },
            2 => PreHirStmt::Return(Some(register_read(rng)), Default::default()),
            3 => PreHirStmt::Expr(register_read(rng), Default::default()),
            4 => PreHirStmt::If {
                origin: Default::default(),
                cond: register_read(rng),
                then_body: nested(rng),
                else_body: nested(rng),
            },
            5 => PreHirStmt::Block(nested(rng)),
            _ => PreHirStmt::While {
                origin: Default::default(),
                cond: register_read(rng),
                body: nested(rng),
            },
        }
    }

    #[test]
    fn one_walk_of_the_body_names_the_registers_of_every_slot() {
        let shapes = abi_shapes();
        let mut slots_named = 0usize;
        let mut slots_with_a_spelling_from_the_body = 0usize;
        let mut slots_with_a_float_register_from_the_body = 0usize;
        let mut slots_without_a_name = 0usize;
        for seed in 0..2000u64 {
            let mut rng = Rng::new(seed);
            let mut func = shapes[rng.below(shapes.len())].clone();
            func.body = (0..1 + rng.below(8))
                .map(|_| statement_reading_registers(&mut rng, 2))
                .collect();
            let abi = abi_state_for_func(&func);
            let registers = ParamRegistersInBody::of(&func);
            // One slot past the last: the ABI has no register for it.
            for slot in 0..=func.int_param_offsets.len() {
                let names = registers.names_for_slot(slot);
                assert_eq!(
                    names,
                    hardware_names_for_slot(&func, slot),
                    "seed {seed}, slot {slot}"
                );
                let own = abi.param_hw_name(slot);
                let own_float = abi.float_param_hw_names(slot);
                let from_the_body =
                    |name: &&String| Some(*name) != own.as_ref() && !own_float.contains(*name);
                slots_named += usize::from(!names.is_empty());
                slots_without_a_name += usize::from(names.is_empty());
                slots_with_a_spelling_from_the_body +=
                    usize::from(names.iter().any(|name| from_the_body(&name)));
                slots_with_a_float_register_from_the_body +=
                    usize::from(names.iter().any(|name| {
                        from_the_body(&name) && abi.float_param_slot_for_name(name) == Some(slot)
                    }));
            }
        }
        assert!(
            slots_named > 4800
                && slots_with_a_spelling_from_the_body > 540
                && slots_with_a_float_register_from_the_body > 180
                && slots_without_a_name > 1000,
            "the generated bodies no longer exercise the register names: slots_named \
             {slots_named}, slots_with_a_spelling_from_the_body \
             {slots_with_a_spelling_from_the_body}, slots_with_a_float_register_from_the_body \
             {slots_with_a_float_register_from_the_body}, slots_without_a_name \
             {slots_without_a_name}"
        );
    }
}
