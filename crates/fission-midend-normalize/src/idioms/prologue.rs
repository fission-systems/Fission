/// Callee-saved register prologue/epilogue elimination pass.
///
/// Windows x64 and System V AMD64 require that callee-saved registers be
/// preserved across function calls.  Compilers emit save/restore sequences at
/// the start/end of every non-leaf function that uses such registers:
///
/// ```text
/// // Prologue
/// *spill_slot_ptr = r15;
/// *spill_slot_ptr2 = r14;
///
/// // Function body (uses r15, r14 for its own purposes)
/// ...
///
/// // Epilogue (each return path)
/// r15 = *spill_slot_ptr;
/// r14 = *spill_slot_ptr2;
/// return;
/// ```
///
/// These save/restore pairs are semantically transparent with respect to the
/// function's observable behavior and clutter every decompiled output.  This
/// pass detects and removes them using the following invariant:
///
/// A save/restore pair `(*p = reg, reg = *p)` can be eliminated when:
/// 1. `reg` is in the known callee-saved set for the active native ABI
///    family currently represented in HIR names.
/// 2. The spill pointer variable `p` is used **only** in those two operations:
///    the Deref-lhs assignment and the Load-rhs assignment.
/// 3. The register `reg` itself may be freely modified by the function body —
///    the only effect of removal is that we no longer track the entry value,
///    which is correct because callee-save conventions do not affect the
///    function's observable output.
///
/// Irreducible cases (any condition fails) are left unchanged.
use crate::cleanup::expr_has_side_effects;
use crate::prelude::*;
use crate::{HashMap, HashSet};
use std::ops::Range;

/// Whether `name` is a register the function's convention preserves across
/// calls (`PreHirFunction::abi_register_names`). Unknown facts preserve
/// nothing, so no save is taken for scaffold.
fn is_callee_saved(name: &str, names: &AbiRegisterNames) -> bool {
    names.is_preserved(name)
}

fn looks_like_stack_scaffold_name(name: &str) -> bool {
    name == "sp" || name.starts_with("var_") || name.starts_with("xVar") || name.starts_with("uVar")
}

fn stack_scaffold_ptr_expr(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfGlobal(name)
        | PreHirExpr::AddressOfLocal(name) => looks_like_stack_scaffold_name(name),
        PreHirExpr::PtrOffset { base, .. }
        | PreHirExpr::Cast { expr: base, .. }
        | PreHirExpr::Unary { expr: base, .. } => stack_scaffold_ptr_expr(base),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            stack_scaffold_ptr_expr(lhs) || stack_scaffold_ptr_expr(rhs)
        }
        _ => false,
    }
}

fn is_entry_stack_scaffold_store(stmt: &PreHirStmt) -> bool {
    let PreHirStmt::Assign {
        lhs: PreHirLValue::Deref { ptr, .. },
        rhs: PreHirExpr::Var(_),
        ..
    } = stmt
    else {
        return false;
    };
    stack_scaffold_ptr_expr(ptr)
}

fn is_entry_stack_scaffold_alias_binding(stmt: &PreHirStmt) -> Option<&str> {
    let PreHirStmt::Assign {
        lhs: PreHirLValue::Var(lhs),
        rhs,
        ..
    } = stmt
    else {
        return None;
    };
    if looks_like_stack_scaffold_name(lhs) && stack_scaffold_ptr_expr(rhs) {
        return Some(lhs.as_str());
    }
    None
}

/// Whether `expr` computes a stack address, given the names already proven to
/// hold one.
///
/// The name-based test above only knows the names this pass could anticipate.
/// ARM's `push {r4,r5,r6,lr}` produces one it cannot: the instruction lifts to
/// a single pointer copied out of `sp`, walked down four bytes per register,
/// stored through, and copied back -- and that pointer is a register the ARM
/// SLEIGH spec declares (`mult_addr`), so it survives naming as itself. What
/// makes it scaffold is not its name but where it came from.
fn expr_is_stack_alias(expr: &PreHirExpr, aliases: &HashSet<String>) -> bool {
    match expr {
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfGlobal(name)
        | PreHirExpr::AddressOfLocal(name) => {
            looks_like_stack_scaffold_name(name) || aliases.contains(name)
        }
        PreHirExpr::PtrOffset { base, .. }
        | PreHirExpr::Cast { expr: base, .. }
        | PreHirExpr::Unary { expr: base, .. } => expr_is_stack_alias(base, aliases),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            expr_is_stack_alias(lhs, aliases) || expr_is_stack_alias(rhs, aliases)
        }
        _ => false,
    }
}

/// `<name> = <expression over a stack address>`, which makes `<name>` one too.
///
/// Deliberately permissive about the left-hand name: this only records that a
/// name holds a stack address. Nothing is removed on the strength of it --
/// [`is_entry_walking_scaffold_store`] still requires the stored value to be a
/// callee-saved register, and `prove` still refuses when the body reads the
/// name afterwards.
fn walking_scaffold_alias_binding<'a>(
    stmt: &'a PreHirStmt,
    aliases: &HashSet<String>,
) -> Option<&'a str> {
    let PreHirStmt::Assign {
        lhs: PreHirLValue::Var(lhs),
        rhs,
        ..
    } = stmt
    else {
        return None;
    };
    expr_is_stack_alias(rhs, aliases).then(|| lhs.as_str())
}

/// `*<stack alias> = <callee-saved register>`.
///
/// The callee-saved requirement is what separates a register save from an
/// ordinary early store through a stack-derived pointer: the first is ABI
/// scaffold whose only reader is the matching restore, the second is the
/// function writing to one of its own locals.
fn is_entry_walking_scaffold_store(
    stmt: &PreHirStmt,
    aliases: &HashSet<String>,
    names: &AbiRegisterNames,
) -> bool {
    let PreHirStmt::Assign {
        lhs: PreHirLValue::Deref { ptr, .. },
        rhs,
        ..
    } = stmt
    else {
        return false;
    };
    expr_is_stack_alias(ptr, aliases)
        && var_name_through_cast(rhs).is_some_and(|r| is_callee_saved(r, names))
}

pub(super) fn looks_like_stack_slot_name(name: &str) -> bool {
    name.starts_with("home_") || name.starts_with("local_") || name.starts_with("ret_scaffold_")
}

pub(super) fn var_name_through_cast(expr: &PreHirExpr) -> Option<&str> {
    match expr {
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfGlobal(name)
        | PreHirExpr::AddressOfLocal(name) => Some(name.as_str()),
        PreHirExpr::Cast { expr, .. } => var_name_through_cast(expr),
        _ => None,
    }
}

fn is_entry_stack_slot_scaffold_store(stmt: &PreHirStmt) -> bool {
    entry_stack_slot_scaffold_name(stmt).is_some()
}

fn entry_stack_slot_scaffold_name(stmt: &PreHirStmt) -> Option<&str> {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(lhs),
            rhs,
            ..
        } if looks_like_stack_slot_name(lhs) && var_name_through_cast(rhs).is_some() => {
            Some(lhs.as_str())
        }
        _ => None,
    }
}

fn is_entry_stack_slot_callee_saved_store(stmt: &PreHirStmt, names: &AbiRegisterNames) -> bool {
    matches!(
        stmt,
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(lhs),
            rhs, .. } if looks_like_stack_slot_name(lhs)
            && var_name_through_cast(rhs).is_some_and(|r| is_callee_saved(r, names))
    )
}

/// Remove leading stack-growth scaffold stores emitted from x86-64 prologue
/// pushes once they have survived raw p-code lowering as generic dereference
/// stores. These are only removed as a contiguous function-entry prefix and
/// only when the destination pointer is a synthetic stack scaffold name, so
/// ordinary early stores through parameters or globals are left intact.
pub fn remove_entry_stack_scaffold_stores(func: &mut PreHirFunction) -> bool {
    let by_address = SlotsReadByAddress::of(func);
    remove_entry_stack_scaffold_stores_from_body(
        &mut func.body,
        &[],
        &func.abi_register_names,
        &by_address,
    )
}

/// The slots an address in the function reaches: a reader need not name them.
struct SlotsReadByAddress {
    /// `&slot` is somewhere in the function.
    addressed: HashSet<String>,
    /// These, and the slots that follow one of them.
    reached: HashSet<String>,
    /// How many argument registers the convention has.
    argument_registers: usize,
}

impl SlotsReadByAddress {
    fn of(func: &PreHirFunction) -> Self {
        let mut addressed = HashSet::default();
        crate::global_opt::collect_address_taken_in_func(func, &mut addressed);
        let mut reached = addressed.clone();
        crate::analysis::exposure::extend_with_reached_slots(&mut reached, func);
        Self {
            addressed,
            reached,
            argument_registers: func.int_param_offsets.len(),
        }
    }

    /// The arguments `prefix` saves for `va_arg`, which walks over them from
    /// the address of the first: a variadic function saves every argument
    /// register from its first unnamed one to the last the convention has. A
    /// lone save next to an addressed slot is no evidence of a reader, and
    /// may be a callee-saved register that later holds the argument.
    fn register_save_area(&self, prefix: &[PreHirStmt]) -> Range<usize> {
        let saved: HashSet<usize> = prefix
            .iter()
            .filter(|stmt| {
                entry_stack_slot_scaffold_name(stmt).is_some_and(|slot| self.reached.contains(slot))
            })
            .filter_map(saved_argument)
            .collect();
        let end = self.argument_registers;
        let unsaved = (0..end).rev().find(|argument| !saved.contains(argument));
        unsaved.map_or(0, |argument| argument + 1)..end
    }
}

/// The index of the parameter an entry store saves.
fn saved_argument(stmt: &PreHirStmt) -> Option<usize> {
    let PreHirStmt::Assign { rhs, .. } = stmt else {
        return None;
    };
    let number = var_name_through_cast(rhs)?.strip_prefix("param_")?;
    number.parse::<usize>().ok()?.checked_sub(1)
}

struct EntryStackScaffoldRemovalPlan {
    prefix_len: usize,
    remove_indices: HashSet<usize>,
}

impl EntryStackScaffoldRemovalPlan {
    /// `outer` holds the statements that follow `body` at each enclosing
    /// level, outermost last. The liveness guards below ask "is this name
    /// still read after the prefix", and when this pass recurses into a
    /// leading `Block` the answer is not confined to that block: a stack slot
    /// initialised inside the entry block is routinely read by statements
    /// after it. Without those slices a live parameter spill counted as zero
    /// uses and was deleted as scaffold, leaving its local declared and never
    /// assigned -- observed on ARM Thumb, where `push {lr}` supplies the
    /// scaffold evidence and the two parameter spills follow it in the same
    /// block.
    ///
    /// `by_address` tells the slots that are read without being named.
    fn prove(
        body: &[PreHirStmt],
        outer: &[&[PreHirStmt]],
        names: &AbiRegisterNames,
        by_address: &SlotsReadByAddress,
    ) -> Option<Self> {
        // The prefix has to be walked with state, not filtered statement by
        // statement: a pointer only counts as scaffold because an earlier
        // statement in this same prefix bound it to a stack address. ARM's
        // multi-register push is the whole reason -- one pointer out of `sp`,
        // decremented and stored through once per saved register.
        let mut aliases: HashSet<String> = HashSet::default();
        let mut walking_evidence = false;
        let mut prefix_len = 0;
        for stmt in body {
            if is_entry_stack_scaffold_store(stmt) || is_entry_stack_slot_scaffold_store(stmt) {
                prefix_len += 1;
                continue;
            }
            if is_entry_walking_scaffold_store(stmt, &aliases, names) {
                walking_evidence = true;
                prefix_len += 1;
                continue;
            }
            if let Some(alias) = is_entry_stack_scaffold_alias_binding(stmt) {
                aliases.insert(alias.to_string());
                prefix_len += 1;
                continue;
            }
            if let Some(alias) = walking_scaffold_alias_binding(stmt, &aliases) {
                aliases.insert(alias.to_string());
                prefix_len += 1;
                continue;
            }
            break;
        }
        if prefix_len == 0 {
            return None;
        }

        let prefix = &body[..prefix_len];
        let suffix = &body[prefix_len..];
        let has_scaffold_evidence = walking_evidence
            || prefix.iter().any(is_entry_stack_scaffold_store)
            || prefix
                .iter()
                .any(|stmt| is_entry_stack_slot_callee_saved_store(stmt, names));
        if !has_scaffold_evidence {
            return None;
        }
        // Every name the prefix bound to a stack address, not just the ones
        // the name-based rule recognised: a walking pointer the body reads
        // afterwards is a local the function uses, not scaffold to drop.
        let uses_after = |name: &str| -> usize {
            count_ptr_var_rvalue_uses(suffix, name)
                + outer
                    .iter()
                    .map(|stmts| count_ptr_var_rvalue_uses(stmts, name))
                    .sum::<usize>()
        };

        let alias_escapes_prefix = aliases.iter().any(|alias| uses_after(alias) > 0);
        if alias_escapes_prefix {
            return None;
        }

        let save_area = by_address.register_save_area(prefix);
        let mut remove_indices = HashSet::default();
        let mut kept: Vec<&PreHirStmt> = Vec::new();
        // Last first: a store that stays keeps the slot it copies.
        for (index, stmt) in prefix.iter().enumerate().rev() {
            // A stack-looking binding read by the function body is a semantic
            // home/local initializer, not removable ABI noise. So is one read
            // through an address, unless it holds a saved register: nothing
            // reads the caller's value there.
            let is_read = entry_stack_slot_scaffold_name(stmt).is_some_and(|slot| {
                uses_after(slot) > 0
                    || kept.iter().any(|later| count_ptr_in_stmt(later, slot) > 0)
                    || (by_address.addressed.contains(slot)
                        && !is_entry_stack_slot_callee_saved_store(stmt, names))
                    || (by_address.reached.contains(slot)
                        && saved_argument(stmt).is_some_and(|saved| save_area.contains(&saved)))
            });
            if is_read {
                kept.push(stmt);
            } else {
                remove_indices.insert(index);
            }
        }

        Some(Self {
            prefix_len,
            remove_indices,
        })
    }

    fn apply(self, body: &mut Vec<PreHirStmt>) -> bool {
        if self.remove_indices.is_empty() {
            return false;
        }
        let mut index = 0;
        body.retain(|_| {
            let keep = index >= self.prefix_len || !self.remove_indices.contains(&index);
            index += 1;
            keep
        });
        true
    }
}

fn remove_entry_stack_scaffold_stores_from_body(
    body: &mut Vec<PreHirStmt>,
    outer: &[&[PreHirStmt]],
    names: &AbiRegisterNames,
    by_address: &SlotsReadByAddress,
) -> bool {
    if let Some(plan) = EntryStackScaffoldRemovalPlan::prove(body, outer, names, by_address)
        && plan.apply(body)
    {
        return true;
    }

    // `split_first_mut` rather than `first_mut`: recursing into the leading
    // block needs it mutably *and* needs the statements after it immutably,
    // to hand down as the block's outer tail.
    let Some((first, rest)) = body.split_first_mut() else {
        return false;
    };
    if let PreHirStmt::Block(inner) = first {
        let rest: &[PreHirStmt] = rest;
        let mut nested: Vec<&[PreHirStmt]> = Vec::with_capacity(outer.len() + 1);
        nested.push(rest);
        nested.extend_from_slice(outer);
        return remove_entry_stack_scaffold_stores_from_body(
            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(inner),
            &nested,
            names,
            by_address,
        );
    }

    false
}

// ── Pattern matching ──────────────────────────────────────────────────────────

/// Attempt to match a prologue SAVE statement:
/// `*<ptr_var> = <callee_saved_reg>`
///
/// Returns `(ptr_var_name, reg_name)` on success.
fn match_prologue_save(stmt: &PreHirStmt, names: &AbiRegisterNames) -> Option<(String, String)> {
    let PreHirStmt::Assign { lhs, rhs, .. } = stmt else {
        return None;
    };
    let ptr_var = match lhs {
        PreHirLValue::Deref { ptr, .. } => {
            if let PreHirExpr::Var(v) = ptr.as_ref() {
                v.as_str()
            } else {
                return None;
            }
        }
        _ => return None,
    };
    let reg = match rhs {
        PreHirExpr::Var(r) if is_callee_saved(r, names) => r.as_str(),
        _ => return None,
    };
    Some((ptr_var.to_string(), reg.to_string()))
}

/// Attempt to match an epilogue RESTORE statement:
/// `<callee_saved_reg> = *<ptr_var>` (or Cast-wrapped variant)
///
/// Returns `(ptr_var_name, reg_name)` on success.
fn match_epilogue_restore(stmt: &PreHirStmt, names: &AbiRegisterNames) -> Option<(String, String)> {
    let PreHirStmt::Assign { lhs, rhs, .. } = stmt else {
        return None;
    };
    let reg = match lhs {
        PreHirLValue::Var(r) if is_callee_saved(r, names) => r.as_str(),
        _ => return None,
    };
    // Match `Load { ptr: Var(v) }` or `Cast { Load { ptr: Var(v) } }`.
    let ptr_var = match rhs {
        PreHirExpr::Load { ptr, .. } => {
            if let PreHirExpr::Var(v) = ptr.as_ref() {
                v.as_str()
            } else {
                return None;
            }
        }
        PreHirExpr::Cast { expr: inner, .. } => {
            if let PreHirExpr::Load { ptr, .. } = inner.as_ref() {
                if let PreHirExpr::Var(v) = ptr.as_ref() {
                    v.as_str()
                } else {
                    return None;
                }
            } else {
                return None;
            }
        }
        _ => return None,
    };
    Some((ptr_var.to_string(), reg.to_string()))
}

// ── Use counting ─────────────────────────────────────────────────────────────

/// Count how many times `ptr_var` appears as an Rvalue reference (i.e., as
/// `Var(ptr_var)` inside any expression, NOT counting the LHS Deref write).
fn count_ptr_var_rvalue_uses(stmts: &[PreHirStmt], ptr_var: &str) -> usize {
    stmts.iter().map(|s| count_ptr_in_stmt(s, ptr_var)).sum()
}

fn count_ptr_in_stmt(stmt: &PreHirStmt, name: &str) -> usize {
    count_ptr_in_stmt_inner(stmt, name)
}

fn count_ptr_in_stmt_inner(stmt: &PreHirStmt, name: &str) -> usize {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            let lhs_uses = match lhs {
                // The write itself (`*p = ...`) does NOT count as an rvalue use
                // of `p` for our purposes — we only care whether `p` is READ
                // beyond the prologue/epilogue pair.  However, the pointer load
                // `*p` in `reg = *p` is an rvalue load, counted in `rhs`.
                PreHirLValue::Deref { ptr, .. } => count_ptr_in_expr(ptr, name),
                PreHirLValue::Index { base, index, .. } => {
                    count_ptr_in_expr(base, name) + count_ptr_in_expr(index, name)
                }
                PreHirLValue::Var(_) => 0,
                PreHirLValue::FieldAccess { base, .. } => count_ptr_in_expr(base, name),
            };
            lhs_uses + count_ptr_in_expr(rhs, name)
        }
        PreHirStmt::Expr(e, _) | PreHirStmt::Return(Some(e), _) => count_ptr_in_expr(e, name),
        PreHirStmt::VaStart { va_list, .. } => count_ptr_in_expr(va_list, name),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            count_ptr_in_expr(cond, name)
                + count_ptr_var_rvalue_uses(then_body, name)
                + count_ptr_var_rvalue_uses(else_body, name)
        }
        PreHirStmt::While { cond, body, .. } => {
            count_ptr_in_expr(cond, name) + count_ptr_var_rvalue_uses(body, name)
        }
        PreHirStmt::DoWhile { body, cond, .. } => {
            count_ptr_var_rvalue_uses(body, name) + count_ptr_in_expr(cond, name)
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            let i = init
                .as_ref()
                .map(|s| count_ptr_in_stmt(s, name))
                .unwrap_or(0);
            let c = cond
                .as_ref()
                .map(|e| count_ptr_in_expr(e, name))
                .unwrap_or(0);
            let u = update
                .as_ref()
                .map(|s| count_ptr_in_stmt(s, name))
                .unwrap_or(0);
            i + c + u + count_ptr_var_rvalue_uses(body, name)
        }
        PreHirStmt::Block(body) => count_ptr_var_rvalue_uses(body, name),
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            let e = count_ptr_in_expr(expr, name);
            let c: usize = cases
                .iter()
                .map(|case| count_ptr_var_rvalue_uses(&case.body, name))
                .sum();
            let d = count_ptr_var_rvalue_uses(default, name);
            e + c + d
        }
        PreHirStmt::Return(None, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_) => 0,
    }
}

fn count_ptr_in_expr(expr: &PreHirExpr, name: &str) -> usize {
    match expr {
        PreHirExpr::Var(v) | PreHirExpr::AddressOfGlobal(v) | PreHirExpr::AddressOfLocal(v) => {
            usize::from(v == name)
        }
        PreHirExpr::Const(_, _) => 0,
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => count_ptr_in_expr(inner, name),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            count_ptr_in_expr(lhs, name) + count_ptr_in_expr(rhs, name)
        }
        PreHirExpr::Call { args, .. } => args.iter().map(|a| count_ptr_in_expr(a, name)).sum(),
        PreHirExpr::Index { base, index, .. } => {
            count_ptr_in_expr(base, name) + count_ptr_in_expr(index, name)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            count_ptr_in_expr(cond, name)
                + count_ptr_in_expr(then_expr, name)
                + count_ptr_in_expr(else_expr, name)
        }
    }
}

// ── Statement removal ─────────────────────────────────────────────────────────

/// Remove all statements that match the given `(ptr_var, reg)` pairs from
/// `stmts` at any nesting level (epilogues can appear inside conditional arms).
fn remove_matching_saves_restores(
    stmts: &mut Vec<PreHirStmt>,
    pairs: &HashMap<String, String>, // ptr_var → reg
    changed: &mut bool,
    names: &AbiRegisterNames,
) {
    // Recurse into nested bodies.
    for stmt in stmts.iter_mut() {
        remove_nested(stmt, pairs, changed, names);
    }
    // Remove flat-level matches.
    stmts.retain(|stmt| {
        if let Some((ptr, _)) = match_prologue_save(stmt, names) {
            if pairs.contains_key(&ptr) {
                *changed = true;
                return false;
            }
        }
        if let Some((ptr, _)) = match_epilogue_restore(stmt, names) {
            if pairs.contains_key(&ptr) {
                *changed = true;
                return false;
            }
        }
        true
    });
}

fn remove_nested(
    stmt: &mut PreHirStmt,
    pairs: &HashMap<String, String>,
    changed: &mut bool,
    names: &AbiRegisterNames,
) {
    match stmt {
        PreHirStmt::Block(body) => remove_matching_saves_restores(
            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
            pairs,
            changed,
            names,
        ),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            remove_matching_saves_restores(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                pairs,
                changed,
                names,
            );
            remove_matching_saves_restores(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                pairs,
                changed,
                names,
            );
        }
        PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
            remove_matching_saves_restores(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                pairs,
                changed,
                names,
            )
        }
        PreHirStmt::For { body, .. } => remove_matching_saves_restores(
            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
            pairs,
            changed,
            names,
        ),
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases.iter_mut() {
                remove_matching_saves_restores(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    pairs,
                    changed,
                    names,
                );
            }
            remove_matching_saves_restores(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                pairs,
                changed,
                names,
            );
        }
        _ => {}
    }
}

// ── Public entry point ────────────────────────────────────────────────────────

/// Remove callee-saved register prologue/epilogue save-restore pairs from
/// `func`.  Returns `true` if any statements were removed.
pub fn remove_callee_save_prologue_epilogue(func: &mut PreHirFunction) -> bool {
    let names = &func.abi_register_names;
    // ── Step 1: Discover prologue saves in the first few top-level statements.
    let max_prologue_scan = 16usize;
    let mut candidate_pairs: HashMap<String, String> = HashMap::default(); // ptr_var → reg

    for stmt in func.body.iter().take(max_prologue_scan) {
        if let Some((ptr, reg)) = match_prologue_save(stmt, names) {
            candidate_pairs.insert(ptr, reg);
        } else {
            // Stop scanning at the first non-save statement to avoid false
            // positives from mid-function register spills.
            break;
        }
    }

    if candidate_pairs.is_empty() {
        let a = remove_orphaned_slot_epilogue_restores(func);
        let b = remove_dead_callee_saved_param_loads(func);
        return a | b;
    }

    // ── Step 2: Validate each candidate pair.
    // A pair (ptr, reg) is valid if:
    //   a. At least one epilogue restore for (ptr, reg) exists anywhere in the body.
    //   b. The ptr variable appears exactly ONCE as an rvalue in the body
    //      (the epilogue restore's Load expression).  Any additional use means
    //      the spill slot is aliased or used for something else.
    let mut confirmed: HashMap<String, String> = HashMap::default();

    // Collect all epilogue restores anywhere in the body.
    let mut restores: HashMap<String, String> = HashMap::default(); // ptr_var → reg
    collect_restores(&func.body, &mut restores, names);

    for (ptr, reg) in &candidate_pairs {
        // Must have a matching restore.
        let Some(restore_reg) = restores.get(ptr) else {
            continue;
        };
        if restore_reg != reg {
            continue; // Mismatch — conservative: skip.
        }

        // The ptr variable must be used ONLY for the epilogue restore load.
        // We count all rvalue occurrences of `ptr` in the entire body;
        // it should equal exactly the number of restores for this ptr.
        let restore_count = count_restores_for_ptr(&func.body, ptr, names);
        let total_uses = count_ptr_var_rvalue_uses(&func.body, ptr);
        if total_uses != restore_count {
            // ptr is used beyond just the restore loads — keep the pair.
            continue;
        }

        confirmed.insert(ptr.clone(), reg.clone());
    }

    if confirmed.is_empty() {
        let a = remove_orphaned_slot_epilogue_restores(func);
        let b = remove_dead_callee_saved_param_loads(func);
        return a | b;
    }

    // ── Step 3: Remove all confirmed save and restore statements.
    let mut changed = false;
    remove_matching_saves_restores(&mut func.body, &confirmed, &mut changed, names);

    // ── Step 4: Remove now-unreferenced spill-slot bindings from locals.
    if changed {
        let eliminated_ptrs: HashSet<&str> = confirmed.keys().map(|s| s.as_str()).collect();
        func.locals
            .retain(|b| !eliminated_ptrs.contains(b.name.as_str()));
    }

    // ── Step 5: Also remove orphaned stack-slot epilogue restores that were
    // left behind by `remove_entry_stack_scaffold_stores`.
    changed |= remove_orphaned_slot_epilogue_restores(func);

    // ── Step 6: Remove dead callee-saved-register assignments whose uses were
    // all copy-propagated away, leaving an undeclared write with no reads.
    changed |= remove_dead_callee_saved_param_loads(func);

    changed
}

// ── Helper: collect all epilogue restores ────────────────────────────────────

fn collect_restores(
    stmts: &[PreHirStmt],
    restores: &mut HashMap<String, String>,
    names: &AbiRegisterNames,
) {
    for stmt in stmts {
        if let Some((ptr, reg)) = match_epilogue_restore(stmt, names) {
            restores.entry(ptr).or_insert(reg);
        }
        match stmt {
            PreHirStmt::Block(body) => collect_restores(body, restores, names),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_restores(then_body, restores, names);
                collect_restores(else_body, restores, names);
            }
            PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                collect_restores(body, restores, names)
            }
            PreHirStmt::For { body, .. } => collect_restores(body, restores, names),
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_restores(&case.body, restores, names);
                }
                collect_restores(default, restores, names);
            }
            _ => {}
        }
    }
}

fn count_restores_for_ptr(stmts: &[PreHirStmt], ptr: &str, names: &AbiRegisterNames) -> usize {
    let mut count = 0;
    for stmt in stmts {
        if let Some((p, _)) = match_epilogue_restore(stmt, names) {
            if p == ptr {
                count += 1;
            }
        }
        match stmt {
            PreHirStmt::Block(body) => count += count_restores_for_ptr(body, ptr, names),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                count += count_restores_for_ptr(then_body, ptr, names);
                count += count_restores_for_ptr(else_body, ptr, names);
            }
            PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                count += count_restores_for_ptr(body, ptr, names)
            }
            PreHirStmt::For { body, .. } => count += count_restores_for_ptr(body, ptr, names),
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    count += count_restores_for_ptr(&case.body, ptr, names);
                }
                count += count_restores_for_ptr(default, ptr, names);
            }
            _ => {}
        }
    }
    count
}

// ── Orphaned stack-slot epilogue restore removal ──────────────────────────────
//
// When `remove_entry_stack_scaffold_stores` strips a prologue save of the form
// `home_X = callee_saved_reg`, it leaves the matching epilogue restore
// `callee_saved_reg = home_X` in place.  Because the definition of `home_X` is
// gone, that restore reads an uninitialized slot and is dead.  This sub-pass
// detects and removes such orphaned restores.

/// Match `callee_saved_reg = home_slot_var` (plain `Var` on RHS, no deref).
/// Returns `(slot_var_name, reg_name)` on success.
fn match_slot_epilogue_restore(
    stmt: &PreHirStmt,
    names: &AbiRegisterNames,
) -> Option<(String, String)> {
    let PreHirStmt::Assign { lhs, rhs, .. } = stmt else {
        return None;
    };
    let reg = match lhs {
        PreHirLValue::Var(r) if is_callee_saved(r, names) => r.as_str(),
        _ => return None,
    };
    let slot_var = match rhs {
        PreHirExpr::Var(v) if looks_like_stack_slot_name(v) => v.as_str(),
        PreHirExpr::Cast { expr: inner, .. } => match inner.as_ref() {
            PreHirExpr::Var(v) if looks_like_stack_slot_name(v) => v.as_str(),
            _ => return None,
        },
        _ => return None,
    };
    Some((slot_var.to_string(), reg.to_string()))
}

fn collect_slot_restores(
    stmts: &[PreHirStmt],
    out: &mut Vec<(String, String)>,
    names: &AbiRegisterNames,
) {
    for stmt in stmts {
        if let Some(pair) = match_slot_epilogue_restore(stmt, names) {
            out.push(pair);
        }
        match stmt {
            PreHirStmt::Block(body) => collect_slot_restores(body, out, names),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_slot_restores(then_body, out, names);
                collect_slot_restores(else_body, out, names);
            }
            PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                collect_slot_restores(body, out, names)
            }
            PreHirStmt::For { body, .. } => collect_slot_restores(body, out, names),
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_slot_restores(&case.body, out, names);
                }
                collect_slot_restores(default, out, names);
            }
            _ => {}
        }
    }
}

/// Count how many times `var` appears as the `Var` LHS of an assignment.
pub(crate) fn count_var_definitions(stmts: &[PreHirStmt], var: &str) -> usize {
    stmts.iter().map(|s| count_var_defs_in_stmt(s, var)).sum()
}

fn count_var_defs_in_stmt(stmt: &PreHirStmt, var: &str) -> usize {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(lhs),
            ..
        } if lhs == var => 1,
        PreHirStmt::Block(body) => count_var_definitions(body, var),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => count_var_definitions(then_body, var) + count_var_definitions(else_body, var),
        PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
            count_var_definitions(body, var)
        }
        PreHirStmt::For {
            init, body, update, ..
        } => {
            let i = init
                .as_ref()
                .map(|s| count_var_defs_in_stmt(s, var))
                .unwrap_or(0);
            let u = update
                .as_ref()
                .map(|s| count_var_defs_in_stmt(s, var))
                .unwrap_or(0);
            i + u + count_var_definitions(body, var)
        }
        PreHirStmt::Switch { cases, default, .. } => {
            let c: usize = cases
                .iter()
                .map(|c| count_var_definitions(&c.body, var))
                .sum();
            c + count_var_definitions(default, var)
        }
        _ => 0,
    }
}

fn remove_orphaned_slot_restores_from_stmts(
    stmts: &mut Vec<PreHirStmt>,
    slots: &HashSet<String>,
    changed: &mut bool,
    names: &AbiRegisterNames,
) {
    for stmt in stmts.iter_mut() {
        remove_orphaned_slot_restore_nested(stmt, slots, changed, names);
    }
    stmts.retain(|stmt| {
        if let Some((slot, _)) = match_slot_epilogue_restore(stmt, names) {
            if slots.contains(&slot) {
                *changed = true;
                return false;
            }
        }
        true
    });
}

fn remove_orphaned_slot_restore_nested(
    stmt: &mut PreHirStmt,
    slots: &HashSet<String>,
    changed: &mut bool,
    names: &AbiRegisterNames,
) {
    match stmt {
        PreHirStmt::Block(body) => remove_orphaned_slot_restores_from_stmts(
            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
            slots,
            changed,
            names,
        ),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            remove_orphaned_slot_restores_from_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                slots,
                changed,
                names,
            );
            remove_orphaned_slot_restores_from_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                slots,
                changed,
                names,
            );
        }
        PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
            remove_orphaned_slot_restores_from_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                slots,
                changed,
                names,
            )
        }
        PreHirStmt::For { body, .. } => remove_orphaned_slot_restores_from_stmts(
            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
            slots,
            changed,
            names,
        ),
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases.iter_mut() {
                remove_orphaned_slot_restores_from_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    slots,
                    changed,
                    names,
                );
            }
            remove_orphaned_slot_restores_from_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                slots,
                changed,
                names,
            );
        }
        _ => {}
    }
}

/// Remove epilogue restores of the form `callee_saved_reg = home_slot_var` where
/// `home_slot_var` has no remaining definition in the function body (its prologue
/// save was already stripped by `remove_entry_stack_scaffold_stores`).
fn remove_orphaned_slot_epilogue_restores(func: &mut PreHirFunction) -> bool {
    let names = &func.abi_register_names;
    let mut candidates: Vec<(String, String)> = Vec::new();
    collect_slot_restores(&func.body, &mut candidates, names);

    let orphaned_slots: HashSet<String> = candidates
        .iter()
        .filter(|(slot, _)| count_var_definitions(&func.body, slot) == 0)
        .map(|(slot, _)| slot.clone())
        .collect();

    if orphaned_slots.is_empty() {
        return false;
    }

    let mut changed = false;
    remove_orphaned_slot_restores_from_stmts(&mut func.body, &orphaned_slots, &mut changed, names);

    if changed {
        // `count_var_definitions` sees only by-name writes. A slot whose
        // address is taken (`&local_68` passed to a callee) is still defined
        // through that address, so its declaration has to stay.
        let address_taken = crate::analysis::defuse::collect_address_taken_locals(&func.body);
        let init_reads = crate::analysis::defuse::names_read_by_initializers(func);
        func.locals.retain(|b| {
            !orphaned_slots.contains(&b.name)
                || address_taken.contains(&b.name)
                || init_reads.contains(&b.name)
        });
    }

    changed
}

/// Remove dead assignments `callee_saved_reg = expr` where:
/// 1. `callee_saved_reg` is a known callee-saved register name.
/// 2. `callee_saved_reg` has no `PreHirBinding` in `func.locals` (was never
///    materialized as a named local).
/// 3. `callee_saved_reg` has zero rvalue uses anywhere in the function body.
///
/// This arises when the compiler stores a parameter in a callee-saved register
/// (`rbx = param_3`) to keep it across calls, but a copy-propagation pass
/// later replaces every use of `rbx` with the original parameter, leaving the
/// initial assignment dead and the register name undeclared in the output.
pub fn remove_dead_callee_saved_param_loads(func: &mut PreHirFunction) -> bool {
    let names = &func.abi_register_names;
    let mut candidates: HashSet<String> = HashSet::default();
    collect_callee_assign_targets_no_slot_rhs(&func.body, &mut candidates, names);

    for b in &func.locals {
        if is_callee_saved(&b.name, names) {
            candidates.insert(b.name.clone());
        }
    }

    if candidates.is_empty() {
        return false;
    }

    // Keep only those with zero rvalue uses in the entire body.
    candidates.retain(|name| {
        let uses = count_ptr_var_rvalue_uses(&func.body, name);
        uses == 0
    });

    if candidates.is_empty() {
        return false;
    }

    let mut changed = false;
    remove_dead_callee_assigns_from_stmts(&mut func.body, &candidates, &mut changed);

    // Also remove any corresponding PreHirBinding from locals (may have been
    // declared but later recognized as write-only by a prior pass).
    let before_locals = func.locals.len();
    let init_reads = crate::analysis::defuse::names_read_by_initializers(func);
    func.locals
        .retain(|b| !candidates.contains(&b.name) || init_reads.contains(&b.name));
    if func.locals.len() != before_locals {
        changed = true;
    }

    changed
}

/// Collect all top-level `callee_reg = expr` assignments where the RHS is
/// NOT a stack-slot variable (to avoid touching epilogue-restore patterns).
fn collect_callee_assign_targets_no_slot_rhs(
    stmts: &[PreHirStmt],
    out: &mut HashSet<String>,
    names: &AbiRegisterNames,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } if is_callee_saved(name, names) => {
                let rhs_is_slot =
                    var_name_through_cast(rhs).is_some_and(looks_like_stack_slot_name);
                if !rhs_is_slot {
                    out.insert(name.clone());
                }
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_callee_assign_targets_no_slot_rhs(then_body, out, names);
                collect_callee_assign_targets_no_slot_rhs(else_body, out, names);
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                collect_callee_assign_targets_no_slot_rhs(body, out, names);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_callee_assign_targets_no_slot_rhs(&case.body, out, names);
                }
                collect_callee_assign_targets_no_slot_rhs(default, out, names);
            }
            _ => {}
        }
    }
}

fn remove_dead_callee_assigns_from_stmts(
    stmts: &mut Vec<PreHirStmt>,
    dead: &HashSet<String>,
    changed: &mut bool,
) {
    for stmt in stmts.iter_mut() {
        match stmt {
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                remove_dead_callee_assigns_from_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    dead,
                    changed,
                );
                remove_dead_callee_assigns_from_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    dead,
                    changed,
                );
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                remove_dead_callee_assigns_from_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    dead,
                    changed,
                );
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases.iter_mut() {
                    remove_dead_callee_assigns_from_stmts(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        dead,
                        changed,
                    );
                }
                remove_dead_callee_assigns_from_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    dead,
                    changed,
                );
            }
            _ => {}
        }
    }
    for stmt in stmts.iter_mut() {
        if let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } = stmt
        {
            if dead.contains(name) && expr_has_side_effects(rhs) {
                *stmt = PreHirStmt::Expr(rhs.clone(), Default::default());
                *changed = true;
            }
        }
    }
    let before = stmts.len();
    stmts.retain(|stmt| {
        !matches!(stmt, PreHirStmt::Assign { lhs: PreHirLValue::Var(name), .. } if dead.contains(name))
    });
    if stmts.len() < before {
        *changed = true;
    }
}

/// Remove the entry spill of a callee-saved register into a local that is
/// overwritten before it is ever read:
///
/// ```text
/// local_8 = rbp;      // rbp is never assigned anywhere -- this is its
///                     // entry value, i.e. the caller's frame pointer
/// local_8 = 0;        // overwrites it before any read
/// ```
///
/// `clang -O0` and `gcc -m32 -O0` write the frame-pointer save this way: into
/// a slot that normalization later names as an ordinary local rather than as
/// the stack scaffold `remove_callee_save_prologue_epilogue` recognizes. That
/// pass needs a matching `reg = *p` restore to fire; there is none here,
/// because the value is dead rather than restored, so the store survives into
/// the output and reads a register the function never defines.
///
/// Removal is sound because both halves are unobservable: the value read is
/// the register's entry value (undefined within this function's own
/// semantics), and the local it lands in is reassigned before anything reads
/// it. `defuse_dead_assignment_pass` does not cover this because it only
/// considers temp-like names, and these destinations are named locals.
pub fn remove_entry_register_spills(func: &mut PreHirFunction) -> bool {
    let names = &func.abi_register_names;
    // Callee-saved registers with no definition anywhere: their only value is
    // the one they held on entry.
    let mut undefined_regs: HashSet<String> = HashSet::default();
    for b in &func.locals {
        if is_callee_saved(&b.name, names) && count_var_definitions(&func.body, &b.name) == 0 {
            undefined_regs.insert(b.name.clone());
        }
    }
    if undefined_regs.is_empty() {
        return false;
    }
    // A parameter is a real value even if it shares a register's name.
    for p in &func.params {
        undefined_regs.remove(&p.name);
    }
    if undefined_regs.is_empty() {
        return false;
    }

    let mut changed = false;
    remove_entry_register_spills_in_stmts(&mut func.body, &undefined_regs, &mut changed);

    if changed {
        // Drop register bindings that no longer appear anywhere.
        let init_reads = crate::analysis::defuse::names_read_by_initializers(func);
        func.locals.retain(|b| {
            !undefined_regs.contains(&b.name)
                || count_ptr_var_rvalue_uses(&func.body, &b.name) > 0
                || init_reads.contains(&b.name)
        });
    }
    changed
}

/// Does `stmt` assign `name` before reading it, reading it, or neither?
enum DstFate {
    /// Overwritten here without being read first -- the earlier value is dead.
    Overwritten,
    /// Read here -- the earlier value is live.
    Read,
    /// Untouched.
    Untouched,
}

fn dst_fate_in_stmt(stmt: &PreHirStmt, dst: &str) -> DstFate {
    match stmt {
        // `dst = expr`: the RHS is evaluated first, so a use there wins.
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } if name == dst => {
            if count_ptr_in_expr(rhs, dst) > 0 {
                DstFate::Read
            } else {
                DstFate::Overwritten
            }
        }
        // `for (dst = ...; ...)`: the initializer runs before the condition,
        // the update, and the body, so it kills whatever came before.
        PreHirStmt::For {
            init: Some(init), ..
        } => {
            if matches!(dst_fate_in_stmt(init, dst), DstFate::Overwritten) {
                DstFate::Overwritten
            } else if count_ptr_in_stmt(stmt, dst) > 0 {
                DstFate::Read
            } else {
                DstFate::Untouched
            }
        }
        _ => {
            if count_ptr_in_stmt(stmt, dst) > 0 || count_var_defs_in_stmt(stmt, dst) > 0 {
                // Anything else that touches `dst` is treated as a read; this
                // pass never removes a store whose value might be observed.
                DstFate::Read
            } else {
                DstFate::Untouched
            }
        }
    }
}

fn remove_entry_register_spills_in_stmts(
    stmts: &mut Vec<PreHirStmt>,
    undefined_regs: &HashSet<String>,
    changed: &mut bool,
) {
    let mut dead_idx: Vec<usize> = Vec::new();
    for (i, stmt) in stmts.iter().enumerate() {
        let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(dst),
            rhs,
            ..
        } = stmt
        else {
            continue;
        };
        // The RHS must be nothing but a read of an undefined callee-saved
        // register (possibly through a cast) -- never an address computation
        // such as `rbp - 24`, which is a real stack address.
        let Some(reg) = var_name_through_cast(rhs) else {
            continue;
        };
        if dst == reg || !undefined_regs.contains(reg) {
            continue;
        }
        // `dst` must not be observed before it is overwritten.
        let mut dead = false;
        for later in &stmts[i + 1..] {
            match dst_fate_in_stmt(later, dst) {
                DstFate::Overwritten => {
                    dead = true;
                    break;
                }
                DstFate::Read => {
                    dead = false;
                    break;
                }
                DstFate::Untouched => {}
            }
        }
        if dead {
            dead_idx.push(i);
        }
    }

    if !dead_idx.is_empty() {
        let mut i = 0usize;
        stmts.retain(|_| {
            let keep = !dead_idx.contains(&i);
            i += 1;
            keep
        });
        *changed = true;
    }

    for stmt in stmts.iter_mut() {
        match stmt {
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                remove_entry_register_spills_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    undefined_regs,
                    changed,
                );
                remove_entry_register_spills_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    undefined_regs,
                    changed,
                );
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                remove_entry_register_spills_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    undefined_regs,
                    changed,
                );
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases.iter_mut() {
                    remove_entry_register_spills_in_stmts(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        undefined_regs,
                        changed,
                    );
                }
                remove_entry_register_spills_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    undefined_regs,
                    changed,
                );
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // prelude via parent
    use fission_midend_prehir::PreHirBinding;

    fn u64_ty() -> NirType {
        NirType::Int {
            bits: 64,
            signed: false,
        }
    }

    fn u32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }

    /// `rbx = local_68` restores a slot nothing writes by name, but the slot's
    /// address is also handed out (`p = &local_68`), so it is written through
    /// that address. Dropping the restore is fine; dropping the declaration
    /// leaves `&local_68` naming a variable that no longer exists.
    #[test]
    fn orphaned_slot_restore_keeps_the_declaration_of_an_address_taken_slot() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::SystemVAmd64, None),
            name: "f".to_owned(),
            calling_convention: CallingConvention::SystemVAmd64,
            locals: vec![reg_binding("local_68"), reg_binding("p")],
            body: vec![
                spill_assign("p", PreHirExpr::AddressOfLocal("local_68".to_owned())),
                spill_assign("rbx", PreHirExpr::Var("local_68".to_owned())),
            ],
            ..Default::default()
        };
        assert!(remove_orphaned_slot_epilogue_restores(&mut func));
        assert_eq!(func.body.len(), 1, "the restore is dropped");
        assert!(func.locals.iter().any(|b| b.name == "local_68"));

        // Not address-taken: the declaration goes with the restore.
        let mut plain = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::SystemVAmd64, None),
            name: "g".to_owned(),
            calling_convention: CallingConvention::SystemVAmd64,
            locals: vec![reg_binding("local_68")],
            body: vec![spill_assign("rbx", PreHirExpr::Var("local_68".to_owned()))],
            ..Default::default()
        };
        assert!(remove_orphaned_slot_epilogue_restores(&mut plain));
        assert!(plain.locals.is_empty());
    }

    fn scaffold_store(ptr: &str, rhs: &str) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::PtrOffset {
                    base: Box::new(PreHirExpr::Var(ptr.to_owned())),
                    offset: -8,
                }),
                ty: u64_ty(),
            },
            rhs: PreHirExpr::Var(rhs.to_owned()),
        }
    }

    fn spill_assign(dst: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(dst.to_owned()),
            rhs,
        }
    }

    fn facts(preserved: &[&str]) -> AbiRegisterNames {
        AbiRegisterNames {
            preserved: preserved.iter().map(|name| (*name).to_owned()).collect(),
            ..AbiRegisterNames::default()
        }
    }

    /// The preserved set the builder fills for `cc`: its callee-saved table
    /// plus `return_target` (ARM `lr`, MIPS `ra`), when the convention has one.
    fn facts_for(cc: CallingConvention, return_target: Option<&str>) -> AbiRegisterNames {
        let mut names = facts(cc.callee_saved_register_names());
        names.preserved.extend(return_target.map(str::to_owned));
        names
    }

    /// MIPS O32 `sw ra, 4(sp); sw s8, 0(sp)` lowered to slot stores no
    /// statement reads: `ra` is the return address and `s8` is preserved, so
    /// the pair is frame scaffold.
    #[test]
    fn removes_a_mips_ra_and_s8_entry_save() {
        let mut func = PreHirFunction {
            name: "callee6".to_owned(),
            calling_convention: CallingConvention::Mips32,
            abi_register_names: facts_for(CallingConvention::Mips32, Some("ra")),
            locals: vec![reg_binding("local_4"), reg_binding("local_8")],
            body: vec![
                spill_assign("local_4", PreHirExpr::Var("ra".to_owned())),
                spill_assign("local_8", PreHirExpr::Var("s8".to_owned())),
                PreHirStmt::Return(Some(PreHirExpr::Var("a0".to_owned())), Default::default()),
            ],
            ..Default::default()
        };
        assert!(remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(
            func.body,
            vec![PreHirStmt::Return(
                Some(PreHirExpr::Var("a0".to_owned())),
                Default::default()
            )]
        );
    }

    /// PowerPC `r4` and `r5` carry arguments 2 and 3; a variadic prologue
    /// spills them to the register save area, which `va_arg` reads through a
    /// pointer, never by slot name. They are not callee-saved, so the spill
    /// is no frame scaffold.
    #[test]
    fn keeps_a_ppc32_argument_register_spill() {
        let body = vec![
            spill_assign("local_8", PreHirExpr::Var("r4".to_owned())),
            spill_assign("local_c", PreHirExpr::Var("r5".to_owned())),
            PreHirStmt::Return(Some(PreHirExpr::Var("r3".to_owned())), Default::default()),
        ];
        let mut func = PreHirFunction {
            name: "vlog".to_owned(),
            calling_convention: CallingConvention::PowerPc32,
            abi_register_names: facts_for(CallingConvention::PowerPc32, Some("lr")),
            locals: vec![reg_binding("local_8"), reg_binding("local_c")],
            body: body.clone(),
            ..Default::default()
        };
        assert!(!remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(func.body, body);
    }

    /// Without ABI facts no register is known to be preserved: every save
    /// stays rather than one being guessed from another architecture.
    #[test]
    fn unknown_facts_keep_every_save() {
        let body = vec![
            spill_assign("home_0", PreHirExpr::Var("r15".to_owned())),
            PreHirStmt::Return(None, Default::default()),
        ];
        let mut func = PreHirFunction {
            name: "unknown".to_owned(),
            abi_register_names: AbiRegisterNames::default(),
            body: body.clone(),
            ..Default::default()
        };
        assert!(!remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(func.body, body);
    }

    fn reg_binding(name: &str) -> PreHirBinding {
        PreHirBinding {
            name: name.to_owned(),
            ty: u64_ty(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }
    }

    /// `local_8 = rbp; local_8 = 0;` -- rbp is never defined, and the value it
    /// ARM's `push {r4,r5,r6,lr}`: one pointer copied out of `sp`, walked
    /// down four bytes per register, stored through, and copied back. The
    /// pointer is a register the ARM SLEIGH spec declares, so it survives
    /// naming as `mult_addr` -- a name this pass could never have listed,
    /// which is why it matches on where the pointer came from instead.
    fn arm_multi_push(saved: &[&str]) -> Vec<PreHirStmt> {
        let mut body = vec![spill_assign("mult_addr", PreHirExpr::Var("sp".to_owned()))];
        for reg in saved {
            body.push(spill_assign(
                "mult_addr",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sub,
                    lhs: Box::new(PreHirExpr::Var("mult_addr".to_owned())),
                    rhs: Box::new(PreHirExpr::Const(4, u32_ty())),
                    ty: u32_ty(),
                },
            ));
            body.push(PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Var("mult_addr".to_owned())),
                    ty: u32_ty(),
                },
                rhs: PreHirExpr::Var((*reg).to_owned()),
            });
        }
        body
    }

    #[test]
    fn removes_an_arm_multi_register_push() {
        let mut body = arm_multi_push(&["lr", "r6", "r5", "r4"]);
        body.push(PreHirStmt::Return(
            Some(PreHirExpr::Var("r0".to_owned())),
            Default::default(),
        ));
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::Arm32, Some("lr")),
            name: "memset".to_owned(),
            int_param_offsets: Vec::new(),
            locals: vec![reg_binding("mult_addr"), reg_binding("sp")],
            body,
            ..Default::default()
        };
        assert!(remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(
            func.body.len(),
            1,
            "the whole push should be gone, leaving the return: {:?}",
            func.body
        );
    }

    /// `push {r0,r1,r2,r3}` is not a register save -- it is a varargs spill,
    /// and the function reads those slots back as its `va_list`. Removing it
    /// would delete the arguments, so a non-callee-saved register stops the
    /// prefix rather than widening it.
    #[test]
    fn keeps_an_arm_push_of_argument_registers() {
        let mut body = arm_multi_push(&["r3", "r2", "r1", "r0"]);
        body.push(PreHirStmt::Return(
            Some(PreHirExpr::Var("r0".to_owned())),
            Default::default(),
        ));
        let before = body.len();
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::Arm32, Some("lr")),
            name: "vprintf".to_owned(),
            int_param_offsets: Vec::new(),
            locals: vec![reg_binding("mult_addr"), reg_binding("sp")],
            body,
            ..Default::default()
        };
        assert!(!remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(func.body.len(), before);
    }

    /// A walking pointer the body reads afterwards is a local the function
    /// uses, not scaffold: the stores through it have a reader.
    #[test]
    fn keeps_a_walking_pointer_the_body_reads() {
        let mut body = arm_multi_push(&["r4"]);
        body.push(PreHirStmt::Return(
            Some(PreHirExpr::Var("mult_addr".to_owned())),
            Default::default(),
        ));
        let before = body.len();
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::Arm32, Some("lr")),
            name: "escapes".to_owned(),
            int_param_offsets: Vec::new(),
            locals: vec![reg_binding("mult_addr"), reg_binding("sp")],
            body,
            ..Default::default()
        };
        assert!(!remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(func.body.len(), before);
    }

    /// lands in is overwritten before any read. This is the clang -O0 frame
    /// pointer save that reached the corpus output as an undefined read.
    #[test]
    fn removes_entry_frame_register_spill_overwritten_before_read() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "count_bits".to_owned(),
            int_param_offsets: Vec::new(),
            locals: vec![reg_binding("rbp"), reg_binding("local_8")],
            body: vec![
                spill_assign("local_8", PreHirExpr::Var("rbp".to_owned())),
                spill_assign("local_8", PreHirExpr::Const(0, u32_ty())),
                PreHirStmt::Return(
                    Some(PreHirExpr::Var("local_8".to_owned())),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };
        assert!(remove_entry_register_spills(&mut func));
        assert_eq!(
            func.body.len(),
            2,
            "spill statement should be gone: {:?}",
            func.body
        );
        assert!(
            !func.locals.iter().any(|b| b.name == "rbp"),
            "the undefined register binding should be dropped too"
        );
    }

    /// The same spill, but the destination is read before it is reassigned.
    /// Removing it would change what the output says, so it must stay.
    #[test]
    fn keeps_entry_register_spill_whose_destination_is_read() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "keeps".to_owned(),
            int_param_offsets: Vec::new(),
            locals: vec![reg_binding("rbp"), reg_binding("local_8")],
            body: vec![
                spill_assign("local_8", PreHirExpr::Var("rbp".to_owned())),
                PreHirStmt::Return(
                    Some(PreHirExpr::Var("local_8".to_owned())),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };
        assert!(!remove_entry_register_spills(&mut func));
        assert_eq!(func.body.len(), 2);
    }

    /// `xVar10 = rbp - 24` is a real frame-relative address, not a spill of the
    /// register's own value, and must survive even when its destination is dead.
    #[test]
    fn keeps_frame_relative_address_computation() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "addr".to_owned(),
            int_param_offsets: Vec::new(),
            locals: vec![reg_binding("rbp"), reg_binding("xVar10")],
            body: vec![
                spill_assign(
                    "xVar10",
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Sub,
                        lhs: Box::new(PreHirExpr::Var("rbp".to_owned())),
                        rhs: Box::new(PreHirExpr::Const(24, u64_ty())),
                        ty: u64_ty(),
                    },
                ),
                spill_assign("xVar10", PreHirExpr::Const(0, u32_ty())),
                PreHirStmt::Return(
                    Some(PreHirExpr::Var("xVar10".to_owned())),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };
        assert!(!remove_entry_register_spills(&mut func));
        assert_eq!(func.body.len(), 3);
    }

    /// A register the function actually writes is a normal value, not an entry
    /// spill, so its store is left alone.
    #[test]
    fn keeps_spill_of_a_register_the_function_defines() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "defined".to_owned(),
            int_param_offsets: Vec::new(),
            locals: vec![reg_binding("rbx"), reg_binding("local_8")],
            body: vec![
                spill_assign("rbx", PreHirExpr::Const(7, u32_ty())),
                spill_assign("local_8", PreHirExpr::Var("rbx".to_owned())),
                spill_assign("local_8", PreHirExpr::Const(0, u32_ty())),
                PreHirStmt::Return(None, Default::default()),
            ],
            ..Default::default()
        };
        assert!(!remove_entry_register_spills(&mut func));
        assert_eq!(func.body.len(), 4);
    }

    /// `for (local_4 = 0; ...)` kills the earlier value the same way a plain
    /// assignment does -- the initializer runs before condition, body, update.
    #[test]
    fn treats_a_for_initializer_as_an_overwrite() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "loop_init".to_owned(),
            int_param_offsets: Vec::new(),
            locals: vec![reg_binding("ebp"), reg_binding("local_4")],
            body: vec![
                spill_assign("local_4", PreHirExpr::Var("ebp".to_owned())),
                PreHirStmt::For {
                    origin: Default::default(),
                    init: Some(Box::new(spill_assign(
                        "local_4",
                        PreHirExpr::Const(0, u32_ty()),
                    ))),
                    cond: Some(PreHirExpr::Var("local_4".to_owned())),
                    update: None,
                    body: std::rc::Rc::new(Vec::new()),
                },
                PreHirStmt::Return(None, Default::default()),
            ],
            ..Default::default()
        };
        assert!(remove_entry_register_spills(&mut func));
        assert_eq!(func.body.len(), 2, "{:?}", func.body);
    }

    #[test]
    fn removes_contiguous_entry_stack_scaffold_stores() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                scaffold_store("var_20", "var_38"),
                scaffold_store("xVar0", "param_2"),
                PreHirStmt::Return(None, Default::default()),
            ],
            ..Default::default()
        };

        assert!(remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(
            func.body,
            vec![PreHirStmt::Return(None, Default::default())]
        );
    }

    #[test]
    fn removes_aarch64_sp_based_entry_callee_saved_scaffold() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                scaffold_store("sp", "x29"),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("sp".to_owned())),
                            offset: 8,
                        }),
                        ty: u64_ty(),
                    },
                    rhs: PreHirExpr::Var("x30".to_owned()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("sp".to_owned())),
                            offset: 16,
                        }),
                        ty: u64_ty(),
                    },
                    rhs: PreHirExpr::Var("x20".to_owned()),
                },
                PreHirStmt::Return(
                    Some(PreHirExpr::Var("param_1".to_owned())),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        assert!(remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(
            func.body,
            vec![PreHirStmt::Return(
                Some(PreHirExpr::Var("param_1".to_owned())),
                Default::default()
            )]
        );
    }

    #[test]
    fn removes_aarch64_entry_stack_alias_callee_saved_scaffold() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("xVar2".to_owned()),
                    rhs: PreHirExpr::PtrOffset {
                        base: Box::new(PreHirExpr::Var("sp".to_owned())),
                        offset: 16,
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(PreHirExpr::Var("xVar2".to_owned())),
                        ty: u64_ty(),
                    },
                    rhs: PreHirExpr::Var("x20".to_owned()),
                },
                PreHirStmt::Return(
                    Some(PreHirExpr::Var("param_1".to_owned())),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        assert!(remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(
            func.body,
            vec![PreHirStmt::Return(
                Some(PreHirExpr::Var("param_1".to_owned())),
                Default::default()
            )]
        );
    }

    #[test]
    fn removes_arm32_uvar_stack_alias_callee_saved_scaffold() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("uVar0".to_owned()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Sub,
                        lhs: Box::new(PreHirExpr::Var("sp".to_owned())),
                        rhs: Box::new(PreHirExpr::Const(4, u32_ty())),
                        ty: u32_ty(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(PreHirExpr::Var("uVar0".to_owned())),
                        ty: u32_ty(),
                    },
                    rhs: PreHirExpr::Var("lr".to_owned()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("uVar1".to_owned()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Sub,
                        lhs: Box::new(PreHirExpr::Var("uVar0".to_owned())),
                        rhs: Box::new(PreHirExpr::Const(1, u32_ty())),
                        ty: u32_ty(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(PreHirExpr::Var("uVar1".to_owned())),
                        ty: u32_ty(),
                    },
                    rhs: PreHirExpr::Var("r11".to_owned()),
                },
                PreHirStmt::Return(
                    Some(PreHirExpr::Var("param_1".to_owned())),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        assert!(remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(
            func.body,
            vec![PreHirStmt::Return(
                Some(PreHirExpr::Var("param_1".to_owned())),
                Default::default()
            )]
        );
    }

    #[test]
    fn keeps_entry_stack_alias_when_used_after_prefix() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("xVar2".to_owned()),
                    rhs: PreHirExpr::PtrOffset {
                        base: Box::new(PreHirExpr::Var("sp".to_owned())),
                        offset: 16,
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(PreHirExpr::Var("xVar2".to_owned())),
                        ty: u64_ty(),
                    },
                    rhs: PreHirExpr::Var("x20".to_owned()),
                },
                PreHirStmt::Expr(PreHirExpr::Var("xVar2".to_owned()), Default::default()),
            ],
            ..Default::default()
        };

        assert!(!remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(func.body.len(), 3);
    }

    #[test]
    fn removes_contiguous_entry_stack_slot_callee_saved_saves() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("home_0".to_owned()),
                    rhs: PreHirExpr::Var("r15".to_owned()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("home_0".to_owned()),
                    rhs: PreHirExpr::Var("param_1".to_owned()),
                },
                PreHirStmt::Return(None, Default::default()),
            ],
            ..Default::default()
        };

        assert!(remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(
            func.body,
            vec![PreHirStmt::Return(None, Default::default())]
        );
    }

    #[test]
    fn keeps_live_stack_slot_initializers_after_callee_saved_prefix() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("home_0".to_owned()),
                    rhs: PreHirExpr::Var("r15".to_owned()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("local_8".to_owned()),
                    rhs: PreHirExpr::Var("param_1".to_owned()),
                },
                PreHirStmt::Return(
                    Some(PreHirExpr::Var("local_8".to_owned())),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        assert!(remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(func.body.len(), 2);
        assert!(matches!(
            &func.body[0],
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(lhs),
                rhs: PreHirExpr::Var(rhs), .. } if lhs == "local_8" && rhs == "param_1"
        ));
    }

    /// The stores left of `stores` in a PowerPC64 function that then runs
    /// `local_18 = read`.
    fn entry_stores_left(stores: &[(&str, &str)], read: PreHirExpr) -> Vec<String> {
        // The slots lie in the order of `stores`, above `local_18`.
        let slots = std::iter::once("local_18").chain(stores.iter().map(|(slot, _)| *slot));
        let locals = slots.zip(0i64..).map(|(name, index)| PreHirBinding {
            name: name.to_owned(),
            ty: u64_ty(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::StackOffset(40 + 8 * index)),
            initializer: None,
        });
        let saves = stores.iter().map(|&(slot, value)| {
            let value = match value.strip_prefix('&') {
                Some(local) => PreHirExpr::AddressOfLocal(local.to_owned()),
                None => PreHirExpr::Var(value.to_owned()),
            };
            spill_assign(slot, value)
        });
        let returned = PreHirExpr::Var("local_18".to_owned());
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::PowerPc64, None),
            name: "f".to_owned(),
            int_param_offsets: (0..8).map(|index| 0x18 + 8 * index).collect(),
            locals: locals.collect(),
            body: saves
                .chain([
                    PreHirStmt::Label("body".to_owned()),
                    spill_assign("local_18", read),
                    PreHirStmt::Return(Some(returned), Default::default()),
                ])
                .collect(),
            ..Default::default()
        };
        assert!(remove_entry_stack_scaffold_stores(&mut func));
        let left = func.body.iter().filter_map(entry_stack_slot_scaffold_name);
        left.filter(|slot| *slot != "local_18")
            .map(str::to_owned)
            .collect()
    }

    /// `std r31,-8(r1); std r4,104(r31); ...; std r10,152(r31);
    /// addi r9,r31,104`: a variadic function saves its argument registers in a
    /// row and reads them through a pointer to the first. No statement names
    /// the later slots.
    #[test]
    fn keeps_the_register_save_area_that_an_address_reaches() {
        let saves = [
            ("local_48", "r31"),
            ("local_a8", "param_2"),
            ("local_b0", "param_3"),
            ("local_b8", "param_4"),
            ("local_c0", "param_5"),
            ("local_c8", "param_6"),
            ("local_d0", "param_7"),
            ("local_d8", "param_8"),
        ];
        let first = || PreHirExpr::AddressOfLocal("local_a8".to_owned());
        let names: Vec<&str> = saves[1..].iter().map(|(slot, _)| *slot).collect();
        assert_eq!(entry_stores_left(&saves, first()), names);

        // With no address taken the same saves are read by nothing.
        let unread = PreHirExpr::Var("param_1".to_owned());
        assert!(entry_stores_left(&saves, unread).is_empty());

        // Saves that stop short of the last register are no save area. Only
        // the addressed one has a reader.
        assert_eq!(entry_stores_left(&saves[..4], first()), ["local_a8"]);
    }

    /// `x = a; p = &x;` at -O0: the parameter's own spill, the local copied
    /// from it and the pointer to that all belong to the entry prefix.
    #[test]
    fn keeps_an_addressed_local_and_the_spill_it_copies() {
        let saves = [
            ("local_48", "r31"),
            ("local_24", "param_1"),
            ("local_1c", "local_24"),
            ("local_50", "&local_1c"),
        ];
        let pointer = PreHirExpr::Var("local_50".to_owned());
        assert_eq!(
            entry_stores_left(&saves, pointer),
            ["local_24", "local_1c", "local_50"]
        );
    }

    #[test]
    fn removes_entry_stack_slot_callee_saved_saves_inside_entry_block() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![PreHirStmt::Block(
                vec![
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("home_0".to_owned()),
                        rhs: PreHirExpr::Var("r15".to_owned()),
                    },
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("home_0".to_owned()),
                        rhs: PreHirExpr::Var("param_1".to_owned()),
                    },
                    PreHirStmt::Return(None, Default::default()),
                ]
                .into(),
            )],
            ..Default::default()
        };

        assert!(remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(
            func.body,
            vec![PreHirStmt::Block(
                vec![PreHirStmt::Return(None, Default::default())].into()
            )]
        );
    }

    #[test]
    fn keeps_entry_stack_slot_initializers_without_callee_saved_evidence() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("local_8".to_owned()),
                    rhs: PreHirExpr::Var("param_1".to_owned()),
                },
                PreHirStmt::Return(None, Default::default()),
            ],
            ..Default::default()
        };

        assert!(!remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(func.body.len(), 2);
    }

    #[test]
    fn keeps_a_stack_slot_initializer_read_after_the_enclosing_block() {
        // Every other test here uses a flat body, so none of them reach the
        // recursion into a leading `Block` -- which is where the liveness
        // guard used to see only that block's own remainder. Real ARM Thumb
        // shape: `push {lr}` is the scaffold evidence, the parameter spill
        // follows it inside the entry block, and the spill's only reads are
        // statements *after* that block.
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "spill_then_use_after_block".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                PreHirStmt::Block(std::rc::Rc::new(vec![
                    scaffold_store("sp", "lr"),
                    spill_assign("local_6", PreHirExpr::Var("param_2".to_owned())),
                ])),
                PreHirStmt::Expr(
                    PreHirExpr::Call {
                        origin: None,
                        target: "callee".to_owned(),
                        args: vec![PreHirExpr::Var("local_6".to_owned())],
                        ty: u64_ty(),
                    },
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        remove_entry_stack_scaffold_stores(&mut func);

        let PreHirStmt::Block(inner) = &func.body[0] else {
            panic!("expected the leading block to survive: {:?}", func.body);
        };
        assert!(
            inner.iter().any(|stmt| matches!(
                stmt,
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    ..
                } if name == "local_6"
            )),
            "local_6 is read after the block, so its initializer must stay: {inner:?}"
        );
    }

    #[test]
    fn keeps_non_entry_and_non_scaffold_stores() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                PreHirStmt::Expr(PreHirExpr::Const(1, u64_ty()), Default::default()),
                scaffold_store("var_20", "var_38"),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(PreHirExpr::Var("param_1".to_owned())),
                        ty: u64_ty(),
                    },
                    rhs: PreHirExpr::Var("param_2".to_owned()),
                },
            ],
            ..Default::default()
        };

        assert!(!remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(func.body.len(), 3);
    }

    // ── Orphaned stack-slot epilogue restore tests ─────────────────────────────

    fn slot_restore(reg: &str, slot: &str) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(reg.to_owned()),
            rhs: PreHirExpr::Var(slot.to_owned()),
        }
    }

    #[test]
    fn removes_orphaned_slot_epilogue_restore_with_uppercase_register() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "fill_matrix".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                PreHirStmt::Expr(PreHirExpr::Const(42, u64_ty()), Default::default()),
                slot_restore("RDI", "home_0"),
                PreHirStmt::Return(None, Default::default()),
            ],
            locals: vec![PreHirBinding {
                name: "home_0".to_owned(),
                ty: u64_ty(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            ..Default::default()
        };

        assert!(remove_callee_save_prologue_epilogue(&mut func));
        assert_eq!(
            func.body.len(),
            2,
            "uppercase register restore should be removed"
        );
        assert!(!func.locals.iter().any(|b| b.name == "home_0"));
    }

    #[test]
    fn removes_orphaned_slot_epilogue_restore_when_no_definition() {
        // home_0 has no definition — its prologue save was already stripped.
        // `rbx = home_0` is an orphaned epilogue restore and should be removed.
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                PreHirStmt::Expr(PreHirExpr::Const(42, u64_ty()), Default::default()),
                slot_restore("rbx", "home_0"),
                PreHirStmt::Return(None, Default::default()),
            ],
            locals: vec![PreHirBinding {
                name: "home_0".to_owned(),
                ty: u64_ty(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            ..Default::default()
        };

        assert!(remove_callee_save_prologue_epilogue(&mut func));
        assert_eq!(func.body.len(), 2, "orphaned restore should be removed");
        assert!(
            !func.locals.iter().any(|b| b.name == "home_0"),
            "home_0 local should be removed"
        );
    }

    #[test]
    fn removes_multiple_orphaned_slot_restores() {
        // Both home_0 and home_8 have no definitions (prologue saves stripped).
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                PreHirStmt::Expr(PreHirExpr::Const(1, u64_ty()), Default::default()),
                slot_restore("rbx", "home_0"),
                slot_restore("rsi", "home_8"),
                PreHirStmt::Return(None, Default::default()),
            ],
            locals: vec![
                PreHirBinding {
                    name: "home_0".to_owned(),
                    ty: u64_ty(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
                PreHirBinding {
                    name: "home_8".to_owned(),
                    ty: u64_ty(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
            ],
            ..Default::default()
        };

        assert!(remove_callee_save_prologue_epilogue(&mut func));
        assert_eq!(
            func.body.len(),
            2,
            "both orphaned restores should be removed"
        );
        assert!(func.locals.is_empty(), "home locals should be removed");
    }

    #[test]
    fn keeps_slot_restore_when_slot_has_definition() {
        // home_0 IS defined in the body — not orphaned, must NOT be removed.
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("home_0".to_owned()),
                    rhs: PreHirExpr::Var("param_1".to_owned()),
                },
                slot_restore("rbx", "home_0"),
                PreHirStmt::Return(None, Default::default()),
            ],
            locals: vec![PreHirBinding {
                name: "home_0".to_owned(),
                ty: u64_ty(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            ..Default::default()
        };

        assert!(!remove_callee_save_prologue_epilogue(&mut func));
        assert_eq!(
            func.body.len(),
            3,
            "slot restore with live definition must be kept"
        );
    }

    #[test]
    fn removes_orphaned_slot_restore_inside_nested_block() {
        // Orphaned restores inside nested blocks are also removed.
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Const(1, u64_ty()),
                    then_body: vec![slot_restore("rsi", "home_0")].into(),
                    else_body: vec![].into(),
                },
                PreHirStmt::Return(None, Default::default()),
            ],
            locals: vec![PreHirBinding {
                name: "home_0".to_owned(),
                ty: u64_ty(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            ..Default::default()
        };

        assert!(remove_callee_save_prologue_epilogue(&mut func));
        if let PreHirStmt::If { then_body, .. } = &func.body[0] {
            assert!(
                then_body.is_empty(),
                "orphaned restore inside if-branch should be removed"
            );
        }
    }

    // ── remove_dead_callee_saved_param_loads ──────────────────────────────────

    fn assign_var(lhs: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(lhs.to_owned()),
            rhs,
        }
    }

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_owned())
    }

    #[test]
    fn removes_dead_undeclared_callee_saved_assignment() {
        // rbx = param_3  but rbx has no binding and is never read → remove.
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                assign_var("rbx", var("param_3")),
                PreHirStmt::Return(None, Default::default()),
            ],
            locals: vec![], // rbx has no PreHirBinding
            ..Default::default()
        };

        assert!(remove_callee_save_prologue_epilogue(&mut func));
        assert_eq!(
            func.body,
            vec![PreHirStmt::Return(None, Default::default())]
        );
    }

    #[test]
    fn keeps_live_callee_saved_assignment_that_is_read() {
        // rsi = param_2, but rsi IS read in the condition → keep.
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                assign_var("rsi", var("param_2")),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: var("rsi"),
                    then_body: vec![PreHirStmt::Return(None, Default::default())].into(),
                    else_body: vec![].into(),
                },
            ],
            locals: vec![], // undeclared but has reads
            ..Default::default()
        };

        assert!(!remove_callee_save_prologue_epilogue(&mut func));
        assert_eq!(func.body.len(), 2, "live assignment must not be removed");
    }

    #[test]
    fn removes_declared_callee_saved_assignment_when_dead() {
        // rbx = param_3, rbx IS declared in locals but is never read.
        // The new strategy: 0 rvalue uses → remove assignment AND binding.
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                assign_var("rbx", var("param_3")),
                PreHirStmt::Return(None, Default::default()),
            ],
            locals: vec![PreHirBinding {
                name: "rbx".to_owned(),
                ty: u64_ty(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            ..Default::default()
        };

        assert!(remove_callee_save_prologue_epilogue(&mut func));
        assert_eq!(
            func.body,
            vec![PreHirStmt::Return(None, Default::default())],
            "dead assignment removed"
        );
        assert!(
            func.locals.is_empty(),
            "dead binding also removed from locals"
        );
    }

    #[test]
    fn removes_declared_dead_callee_saved_assignment_already_deleted_by_prior_pass() {
        // rbx has already been deleted from body, but remains in locals.
        // It has 0 rvalue uses and should be pruned.
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "fill_matrix".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![PreHirStmt::Return(None, Default::default())],
            locals: vec![PreHirBinding {
                name: "rbx".to_owned(),
                ty: u64_ty(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            ..Default::default()
        };

        assert!(remove_dead_callee_saved_param_loads(&mut func));
        assert!(
            func.locals.is_empty(),
            "rbx local should be removed even if assignment was already deleted"
        );
    }

    #[test]
    fn keeps_sysv_rdi_rsi_entry_stores() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::SystemVAmd64, None),
            name: "sysv_func".to_owned(),
            calling_convention: CallingConvention::SystemVAmd64,
            body: vec![
                spill_assign("home_slot_1", PreHirExpr::Var("rdi".to_owned())),
                spill_assign("home_slot_2", PreHirExpr::Var("rsi".to_owned())),
                PreHirStmt::Return(None, Default::default()),
            ],
            ..Default::default()
        };
        assert!(!remove_entry_stack_scaffold_stores(&mut func));
        assert_eq!(
            func.body.len(),
            3,
            "rdi/rsi are parameters under SysV AMD64"
        );
    }

    #[test]
    fn preserves_side_effects_when_removing_dead_callee_saved_assignment() {
        let call_expr = PreHirExpr::Call {
            origin: None,
            target: "foo".to_owned(),
            args: vec![],
            ty: u64_ty(),
        };
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test_call".to_owned(),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("rbx".to_owned()),
                    rhs: call_expr.clone(),
                },
                PreHirStmt::Return(None, Default::default()),
            ],
            locals: vec![reg_binding("rbx")],
            ..Default::default()
        };
        assert!(remove_dead_callee_saved_param_loads(&mut func));
        assert_eq!(
            func.body,
            vec![
                PreHirStmt::Expr(call_expr, Default::default()),
                PreHirStmt::Return(None, Default::default())
            ],
            "call side effect must be preserved as an Expr statement"
        );
    }

    #[test]
    fn keeps_unoverwritten_entry_register_spill() {
        let mut func = PreHirFunction {
            abi_register_names: facts_for(CallingConvention::WindowsX64, None),
            name: "test_unoverwritten".to_owned(),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("local_8".to_owned()),
                    rhs: PreHirExpr::Var("rbp".to_owned()),
                },
                PreHirStmt::Return(None, Default::default()),
            ],
            locals: vec![reg_binding("local_8"), reg_binding("rbp")],
            ..Default::default()
        };
        assert!(
            !remove_entry_register_spills(&mut func),
            "unoverwritten spill must not be removed"
        );
        assert_eq!(func.body.len(), 2);
    }
}
