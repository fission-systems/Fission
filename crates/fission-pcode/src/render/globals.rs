//! Global symbol recovery before print (name aliases / pointer sugar).
//!
//! Mutates the structured tree for presentation of known globals only.
//! Does not perform semantic recovery beyond address→name rewrites.
//!
//! Constant addresses with no symbol are spelled at print time, not here
//! ([`address_names`], [`address_constants`]): the tree keeps its accesses.

use super::{HirExpr, HirFunction, HirLValue, HirStmt, MlilPreviewOptions};
use fission_midend_core::ir::NirType;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// On-demand view of known globals and shadowed local/parameter/function names.
///
/// Resolving global symbols lazily avoids cloning and sorting the entire
/// binary's global symbol table (`O(G log G)`) for every decompiled function.
struct GlobalsView<'a> {
    raw_names: &'a HashMap<u64, String>,
    raw_sizes: &'a HashMap<u64, u64>,
    shadowed: FxHashSet<&'a str>,
    size_cache: FxHashMap<String, Option<u64>>,
    has_any_valid: Option<bool>,
}

impl<'a> GlobalsView<'a> {
    fn new(
        fn_name: &'a str,
        params: &'a [crate::midend::NirBinding],
        locals: &'a [crate::midend::NirBinding],
        options: &'a MlilPreviewOptions,
    ) -> Self {
        let mut shadowed = FxHashSet::with_capacity_and_hasher(
            1 + params.len() + locals.len(),
            Default::default(),
        );
        shadowed.insert(fn_name);
        for binding in params {
            shadowed.insert(binding.name.as_str());
        }
        for binding in locals {
            shadowed.insert(binding.name.as_str());
        }
        Self {
            raw_names: &options.global_names,
            raw_sizes: &options.global_sizes,
            shadowed,
            size_cache: FxHashMap::default(),
            has_any_valid: None,
        }
    }

    #[inline]
    fn is_valid_unshadowed(&self, name: &str) -> bool {
        is_c_identifier(name) && !self.shadowed.contains(name)
    }

    #[inline]
    fn get_name_at(&mut self, addr: u64) -> Option<String> {
        let name = self.raw_names.get(&addr)?;
        if self.is_valid_unshadowed(name) {
            self.has_any_valid = Some(true);
            Some(name.clone())
        } else {
            None
        }
    }

    fn any_valid_global(&mut self) -> bool {
        if let Some(cached) = self.has_any_valid {
            return cached;
        }
        let valid = self
            .raw_names
            .values()
            .any(|name| self.is_valid_unshadowed(name));
        self.has_any_valid = Some(valid);
        valid
    }

    fn size_for_name(&mut self, name: &str) -> Option<u64> {
        if self.raw_sizes.is_empty() {
            return None;
        }
        if let Some(&cached) = self.size_cache.get(name) {
            return cached;
        }
        // Several globals can share a name (file-scope statics of different
        // translation units), and a name-keyed map keeps the highest-addressed
        // valid entry deterministically, matching ascending address-order
        // insertion.
        let mut best_addr: Option<u64> = None;
        let mut best_size: Option<u64> = None;
        if self.is_valid_unshadowed(name) {
            for (&addr, entry_name) in self.raw_names {
                if entry_name == name
                    && let Some(&size) = self.raw_sizes.get(&addr)
                    && best_addr.is_none_or(|prev| addr > prev)
                {
                    best_addr = Some(addr);
                    best_size = Some(size);
                }
            }
        }
        self.size_cache.insert(name.to_string(), best_size);
        best_size
    }

    /// A name is the whole object: an access of another width through its
    /// address stays an access through its address. `*(uint *)&g` on an
    /// 8-byte `g` reads or writes 4 bytes; `g` would be all 8.
    fn names_whole_object(&mut self, name: &str, access: &NirType) -> bool {
        let Some(width) = super::printer::type_byte_size(access) else {
            return true;
        };
        match self.size_for_name(name) {
            Some(size) => size == u64::from(width),
            None => true,
        }
    }
}

pub(crate) fn recover_global_symbol_accesses(hir: &mut HirFunction, options: &MlilPreviewOptions) {
    if !options.global_names.is_empty() {
        let mut globals = GlobalsView::new(&hir.name, &hir.params, &hir.locals, options);
        let mut aliases = FxHashMap::default();
        recover_global_symbol_accesses_in_stmts(&mut hir.body, &mut globals, &mut aliases);
    }
}

/// The name of an unsymbolized global: `DAT_` and its address in lowercase
/// hex without padding. The builder spells a direct RAM varnode the same way
/// (`lower_expr.rs`), so both routes print one name for one address, and the
/// declaration pass already treats it as file scope
/// ([`super::layered::is_address_named_global`]).
pub(crate) fn unsymbolized_global_name(address: u64) -> String {
    format!("DAT_{address:x}")
}

/// How the printer spells constant addresses: the accesses it prints as a
/// named global, and the other address constants it prints in hex.
///
/// Spelling only. The tree keeps its loads and stores through the constant,
/// so presentation, the verifier and the other language emitters see exactly
/// the program they saw before the name existed; the C printer substitutes the
/// name where it prints the access, and the caller declares it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct AddressSpelling {
    /// Address -> the name and type its accesses print as.
    pub names: BTreeMap<u64, (String, NirType)>,
    /// Constants printed in hex ([`address_constants`]).
    pub hex: BTreeSet<u64>,
}

impl AddressSpelling {
    /// The name an access of type `ty` through `ptr` prints as, if any.
    pub(crate) fn access_name(&self, ptr: &HirExpr, ty: &NirType) -> Option<&str> {
        if self.names.is_empty() {
            return None;
        }
        let (name, declared) = self.names.get(&constant_address(ptr)?)?;
        (declared == ty).then_some(name.as_str())
    }
}

/// Name a load or store through a constant address with no symbol:
/// `*(uint *)(4199296)` prints as `DAT_401380`, declared at file scope with
/// the access type.
///
/// A rename only, so it must say what the dereference said. It is taken for
/// an address only when
/// - the whole access lies in a section the loader mapped;
/// - every access through that address in the function has one scalar type,
///   because the declaration has one type;
/// - its bytes overlap no other constant-address access in the function and
///   no global the function already declares (`declared`: symbols, and the
///   builder's own `DAT_`/`tmp_` names), since distinct C objects do not
///   alias and the overlapping access would no longer visibly share them;
/// - no symbol starts inside it and no sized symbol covers it -- that access
///   belongs to the named object (or not to a single one), which says more
///   than an address;
/// - the name is not a parameter's, a symbol's, or a local's or declared
///   global's of another type (the builder's binding for the same RAM, of
///   the same type, is the same object and prints the same name);
/// - the function spells the address nowhere else. An address that is also
///   added to, passed or stored is the base of more than the one object the
///   declaration would claim (`*(uchar *)a` next to `a + i`), so it stays a
///   number there and here, printed in hex ([`address_constants`]).
///
/// An address used only in those other ways is left as it is: nothing in
/// that use says it is the address of one object of one type.
pub(crate) fn address_names(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    declared: &BTreeMap<String, NirType>,
) -> BTreeMap<u64, (String, NirType)> {
    if options.sections.is_empty() {
        return BTreeMap::new();
    }
    let pointer_size = u64::from(options.pointer_size.max(1));
    let width_of = |ty: &NirType| -> Option<u64> {
        match ty {
            NirType::Ptr(_) => Some(pointer_size),
            NirType::Bool | NirType::Int { .. } | NirType::Float { .. } | NirType::Vector(_) => {
                super::printer::type_byte_size(ty).map(u64::from)
            }
            NirType::Aggregate { .. } | NirType::Unknown => None,
        }
    };

    // Every constant-address access: its type, or `None` once two disagree,
    // and how many accesses spell it. How often the function spells each
    // address at all: more than its accesses means it is also a number.
    let mut accesses: BTreeMap<u64, Option<NirType>> = BTreeMap::new();
    let mut access_counts: BTreeMap<u64, usize> = BTreeMap::new();
    let mut constants: BTreeMap<u64, usize> = BTreeMap::new();
    let mut record = |expr: &HirExpr| match expr {
        HirExpr::Load { ptr, ty } => {
            if let Some(address) = constant_address(ptr) {
                accesses
                    .entry(address)
                    .and_modify(|known| {
                        if known.as_ref() != Some(ty) {
                            *known = None;
                        }
                    })
                    .or_insert_with(|| Some(ty.clone()));
                *access_counts.entry(address).or_default() += 1;
            }
        }
        HirExpr::Const(value, _) => {
            if let Ok(address) = u64::try_from(*value) {
                *constants.entry(address).or_default() += 1;
            }
        }
        // A sum of constants spells the address it adds up to; its terms
        // still count as spellings of their own values.
        HirExpr::Binary {
            op: super::HirBinaryOp::Add,
            ..
        } => {
            if let Some(address) = constant_address(expr) {
                *constants.entry(address).or_default() += 1;
            }
        }
        _ => {}
    };
    for binding in &hir.locals {
        if let Some(initializer) = &binding.initializer {
            super::lang::for_each_expr(initializer, &mut record);
        }
    }
    for_each_stmt_expr(&hir.body, &mut record);
    if accesses.is_empty() {
        return BTreeMap::new();
    }

    // Byte ranges of every access, typed or not, for the overlap test. An
    // access of unknown width occupies at least its first byte.
    let ranges: BTreeMap<u64, u64> = accesses
        .iter()
        .map(|(&address, ty)| {
            let width = ty.as_ref().and_then(&width_of).unwrap_or(1);
            (address, address.saturating_add(width))
        })
        .collect();
    let widest = ranges
        .iter()
        .map(|(&start, &stop)| stop - start)
        .max()
        .unwrap_or(1);
    // Accesses that pass every test of their own, as `address -> end`.
    let mut candidates: BTreeMap<u64, u64> = BTreeMap::new();
    for (&address, ty) in &accesses {
        let Some(width) = ty.as_ref().and_then(&width_of) else {
            continue;
        };
        let end = address.saturating_add(width);
        if !options.is_mapped_global(address) || !options.is_mapped_global(end - 1) {
            continue;
        }
        if constants.get(&address) != access_counts.get(&address) {
            continue;
        }
        let overlaps = ranges
            .range(address.saturating_sub(widest - 1)..end)
            .any(|(&start, &stop)| start != address && address < stop);
        if !overlaps {
            candidates.insert(address, end);
        }
    }
    if candidates.is_empty() {
        return BTreeMap::new();
    }

    // The globals the function already declares, by where they live: an
    // address-spelled name by its own address, a symbol by every address
    // the loader gives that name.
    let mut declared_ranges: Vec<(u64, u64, &str)> = Vec::new();
    // The bytes a declaration claims: its type's, and a pointer's worth for
    // an unknown type, which is declared at that width.
    let span = |address: u64, ty: &NirType| {
        let width = match ty {
            NirType::Unknown => pointer_size,
            _ => width_of(ty)
                .or_else(|| super::printer::type_byte_size(ty).map(u64::from))
                .unwrap_or(1),
        }
        .max(1);
        (address, address.saturating_add(width))
    };
    for (name, ty) in declared {
        if let Some(address) = name
            .strip_prefix("DAT_")
            .or_else(|| name.strip_prefix("tmp_"))
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        {
            let (start, stop) = span(address, ty);
            declared_ranges.push((start, stop, name.as_str()));
        }
    }
    // One pass over the symbols: a symbol that starts inside a candidate
    // claims it, as does one whose name a candidate would take; a declared
    // symbol contributes its bytes to the overlap test.
    let candidate_names: BTreeMap<String, u64> = candidates
        .keys()
        .map(|&address| (unsymbolized_global_name(address), address))
        .collect();
    let mut claimed = BTreeSet::new();
    for (&named, name) in &options.global_names {
        if let Some((&address, &end)) = candidates.range(..=named).next_back()
            && named < end
        {
            claimed.insert(address);
        }
        if let Some(&address) = candidate_names.get(name.as_str()) {
            claimed.insert(address);
        }
        if let Some(ty) = declared.get(name.as_str()) {
            let (start, stop) = span(named, ty);
            let stop = options
                .global_sizes
                .get(&named)
                .map_or(stop, |&size| named.saturating_add(size.max(1)));
            declared_ranges.push((start, stop, name.as_str()));
        } else if options
            .global_sizes
            .get(&named)
            .is_none_or(|&size| size == 0)
        {
            // A symbol without a size that this function does not name is
            // still declared by the functions that do, pointer-wide when
            // nothing types it; a `--project` unit holds both declarations,
            // so those bytes are its object here too.
            let stop = named.saturating_add(pointer_size);
            claimed.extend(
                candidates
                    .range(named.saturating_add(1)..stop)
                    .map(|(&address, _)| address),
            );
        }
    }
    for (&base, &size) in &options.global_sizes {
        let stop = base.saturating_add(size);
        if base < stop {
            claimed.extend(
                candidates
                    .range(base + 1..stop)
                    .map(|(&address, _)| address),
            );
        }
    }

    let mut chosen = BTreeMap::new();
    for (&address, &end) in &candidates {
        if claimed.contains(&address) {
            continue;
        }
        let Some(Some(ty)) = accesses.get(&address) else {
            continue;
        };
        let name = unsymbolized_global_name(address);
        if hir.params.iter().any(|binding| binding.name == name)
            || hir
                .locals
                .iter()
                .any(|binding| binding.name == name && binding.ty != *ty)
            || declared.get(&name).is_some_and(|known| known != ty)
        {
            continue;
        }
        // The builder's own name for these bytes, of this type, is this
        // object; any other declared object sharing a byte is not.
        let shares_bytes = declared_ranges.iter().any(|&(start, stop, other)| {
            start < end && address < stop && !(other == name && start == address)
        });
        if shares_bytes {
            continue;
        }
        chosen.insert(address, (name, ty.clone()));
    }
    chosen
}

/// Smallest constant [`address_constants`] considers. Below it a mapped
/// address and a small count, size or mask are too easily the same number:
/// an image mapped at `0x10000` holds `65536` itself.
const MIN_ADDRESS_CONSTANT: u64 = 0x1_0000;

/// Constants `hir` uses as an address of mapped memory, which print in hex
/// (`*(uint *)(0x401380 + i * 4)`, not `4199296 + i * 4`): a radix change,
/// so the printed value and its C type are what they were.
///
/// A constant is taken only from a use that makes it an address: a term of
/// the pointer a load or store dereferences, of a value cast to a pointer
/// type, of a value stored in a pointer-typed variable or returned as the
/// function's pointer result, or of an indirect call's or jump's target -- the terms of
/// a sum, the left of a difference, through casts. The same value then prints in hex wherever the
/// function spells it, so one number does not read two ways. A number used
/// only as a number -- compared, returned, passed, masked -- keeps its
/// decimal spelling, mapped or not: nothing in that use says it is an
/// address, and `x % 65536` is not one.
pub(crate) fn address_constants(hir: &HirFunction, options: &MlilPreviewOptions) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    if options.sections.is_empty() {
        return out;
    }
    let mut record = |expr: &HirExpr| {
        collect_address_terms(expr, &mut |address| {
            if address >= MIN_ADDRESS_CONSTANT && options.is_mapped_global(address) {
                out.insert(address);
            }
        });
    };
    let mut visit = |expr: &HirExpr| match expr {
        HirExpr::Load { ptr, .. } => record(ptr),
        HirExpr::Cast {
            ty: NirType::Ptr(_),
            expr,
        } => record(expr),
        HirExpr::Call { target, args, .. }
            if fission_midend_core::labels::is_transfer_through_pointer(target)
                && !args.is_empty() =>
        {
            record(&args[0])
        }
        _ => {}
    };
    // A value bound to a pointer variable or returned as a pointer: the
    // printer spells the conversion `(T *)(4199296)` when it is not one.
    let pointer_vars: BTreeSet<&str> = hir
        .params
        .iter()
        .chain(&hir.locals)
        .filter(|binding| matches!(binding.ty, NirType::Ptr(_)))
        .map(|binding| binding.name.as_str())
        .collect();
    let returns_pointer = matches!(hir.return_type, NirType::Ptr(_));
    let mut pointer_values: Vec<&HirExpr> = Vec::new();
    for binding in &hir.locals {
        if let Some(initializer) = &binding.initializer {
            if pointer_vars.contains(binding.name.as_str()) {
                pointer_values.push(initializer);
            }
            super::lang::for_each_expr(initializer, &mut visit);
        }
    }
    for_each_stmt_expr(&hir.body, &mut visit);
    collect_pointer_values(
        &hir.body,
        &pointer_vars,
        returns_pointer,
        &mut pointer_values,
    );
    for value in pointer_values {
        record(value);
    }
    out
}

/// The values `stmts` assign to a variable in `pointer_vars`, and the values
/// they return when `returns_pointer`.
fn collect_pointer_values<'a>(
    stmts: &'a [HirStmt],
    pointer_vars: &BTreeSet<&str>,
    returns_pointer: bool,
    out: &mut Vec<&'a HirExpr>,
) {
    let recurse = |body: &'a [HirStmt], out: &mut Vec<&'a HirExpr>| {
        collect_pointer_values(body, pointer_vars, returns_pointer, out)
    };
    for stmt in stmts {
        match stmt {
            HirStmt::Assign {
                lhs: HirLValue::Var(name),
                rhs,
                ..
            } if pointer_vars.contains(name.as_str()) => out.push(rhs),
            HirStmt::Return(Some(expr), _) if returns_pointer => out.push(expr),
            HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
                recurse(body, out)
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                recurse(then_body, out);
                recurse(else_body, out);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    recurse(&case.body, out);
                }
                recurse(default, out);
            }
            HirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    recurse(std::slice::from_ref(&**init), out);
                }
                if let Some(update) = update {
                    recurse(std::slice::from_ref(&**update), out);
                }
                recurse(body, out);
            }
            _ => {}
        }
    }
}

/// The constant terms of an address computation.
fn collect_address_terms(expr: &HirExpr, out: &mut impl FnMut(u64)) {
    match expr {
        HirExpr::Const(value, _) => {
            if let Ok(address) = u64::try_from(*value) {
                out(address);
            }
        }
        HirExpr::Cast { expr, .. } | HirExpr::PtrOffset { base: expr, .. } => {
            collect_address_terms(expr, out)
        }
        HirExpr::Binary {
            op: super::HirBinaryOp::Add,
            lhs,
            rhs,
            ..
        } => {
            collect_address_terms(lhs, out);
            collect_address_terms(rhs, out);
        }
        HirExpr::Binary {
            op: super::HirBinaryOp::Sub,
            lhs,
            ..
        } => collect_address_terms(lhs, out),
        _ => {}
    }
}

/// Every expression in `stmts`, lvalue pointers included, outer first.
fn for_each_stmt_expr(stmts: &[HirStmt], visit: &mut impl FnMut(&HirExpr)) {
    use super::lang::for_each_expr;
    for stmt in stmts {
        match stmt {
            HirStmt::Assign { lhs, rhs, .. } => {
                match lhs {
                    HirLValue::Deref { ptr, ty } => {
                        // A store dereferences its pointer as a load does.
                        visit(&HirExpr::Load {
                            ptr: ptr.clone(),
                            ty: ty.clone(),
                        });
                        for_each_expr(ptr, visit);
                    }
                    HirLValue::Index { base, index, .. } => {
                        for_each_expr(base, visit);
                        for_each_expr(index, visit);
                    }
                    HirLValue::FieldAccess { base, .. } => for_each_expr(base, visit),
                    HirLValue::Var(_) => {}
                }
                for_each_expr(rhs, visit);
            }
            HirStmt::Expr(expr, _) | HirStmt::Return(Some(expr), _) => for_each_expr(expr, visit),
            HirStmt::VaStart { va_list, .. } => for_each_expr(va_list, visit),
            HirStmt::Block(body) => for_each_stmt_expr(body, visit),
            HirStmt::While { cond, body, .. } | HirStmt::DoWhile { body, cond, .. } => {
                for_each_expr(cond, visit);
                for_each_stmt_expr(body, visit);
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                for_each_expr(expr, visit);
                for case in cases {
                    for_each_stmt_expr(&case.body, visit);
                }
                for_each_stmt_expr(default, visit);
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                for_each_expr(cond, visit);
                for_each_stmt_expr(then_body, visit);
                for_each_stmt_expr(else_body, visit);
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    for_each_stmt_expr(std::slice::from_ref(&**init), visit);
                }
                if let Some(cond) = cond {
                    for_each_expr(cond, visit);
                }
                if let Some(update) = update {
                    for_each_stmt_expr(std::slice::from_ref(&**update), visit);
                }
                for_each_stmt_expr(body, visit);
            }
            HirStmt::Return(None, _)
            | HirStmt::Label(_)
            | HirStmt::Goto(_)
            | HirStmt::Break
            | HirStmt::Continue => {}
        }
    }
}

/// The address a pointer expression spells when it is a constant, through
/// any casts that keep its value and through a sum of constants (an AArch64
/// `adrp` page plus its low offset, `*(uint *)(0x220000 + 0x438)`), when the
/// sum fits its type without wrapping.
pub(crate) fn constant_address(ptr: &HirExpr) -> Option<u64> {
    let fits = |address: u64, ty: &NirType| match ty {
        NirType::Int { bits, .. } if *bits < 64 => (address >> bits == 0).then_some(address),
        NirType::Int { .. } | NirType::Ptr(_) => Some(address),
        _ => None,
    };
    match ptr {
        HirExpr::Const(value, _) => u64::try_from(*value).ok(),
        HirExpr::Cast { ty, expr } => fits(constant_address(expr)?, ty),
        HirExpr::Binary {
            op: super::HirBinaryOp::Add,
            lhs,
            rhs,
            ty,
        } => fits(
            constant_address(lhs)?.checked_add(constant_address(rhs)?)?,
            ty,
        ),
        _ => None,
    }
}

fn recover_global_symbol_accesses_in_stmts(
    stmts: &mut [HirStmt],
    globals: &mut GlobalsView<'_>,
    aliases: &mut FxHashMap<String, String>,
) {
    for stmt in stmts {
        match stmt {
            HirStmt::Assign { lhs, rhs, .. } => {
                recover_global_symbol_accesses_in_expr(rhs, globals, aliases);
                recover_global_symbol_accesses_in_lvalue(lhs, globals, aliases);
                if let HirLValue::Var(name) = lhs {
                    if let Some(global_name) = global_pointer_alias(rhs, globals) {
                        aliases.insert(name.clone(), global_name);
                    } else {
                        aliases.remove(name.as_str());
                    }
                }
            }
            HirStmt::Expr(expr, _) | HirStmt::Return(Some(expr), _) => {
                recover_global_symbol_accesses_in_expr(expr, globals, aliases);
            }
            HirStmt::VaStart { va_list, .. } => {
                recover_global_symbol_accesses_in_expr(va_list, globals, aliases);
            }
            HirStmt::Block(body) => {
                recover_global_symbol_accesses_in_stmts(body, globals, aliases);
            }
            HirStmt::While { cond, body, .. } => {
                forget_aliases_if_entered_by_label(body, aliases);
                let mut loop_aliases = if aliases.is_empty() {
                    FxHashMap::default()
                } else {
                    let mut assigned = FxHashSet::default();
                    collect_assigned_vars_in_stmts(body, &mut assigned);
                    let mut map = aliases.clone();
                    map.retain(|name, _| !assigned.contains(name.as_str()));
                    aliases.retain(|name, _| !assigned.contains(name.as_str()));
                    map
                };
                recover_global_symbol_accesses_in_expr(cond, globals, &loop_aliases);
                recover_global_symbol_accesses_in_stmts(body, globals, &mut loop_aliases);
            }
            HirStmt::DoWhile { body, cond, .. } => {
                forget_aliases_if_entered_by_label(body, aliases);
                let mut loop_aliases = if aliases.is_empty() {
                    FxHashMap::default()
                } else {
                    let mut assigned = FxHashSet::default();
                    collect_assigned_vars_in_stmts(body, &mut assigned);
                    let mut map = aliases.clone();
                    map.retain(|name, _| !assigned.contains(name.as_str()));
                    aliases.retain(|name, _| !assigned.contains(name.as_str()));
                    map
                };
                recover_global_symbol_accesses_in_stmts(body, globals, &mut loop_aliases);
                recover_global_symbol_accesses_in_expr(cond, globals, &loop_aliases);
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                recover_global_symbol_accesses_in_expr(expr, globals, aliases);
                if cases.iter().any(|case| stmts_contain_label(&case.body))
                    || stmts_contain_label(default)
                {
                    aliases.clear();
                }
                if aliases.is_empty() {
                    let mut case_aliases = FxHashMap::default();
                    for case in cases {
                        case_aliases.clear();
                        recover_global_symbol_accesses_in_stmts(
                            &mut case.body,
                            globals,
                            &mut case_aliases,
                        );
                    }
                    case_aliases.clear();
                    recover_global_symbol_accesses_in_stmts(default, globals, &mut case_aliases);
                } else {
                    let mut all_assigned = FxHashSet::default();
                    let mut fallthrough_assigned = FxHashSet::default();
                    for case in cases {
                        let mut case_assigned = FxHashSet::default();
                        collect_assigned_vars_in_stmts(&case.body, &mut case_assigned);
                        let mut case_aliases = aliases.clone();
                        case_aliases
                            .retain(|name, _| !fallthrough_assigned.contains(name.as_str()));
                        recover_global_symbol_accesses_in_stmts(
                            &mut case.body,
                            globals,
                            &mut case_aliases,
                        );
                        all_assigned.extend(case_assigned.iter().cloned());
                        if stmts_end_unconditionally(&case.body) {
                            fallthrough_assigned.clear();
                        } else {
                            fallthrough_assigned.extend(case_assigned);
                        }
                    }
                    collect_assigned_vars_in_stmts(default, &mut all_assigned);
                    let mut default_aliases = aliases.clone();
                    default_aliases.retain(|name, _| !fallthrough_assigned.contains(name.as_str()));
                    recover_global_symbol_accesses_in_stmts(default, globals, &mut default_aliases);
                    aliases.retain(|name, _| !all_assigned.contains(name.as_str()));
                }
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                recover_global_symbol_accesses_in_expr(cond, globals, aliases);
                if aliases.is_empty() {
                    let mut then_aliases = FxHashMap::default();
                    let mut else_aliases = FxHashMap::default();
                    recover_global_symbol_accesses_in_stmts(then_body, globals, &mut then_aliases);
                    recover_global_symbol_accesses_in_stmts(else_body, globals, &mut else_aliases);
                } else {
                    let mut then_aliases = aliases.clone();
                    let mut else_aliases = aliases.clone();
                    recover_global_symbol_accesses_in_stmts(then_body, globals, &mut then_aliases);
                    recover_global_symbol_accesses_in_stmts(else_body, globals, &mut else_aliases);
                    aliases.retain(|name, global| {
                        then_aliases
                            .get(name.as_str())
                            .is_some_and(|then_global| then_global == global)
                            && else_aliases
                                .get(name.as_str())
                                .is_some_and(|else_global| else_global == global)
                    });
                }
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init.as_mut() {
                    recover_global_symbol_accesses_in_stmts(
                        std::slice::from_mut(init),
                        globals,
                        aliases,
                    );
                }
                if update.as_deref().is_some_and(stmt_contains_label) {
                    aliases.clear();
                }
                forget_aliases_if_entered_by_label(body, aliases);
                if aliases.is_empty() {
                    let mut loop_aliases = FxHashMap::default();
                    if let Some(cond) = cond {
                        recover_global_symbol_accesses_in_expr(cond, globals, &loop_aliases);
                    }
                    if let Some(update) = update.as_mut() {
                        let mut update_aliases = FxHashMap::default();
                        recover_global_symbol_accesses_in_stmts(
                            std::slice::from_mut(update),
                            globals,
                            &mut update_aliases,
                        );
                    }
                    recover_global_symbol_accesses_in_stmts(body, globals, &mut loop_aliases);
                } else {
                    let mut assigned = FxHashSet::default();
                    if let Some(update) = update.as_deref() {
                        collect_assigned_vars_in_stmt(update, &mut assigned);
                    }
                    collect_assigned_vars_in_stmts(body, &mut assigned);
                    let mut loop_aliases = aliases.clone();
                    loop_aliases.retain(|name, _| !assigned.contains(name.as_str()));
                    if let Some(cond) = cond {
                        recover_global_symbol_accesses_in_expr(cond, globals, &loop_aliases);
                    }
                    if let Some(update) = update.as_mut() {
                        let mut update_aliases = loop_aliases.clone();
                        recover_global_symbol_accesses_in_stmts(
                            std::slice::from_mut(update),
                            globals,
                            &mut update_aliases,
                        );
                    }
                    recover_global_symbol_accesses_in_stmts(body, globals, &mut loop_aliases);
                    aliases.retain(|name, _| !assigned.contains(name.as_str()));
                }
            }
            // A goto can reach a label with any binding, so no alias made
            // before the label holds after it.
            HirStmt::Label(_) => aliases.clear(),
            HirStmt::Return(None, _) | HirStmt::Goto(_) | HirStmt::Break | HirStmt::Continue => {}
        }
    }
}

/// A goto into a loop or `switch` body skips the entry those constructs
/// assume: it reaches the label with whatever bindings the goto had, the loop
/// back edge carries them to the top of the body, and the exit carries them to
/// the statements after the construct. Forget every alias before such a body.
fn forget_aliases_if_entered_by_label(body: &[HirStmt], aliases: &mut FxHashMap<String, String>) {
    if stmts_contain_label(body) {
        aliases.clear();
    }
}

fn stmts_contain_label(stmts: &[HirStmt]) -> bool {
    stmts.iter().any(stmt_contains_label)
}

fn stmt_contains_label(stmt: &HirStmt) -> bool {
    match stmt {
        HirStmt::Label(_) => true,
        HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
            stmts_contain_label(body)
        }
        HirStmt::If {
            then_body,
            else_body,
            ..
        } => stmts_contain_label(then_body) || stmts_contain_label(else_body),
        HirStmt::For {
            init, update, body, ..
        } => {
            init.as_deref().is_some_and(stmt_contains_label)
                || update.as_deref().is_some_and(stmt_contains_label)
                || stmts_contain_label(body)
        }
        HirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|case| stmts_contain_label(&case.body)) || stmts_contain_label(default)
        }
        HirStmt::Assign { .. }
        | HirStmt::Expr(_, _)
        | HirStmt::Return(_, _)
        | HirStmt::VaStart { .. }
        | HirStmt::Goto(_)
        | HirStmt::Break
        | HirStmt::Continue => false,
    }
}

fn recover_global_symbol_accesses_in_lvalue(
    lvalue: &mut HirLValue,
    globals: &mut GlobalsView<'_>,
    aliases: &FxHashMap<String, String>,
) {
    match lvalue {
        HirLValue::Deref { ptr, ty } => {
            recover_global_symbol_accesses_in_expr(ptr, globals, aliases);
            if let Some(name) = global_pointer_alias(ptr, globals)
                .or_else(|| global_pointer_alias_from_expr(ptr, aliases))
                && globals.names_whole_object(&name, ty)
            {
                *lvalue = HirLValue::Var(name);
            }
        }
        HirLValue::Index { base, index, .. } => {
            recover_global_symbol_accesses_in_expr(base, globals, aliases);
            recover_global_symbol_accesses_in_expr(index, globals, aliases);
        }
        HirLValue::Var(_) => {}
        HirLValue::FieldAccess { base, .. } => {
            recover_global_symbol_accesses_in_expr(base, globals, aliases);
        }
    }
}

fn recover_global_symbol_accesses_in_expr(
    expr: &mut HirExpr,
    globals: &mut GlobalsView<'_>,
    aliases: &FxHashMap<String, String>,
) {
    match expr {
        HirExpr::Load { ptr, ty } => {
            recover_global_symbol_accesses_in_expr(ptr, globals, aliases);
            if let Some(name) = global_pointer_alias(ptr, globals)
                .or_else(|| global_pointer_alias_from_expr(ptr, aliases))
                && globals.names_whole_object(&name, ty)
            {
                *expr = HirExpr::Var(name);
            }
        }
        HirExpr::Cast { expr: inner, .. }
        | HirExpr::Unary { expr: inner, .. }
        | HirExpr::PtrOffset { base: inner, .. }
        | HirExpr::AggregateCopy { src: inner, .. }
        | HirExpr::FieldAccess { base: inner, .. } => {
            recover_global_symbol_accesses_in_expr(inner, globals, aliases);
        }
        HirExpr::Binary { lhs, rhs, .. } => {
            recover_global_symbol_accesses_in_expr(lhs, globals, aliases);
            recover_global_symbol_accesses_in_expr(rhs, globals, aliases);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            recover_global_symbol_accesses_in_expr(cond, globals, aliases);
            recover_global_symbol_accesses_in_expr(then_expr, globals, aliases);
            recover_global_symbol_accesses_in_expr(else_expr, globals, aliases);
        }
        HirExpr::Call { args, .. } => {
            for arg in args {
                recover_global_symbol_accesses_in_expr(arg, globals, aliases);
            }
        }
        HirExpr::Index { base, index, .. } => {
            recover_global_symbol_accesses_in_expr(base, globals, aliases);
            recover_global_symbol_accesses_in_expr(index, globals, aliases);
        }
        HirExpr::Var(_)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::Const(_, _) => {}
    }
}

fn global_pointer_alias(expr: &HirExpr, globals: &mut GlobalsView<'_>) -> Option<String> {
    match expr {
        HirExpr::Const(value, _) => u64::try_from(*value)
            .ok()
            .and_then(|addr| globals.get_name_at(addr)),
        HirExpr::Cast { expr, .. }
        | HirExpr::PtrOffset {
            base: expr,
            offset: 0,
        } => global_pointer_alias(expr, globals),
        HirExpr::AddressOfGlobal(name) => globals.any_valid_global().then(|| name.clone()),
        _ => None,
    }
}

fn global_pointer_alias_from_expr(
    expr: &HirExpr,
    aliases: &FxHashMap<String, String>,
) -> Option<String> {
    match expr {
        HirExpr::Var(name) => aliases.get(name.as_str()).cloned(),
        HirExpr::Cast { expr, .. }
        | HirExpr::PtrOffset {
            base: expr,
            offset: 0,
        } => global_pointer_alias_from_expr(expr, aliases),
        HirExpr::AddressOfGlobal(name) => Some(name.clone()),
        _ => None,
    }
}

pub(crate) fn is_c_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

fn collect_assigned_vars_in_stmts(stmts: &[HirStmt], out: &mut FxHashSet<String>) {
    for stmt in stmts {
        collect_assigned_vars_in_stmt(stmt, out);
    }
}

fn collect_assigned_vars_in_stmt(stmt: &HirStmt, out: &mut FxHashSet<String>) {
    match stmt {
        HirStmt::Assign { lhs, .. } => {
            if let HirLValue::Var(name) = lhs {
                out.insert(name.clone());
            }
        }
        HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
            collect_assigned_vars_in_stmts(body, out);
        }
        HirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            collect_assigned_vars_in_stmts(then_body, out);
            collect_assigned_vars_in_stmts(else_body, out);
        }
        HirStmt::For {
            init, update, body, ..
        } => {
            if let Some(init) = init.as_deref() {
                collect_assigned_vars_in_stmt(init, out);
            }
            if let Some(update) = update.as_deref() {
                collect_assigned_vars_in_stmt(update, out);
            }
            collect_assigned_vars_in_stmts(body, out);
        }
        HirStmt::Switch { cases, default, .. } => {
            for case in cases {
                collect_assigned_vars_in_stmts(&case.body, out);
            }
            collect_assigned_vars_in_stmts(default, out);
        }
        HirStmt::Expr(_, _)
        | HirStmt::Return(_, _)
        | HirStmt::VaStart { .. }
        | HirStmt::Label(_)
        | HirStmt::Goto(_)
        | HirStmt::Break
        | HirStmt::Continue => {}
    }
}

fn stmts_end_unconditionally(stmts: &[HirStmt]) -> bool {
    let Some(last) = stmts.last() else {
        return false;
    };
    match last {
        HirStmt::Break | HirStmt::Continue | HirStmt::Return(_, _) | HirStmt::Goto(_) => true,
        HirStmt::Block(body) => stmts_end_unconditionally(body),
        HirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            !else_body.is_empty()
                && stmts_end_unconditionally(then_body)
                && stmts_end_unconditionally(else_body)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::midend::NirBinding;

    fn i64_const(addr: u64) -> HirExpr {
        HirExpr::Const(
            addr as i64,
            NirType::Int {
                bits: 64,
                signed: false,
            },
        )
    }

    fn u32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }

    /// An image with one mapped section, `[0x400000, 0x410000)`, and no
    /// symbols: a stripped binary.
    fn stripped_options() -> MlilPreviewOptions {
        MlilPreviewOptions {
            pointer_size: 8,
            is_64bit: true,
            sections: vec![(0x40_0000, 0x41_0000)],
            ..MlilPreviewOptions::default()
        }
    }

    fn load(addr: u64, ty: NirType) -> HirExpr {
        HirExpr::Load {
            ptr: Box::new(HirExpr::Cast {
                ty: NirType::Ptr(Box::new(ty.clone())),
                expr: Box::new(i64_const(addr)),
            }),
            ty,
        }
    }

    fn store(addr: u64, ty: NirType, rhs: HirExpr) -> HirStmt {
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Deref {
                ptr: Box::new(i64_const(addr)),
                ty,
            },
            rhs,
        }
    }

    fn function(body: Vec<HirStmt>) -> HirFunction {
        HirFunction {
            name: "f".into(),
            body,
            ..HirFunction::default()
        }
    }

    /// `*(uint *)0x401380 = *(uint *)0x401380 + 1;`
    fn increment(addr: u64) -> HirStmt {
        store(
            addr,
            u32_ty(),
            HirExpr::Binary {
                op: super::super::HirBinaryOp::Add,
                lhs: Box::new(load(addr, u32_ty())),
                rhs: Box::new(HirExpr::Const(1, u32_ty())),
                ty: u32_ty(),
            },
        )
    }

    #[test]
    fn a_load_and_store_through_an_unsymbolized_mapped_address_print_as_one_declared_global() {
        let options = stripped_options();
        let mut hir = function(vec![increment(0x40_1380)]);
        let original = hir.clone();
        recover_global_symbol_accesses(&mut hir, &options);
        // Spelling only: the tree presentation, the verifier and the other
        // languages see is untouched, and no local or variable appears.
        assert!(hir == original, "{:#?}", hir.body);
        let printed =
            crate::render::render_pseudocode_with_provenance(&hir, &options, &Default::default()).0;
        let globals = super::super::layered::printed_globals(
            &hir,
            &options,
            &super::super::printer::AggregateVariantScope::enter(Default::default()),
        );
        assert_eq!(
            globals
                .iter()
                .map(|g| (g.name.as_str(), g.address))
                .collect::<Vec<_>>(),
            [("DAT_401380", Some(0x40_1380))]
        );
        assert!(
            printed.contains("DAT_401380 = DAT_401380 + 1;")
                || printed.contains("DAT_401380 += 1;")
                || printed.contains("DAT_401380++;"),
            "{printed}"
        );
        assert!(
            printed.starts_with("typedef unsigned int uint;\nuint DAT_401380;\n"),
            "the name needs a file-scope declaration of the access width:\n{printed}"
        );
        assert!(!printed.contains("4199296"), "{printed}");
        assert!(!printed.contains("    uint DAT_401380;"), "{printed}");
    }

    #[test]
    fn an_address_access_is_left_alone_when_nothing_says_it_is_one_object() {
        let options = stripped_options();
        let u16_ty = NirType::Int {
            bits: 16,
            signed: false,
        };
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let assign = |name: &str, rhs: HirExpr| HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var(name.into()),
            rhs,
        };
        let original = function(vec![
            // Outside every mapped section.
            assign("a", load(0x50_0000, u32_ty())),
            // Read with two types: one declaration cannot say both.
            assign("b", load(0x40_2000, u32_ty())),
            assign("c", load(0x40_2000, i32_ty)),
            // Overlapping accesses from two bases.
            assign("d", load(0x40_3000, u32_ty())),
            assign("e", load(0x40_3002, u16_ty)),
            // Runs off the end of the section.
            assign("f", load(0x40_fffe, u32_ty())),
            // Inside a sized symbol that starts below it.
            assign("g", load(0x40_4004, u32_ty())),
            // A symbol starts inside it.
            assign("i", load(0x40_7000, u32_ty())),
            // Read, and also the base of an index: more than one object.
            assign("j", load(0x40_8000, u32_ty())),
            assign(
                "k",
                HirExpr::Binary {
                    op: crate::midend::HirBinaryOp::Add,
                    lhs: Box::new(i64_const(0x40_8000)),
                    rhs: Box::new(HirExpr::Var("x".into())),
                    ty: u32_ty(),
                },
            ),
            // An address used as a number, not dereferenced.
            assign(
                "h",
                HirExpr::Binary {
                    op: super::super::HirBinaryOp::Add,
                    lhs: Box::new(i64_const(0x40_5000)),
                    rhs: Box::new(HirExpr::Var("x".into())),
                    ty: u32_ty(),
                },
            ),
        ]);
        let mut options = options;
        options.global_names.insert(0x40_4000, "table".into());
        options.global_sizes.insert(0x40_4000, 16);
        options.global_names.insert(0x40_7002, "half".into());
        assert!(
            names(&original, &options).is_empty(),
            "{:?}",
            names(&original, &options)
        );
    }

    #[test]
    fn an_address_name_is_refused_when_a_declared_global_or_a_symbol_claims_it() {
        let options = stripped_options();
        let u16_ty = NirType::Int {
            bits: 16,
            signed: false,
        };
        // The builder's own `DAT_401000` (a uint, so bytes 0x401000..4) is
        // declared; a ushort access at 0x401002 shares its bytes.
        let mut hir = function(vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("DAT_401000".into()),
                rhs: HirExpr::Const(7, u32_ty()),
            },
            HirStmt::Return(Some(load(0x40_1002, u16_ty.clone())), Default::default()),
        ]);
        hir.locals = vec![NirBinding {
            name: "DAT_401000".into(),
            ty: u32_ty(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }];
        assert!(
            names(&hir, &options).is_empty(),
            "{:?}",
            names(&hir, &options)
        );
        // Without the builder's name the access is one object of its own.
        let mut alone = hir.clone();
        alone.locals.clear();
        alone.body = vec![HirStmt::Return(
            Some(load(0x40_1002, u16_ty.clone())),
            Default::default(),
        )];
        assert_eq!(
            names(&alone, &options),
            [(0x40_1002, "DAT_401002".to_string())]
        );

        // A symbol without a size, which the function names, covers the
        // bytes of the type it is declared with (an unknown type is declared
        // pointer-wide).
        let mut symbol = function(vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: HirExpr::Var("flags".into()),
            },
            HirStmt::Return(Some(load(0x40_3002, u16_ty.clone())), Default::default()),
        ]);
        symbol.locals = vec![NirBinding {
            name: "x".into(),
            ty: u32_ty(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }];
        let mut with_symbol = options.clone();
        with_symbol.global_names.insert(0x40_3000, "flags".into());
        assert!(
            names(&symbol, &with_symbol).is_empty(),
            "{:?}",
            names(&symbol, &with_symbol)
        );

        // The same symbol where this function never names it: another
        // function of a `--project` unit declares it pointer-wide, and the
        // two declarations would share bytes.
        let unreferenced = function(vec![HirStmt::Return(
            Some(load(0x40_3002, u16_ty.clone())),
            Default::default(),
        )]);
        assert!(
            names(&unreferenced, &with_symbol).is_empty(),
            "{:?}",
            names(&unreferenced, &with_symbol)
        );
        // Past its pointer width the symbol claims nothing.
        let past = function(vec![HirStmt::Return(
            Some(load(0x40_3008, u16_ty.clone())),
            Default::default(),
        )]);
        assert_eq!(
            names(&past, &with_symbol),
            [(0x40_3008, "DAT_403008".to_string())]
        );

        // A loader symbol spelled like the name, at another address: the
        // declaration would be two objects under one name.
        let mut clash = options.clone();
        clash.global_names.insert(0x40_9000, "DAT_401002".into());
        assert!(
            names(&alone, &clash).is_empty(),
            "{:?}",
            names(&alone, &clash)
        );
    }

    #[test]
    fn a_sum_of_constants_is_the_address_it_adds_up_to() {
        // `xVar7 = *(uint *)0x402438; ... *(uint *)(0x402000 + 0x438)`: one
        // object, spelled once whole and once as an `adrp` page plus offset.
        let options = stripped_options();
        let hir = function(vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: load(0x40_2438, u32_ty()),
            },
            HirStmt::Return(
                Some(load_through(add(i64_const(0x40_2000), i64_const(0x438)))),
                Default::default(),
            ),
        ]);
        assert_eq!(
            names(&hir, &options),
            [(0x40_2438, "DAT_402438".to_string())]
        );
        let printed = super::super::layered::render_hir_function_with_global_decls(&hir, &options);
        assert_eq!(printed.matches("DAT_402438").count(), 3, "{printed}");
        assert!(!printed.contains("0x438"), "{printed}");

        // A sum that wraps its type is not an address.
        assert_eq!(
            constant_address(&HirExpr::Binary {
                op: super::super::HirBinaryOp::Add,
                lhs: Box::new(i64_const(0xffff_fff0)),
                rhs: Box::new(i64_const(0x20)),
                ty: u32_ty(),
            }),
            None
        );
    }

    /// The addresses `hir` prints as names, with the names.
    fn names(hir: &HirFunction, options: &MlilPreviewOptions) -> Vec<(u64, String)> {
        super::super::layered::printed_global_decls(hir, options)
            .1
            .names
            .into_iter()
            .map(|(address, (name, _))| (address, name))
            .collect()
    }

    #[test]
    fn an_address_name_is_not_taken_from_a_parameter_or_a_differently_typed_local() {
        let options = stripped_options();
        let binding = |name: &str, ty: NirType| NirBinding {
            name: name.into(),
            ty,
            surface_type_name: None,
            origin: None,
            initializer: None,
        };
        let mut with_param = function(vec![increment(0x40_1380)]);
        with_param.params = vec![binding("DAT_401380", u32_ty())];
        assert!(names(&with_param, &options).is_empty());

        let mut with_local = function(vec![increment(0x40_1380)]);
        with_local.locals = vec![binding(
            "DAT_401380",
            NirType::Int {
                bits: 64,
                signed: false,
            },
        )];
        assert!(names(&with_local, &options).is_empty());

        // The builder's binding for the same RAM, of the same type, is the
        // same object: the access prints under its name, declared once.
        let mut same = function(vec![
            increment(0x40_1380),
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("DAT_401380".into()),
                rhs: HirExpr::Const(0, u32_ty()),
            },
        ]);
        same.locals = vec![binding("DAT_401380", u32_ty())];
        assert_eq!(
            names(&same, &options),
            [(0x40_1380, "DAT_401380".to_string())]
        );
        let printed = render(&same, &options);
        assert_eq!(printed.matches("uint DAT_401380;").count(), 1, "{printed}");
    }

    fn render(hir: &HirFunction, options: &MlilPreviewOptions) -> String {
        crate::render::render_pseudocode_with_provenance(hir, options, &Default::default()).0
    }

    fn add(lhs: HirExpr, rhs: HirExpr) -> HirExpr {
        HirExpr::Binary {
            op: super::super::HirBinaryOp::Add,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: NirType::Int {
                bits: 64,
                signed: false,
            },
        }
    }

    fn scaled(index: &str) -> HirExpr {
        HirExpr::Binary {
            op: super::super::HirBinaryOp::Mul,
            lhs: Box::new(HirExpr::Var(index.into())),
            rhs: Box::new(i64_const(4)),
            ty: NirType::Int {
                bits: 64,
                signed: false,
            },
        }
    }

    fn param(name: &str) -> NirBinding {
        NirBinding {
            name: name.into(),
            ty: NirType::Int {
                bits: 64,
                signed: false,
            },
            surface_type_name: None,
            origin: Some(crate::midend::NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }
    }

    #[test]
    fn a_load_is_not_moved_past_a_store_to_an_address_named_global() {
        // `t = *p; *(uint *)0x401000 = 5; return t;` -- `p` may point at
        // 0x401000, so the read must stay before the write once the write
        // prints as `DAT_401000 = 5`. A store spelled through a constant
        // pointer was a memory write to presentation; the same store spelled
        // as an assignment to the global must still be one.
        let options = stripped_options();
        let pointer = NirType::Ptr(Box::new(u32_ty()));
        let mut hir = function(vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("t".into()),
                rhs: HirExpr::Load {
                    ptr: Box::new(HirExpr::Var("p".into())),
                    ty: u32_ty(),
                },
            },
            store(0x40_1000, u32_ty(), HirExpr::Const(5, u32_ty())),
            HirStmt::Return(Some(HirExpr::Var("t".into())), Default::default()),
        ]);
        hir.params = vec![NirBinding {
            ty: pointer,
            ..param("p")
        }];
        hir.locals = vec![NirBinding {
            name: "t".into(),
            ty: u32_ty(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }];
        hir.return_type = u32_ty();
        recover_global_symbol_accesses(&mut hir, &options);
        let printed = render(&hir, &options);
        assert!(printed.contains("DAT_401000 = 5;"), "{printed}");
        let read = printed.find("*p").expect(&printed);
        let write = printed.find("DAT_401000 = 5;").unwrap();
        assert!(read < write, "the read moved past the write:\n{printed}");
    }

    #[test]
    fn an_address_the_function_dereferences_or_calls_prints_in_hex() {
        let options = stripped_options();
        let mut hir = function(vec![
            // Table base: `*(uint *)(4199296 + i * 4)`.
            HirStmt::Return(
                Some(load_through(add(i64_const(0x40_1380), scaled("i")))),
                Default::default(),
            ),
        ]);
        hir.params = vec![param("i")];
        hir.return_type = u32_ty();
        let printed = render(&hir, &options);
        assert!(printed.contains("0x401380 + i * 4"), "{printed}");
        assert!(!printed.contains("4199296"), "{printed}");

        // An indirect call through a constant code address.
        let call = HirStmt::Expr(
            HirExpr::Call {
                origin: None,
                target: "__fission_callind_opaque".into(),
                args: vec![i64_const(0x40_5000)],
                ty: NirType::Unknown,
            },
            Default::default(),
        );
        let printed = render(&function(vec![call]), &options);
        assert!(printed.contains("(0x405000))()"), "{printed}");

        // A constant cast to a pointer.
        let cast = HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("p".into()),
            rhs: HirExpr::Cast {
                ty: NirType::Ptr(Box::new(u32_ty())),
                expr: Box::new(i64_const(0x40_6000)),
            },
        };
        let mut hir = function(vec![
            cast,
            HirStmt::Return(Some(HirExpr::Var("p".into())), Default::default()),
        ]);
        hir.locals = vec![NirBinding {
            name: "p".into(),
            ty: NirType::Ptr(Box::new(u32_ty())),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }];
        let printed = render(&hir, &options);
        assert!(printed.contains("0x406000"), "{printed}");
        assert!(!printed.contains("4218880"), "{printed}");

        // A bare number stored in a pointer variable, and one returned as
        // the function's pointer result: the printer converts both.
        let pointer = NirType::Ptr(Box::new(u32_ty()));
        let mut hir = function(vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("p".into()),
                rhs: i64_const(0x40_7000),
            },
            HirStmt::Expr(
                HirExpr::Call {
                    origin: None,
                    target: "use".into(),
                    args: vec![HirExpr::Var("p".into()), HirExpr::Var("p".into())],
                    ty: NirType::Unknown,
                },
                Default::default(),
            ),
            HirStmt::Return(Some(i64_const(0x40_8000)), Default::default()),
        ]);
        hir.locals = vec![NirBinding {
            name: "p".into(),
            ty: pointer.clone(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }];
        hir.return_type = pointer;
        let printed = render(&hir, &options);
        assert!(printed.contains("0x407000"), "{printed}");
        assert!(printed.contains("0x408000"), "{printed}");
    }

    #[test]
    fn a_number_used_only_as_a_number_keeps_its_decimal_spelling() {
        // An image mapped from 0x10000, as armv7 and aarch64 images are:
        // 65536 is both a mapped address and the modulus of `x % 65536`.
        let options = MlilPreviewOptions {
            pointer_size: 8,
            is_64bit: true,
            sections: vec![(0x1_0000, 0x9000_0000)],
            ..MlilPreviewOptions::default()
        };
        let modulo = HirExpr::Binary {
            op: super::super::HirBinaryOp::Mod,
            lhs: Box::new(HirExpr::Var("x".into())),
            rhs: Box::new(i64_const(0x1_0000)),
            ty: NirType::Int {
                bits: 64,
                signed: false,
            },
        };
        let compare = HirExpr::Binary {
            op: super::super::HirBinaryOp::Eq,
            lhs: Box::new(modulo),
            rhs: Box::new(i64_const(0x2_0000)),
            ty: NirType::Bool,
        };
        let passed = HirExpr::Call {
            origin: None,
            target: "use".into(),
            args: vec![i64_const(0x3_0000)],
            ty: NirType::Unknown,
        };
        let mut hir = function(vec![
            HirStmt::Expr(passed, Default::default()),
            HirStmt::If {
                cond: compare,
                then_body: vec![HirStmt::Return(
                    Some(i64_const(0x4_0000)),
                    Default::default(),
                )],
                else_body: vec![],
                origin: Default::default(),
            },
            // Dereferenced, but in `[2^31, 2^32)`: `0x80001000` is
            // `unsigned int` where `2147487744` is `long`.
            HirStmt::Return(Some(load(0x8000_1000, u32_ty())), Default::default()),
        ]);
        hir.params = vec![param("x")];
        hir.return_type = NirType::Int {
            bits: 64,
            signed: false,
        };
        let printed = render(&hir, &options);
        for decimal in ["65536", "131072", "196608", "262144"] {
            assert!(
                printed.contains(decimal),
                "{decimal} must stay decimal:\n{printed}"
            );
        }
        assert!(!printed.contains("0x10000"), "{printed}");
        assert!(!printed.contains("0x80001000"), "{printed}");
    }

    #[test]
    fn address_constants_are_deterministic() {
        let options = stripped_options();
        let body = vec![
            increment(0x40_3000),
            increment(0x40_2000),
            HirStmt::Return(
                Some(load_through(add(i64_const(0x40_1380), scaled("i")))),
                Default::default(),
            ),
        ];
        let mut first = function(body.clone());
        first.params = vec![param("i")];
        let mut second = first.clone();
        recover_global_symbol_accesses(&mut first, &options);
        recover_global_symbol_accesses(&mut second, &options);
        let a = render(&first, &options);
        assert_eq!(a, render(&second, &options));
        assert!(a.contains("DAT_402000") && a.contains("DAT_403000"), "{a}");
        let decls: Vec<&str> = a.lines().filter(|l| l.starts_with("uint DAT_")).collect();
        assert_eq!(decls, ["uint DAT_402000;", "uint DAT_403000;"], "{a}");
    }

    fn load_through(ptr: HirExpr) -> HirExpr {
        HirExpr::Load {
            ptr: Box::new(HirExpr::Cast {
                ty: NirType::Ptr(Box::new(u32_ty())),
                expr: Box::new(ptr),
            }),
            ty: u32_ty(),
        }
    }

    #[test]
    fn a_symbol_name_wins_over_an_address_name() {
        let mut options = stripped_options();
        options.global_names.insert(0x40_1380, "counter".into());
        options.global_sizes.insert(0x40_1380, 4);
        let mut hir = function(vec![increment(0x40_1380)]);
        recover_global_symbol_accesses(&mut hir, &options);
        assert!(matches!(
            &hir.body[0],
            HirStmt::Assign { lhs: HirLValue::Var(name), .. } if name == "counter"
        ));
        assert!(hir.locals.is_empty());
        assert!(names(&hir, &options).is_empty());
    }

    #[test]
    fn recover_global_symbol_accesses_uses_highest_address_size_and_respects_shadowing() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let mut options = MlilPreviewOptions::default();
        options.global_names.insert(0x1000, "dup_global".into());
        options.global_names.insert(0x2000, "dup_global".into());
        options.global_names.insert(0x3000, "param_shadow".into());
        options.global_sizes.insert(0x1000, 8);
        options.global_sizes.insert(0x2000, 4);
        options.global_sizes.insert(0x3000, 4);

        let mut hir = HirFunction {
            name: "caller".into(),
            params: vec![NirBinding {
                name: "param_shadow".into(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            body: vec![
                // *(uint32*)0x1000 uses highest-addressed "dup_global" size (4 bytes) -> rewrites to Var
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: HirExpr::Load {
                        ptr: Box::new(i64_const(0x1000)),
                        ty: u32_ty.clone(),
                    },
                },
                // Shadowed by parameter -> remains dereference
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("y".into()),
                    rhs: HirExpr::Load {
                        ptr: Box::new(i64_const(0x3000)),
                        ty: u32_ty,
                    },
                },
            ],
            ..HirFunction::default()
        };

        recover_global_symbol_accesses(&mut hir, &options);

        assert!(matches!(
            &hir.body[0],
            HirStmt::Assign {
                rhs: HirExpr::Var(name),
                ..
            } if name == "dup_global"
        ));
        assert!(matches!(
            &hir.body[1],
            HirStmt::Assign {
                rhs: HirExpr::Load { .. },
                ..
            }
        ));
    }
}
