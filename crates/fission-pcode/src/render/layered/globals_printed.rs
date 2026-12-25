//! File-scope storage names and the globals, strings and callees a printed function declares.

use super::*;
use fission_loader::loader::types::RelocationOperandKind;
use fission_midend_core::ir::{DerivedTables, sanitize_c_identifier};
use std::sync::Arc;

/// The names in a function that denote file-scope storage, as presentation
/// decides them: a symbol name the function does not also bind as a param
/// or local, and a local spelled as a mapped address. Normalize needs the
/// same answer before presentation runs, so both read it here.
///
/// The symbol names are read through the binary's shared index: a function
/// names a handful of them, and the binary has thousands.
pub(crate) fn file_scope_storage_names<'a>(
    params: impl IntoIterator<Item = &'a str>,
    locals: impl IntoIterator<Item = &'a str>,
    options: &MlilPreviewOptions,
) -> fission_midend_core::ir::FileScopeStorageNames {
    let params: HashSet<&str> = params.into_iter().collect();
    let locals: Vec<&str> = locals.into_iter().collect();
    let address_named: Vec<String> = locals
        .iter()
        .filter(|name| !params.contains(*name) && is_address_named_global(name, options))
        .map(|name| name.to_string())
        .collect();
    fission_midend_core::ir::FileScopeStorageNames::new(
        fission_midend_core::ir::GlobalNameIndex::of(&options.global_names),
        params
            .iter()
            .chain(locals.iter())
            .map(|name| name.to_string()),
        address_named,
    )
}

/// A name spelled as an address (`tmp_1a004`, `DAT_1a004`) that the loader
/// mapped: the builder's name for a global the binary has no symbol for.
pub(crate) fn is_address_named_global(name: &str, options: &MlilPreviewOptions) -> bool {
    name.strip_prefix("tmp_")
        .or_else(|| name.strip_prefix("DAT_"))
        .and_then(|rest| u64::from_str_radix(rest, 16).ok())
        .is_some_and(|address| options.is_mapped_global(address))
}

/// The names of the thread-local symbols the code's relocations refer to.
pub(super) fn thread_local_names(options: &MlilPreviewOptions) -> Arc<HashSet<String>> {
    // One table per binary: every function of it asks.
    static NAMES: DerivedTables<HashSet<String>> = DerivedTables::new();
    NAMES.get_or_build(
        &[&options.relocation_operands, &options.relocation_names],
        || {
            options
                .relocation_operands
                .iter()
                .filter(|(_, operand)| {
                    matches!(
                        operand.kind,
                        RelocationOperandKind::ThreadOffset | RelocationOperandKind::ThreadAccess
                    )
                })
                .filter_map(|(site, _)| options.relocation_names.get(site))
                .map(|name| sanitize_c_identifier(name))
                .collect()
        },
    )
}

/// Names spelled as an address (`tmp_1a004`, `DAT_1a004`) that the loader
/// mapped, added to the global set.
///
/// A stripped binary carries no symbol for most of its globals, so the
/// printer falls back to the address. Presentation still has to know these
/// name memory: without it, a store to one is deleted for having no reader.
pub(super) fn collect_address_named_globals(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    globals: &mut HashSet<String>,
) {
    let mut consider = |name: &str| {
        if is_address_named_global(name, options) {
            globals.insert(name.to_string());
        }
    };
    // Locals only: a *parameter* is never file-scope storage, whatever it is
    // called. Collecting one would put its name in the declaration set, and
    // the caller's `retain` only strips shadowing *locals* -- so the function
    // would carry both a file-scope declaration and a parameter of that name.
    for binding in &hir.locals {
        consider(&binding.name);
    }
    collect_assigned_names(&hir.body, &mut consider);
    // An assignment can name a parameter, so re-check after the body scan
    // rather than trusting the loop above to be the only source.
    for binding in &hir.params {
        globals.remove(&binding.name);
    }
}

pub(super) fn collect_assigned_names(stmts: &[HirStmt], consider: &mut impl FnMut(&str)) {
    for stmt in stmts {
        match stmt {
            HirStmt::Assign {
                lhs: HirLValue::Var(name),
                ..
            } => consider(name),
            HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
                collect_assigned_names(body, consider);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_assigned_names(then_body, consider);
                collect_assigned_names(else_body, consider);
            }
            HirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    collect_assigned_names(std::slice::from_ref(init.as_ref()), consider);
                }
                if let Some(update) = update {
                    collect_assigned_names(std::slice::from_ref(update.as_ref()), consider);
                }
                collect_assigned_names(body, consider);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_assigned_names(&case.body, consider);
                }
                collect_assigned_names(default, consider);
            }
            _ => {}
        }
    }
}

/// A file-scope object the printed code declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrintedGlobal {
    pub name: String,
    /// The type of its declaration.
    pub ty: NirType,
    /// Where it lives: the address its name spells, or the one loader symbol
    /// of that name. `None` when several symbols share the name -- the C has
    /// one declaration for them, so the text does not say which is meant.
    pub address: Option<u64>,
    /// `type_name` as the printed code spelled it, where that depends on the
    /// function it was printed with (a same-sized layout's variant name).
    pub(super) printed_type: Option<String>,
}

impl PrintedGlobal {
    /// The C type its declaration spells, e.g. `uint` or `char *`, for a
    /// consumer that reads the global as data rather than from the text.
    pub fn type_name(&self) -> String {
        self.printed_type
            .clone()
            .unwrap_or_else(|| print_type(&self.ty))
    }
}

impl PreparedPrint {
    /// The globals this print declares, as the printer declares them.
    pub(crate) fn globals(
        &self,
        options: &MlilPreviewOptions,
        _names: &AggregateVariantScope,
    ) -> Vec<PrintedGlobal> {
        if self.declaration_only {
            return Vec::new();
        }
        // The declarations as the printer finally spells them: a field-less
        // one adopts the layout its function recovered for that size.
        let mut decls = self.decls.clone();
        adopt_global_decl_aggregate_layouts(&mut decls, &self.aggregate_typedefs);
        #[cfg(any(test, debug_assertions))]
        debug_assert_eq!(
            decls,
            self.global_decls_adopted_with_the_tree(),
            "a declaration adopts a layout whatever the tree adopts"
        );
        printed_global_list(decls, options)
    }

    /// The declarations after the whole print has adopted its layouts, tree
    /// and declarations together: what the printer goes on to print, and what
    /// [`Self::globals`] must report.
    #[cfg(any(test, debug_assertions))]
    fn global_decls_adopted_with_the_tree(&self) -> BTreeMap<String, NirType> {
        let mut printable = self.printable.clone();
        let mut decls = self.decls.clone();
        adopt_function_aggregate_layouts(&mut printable, &mut decls, &self.aggregate_typedefs);
        decls
    }
}

/// [`PreparedPrint::globals`] as it was before one preparation was shared: a
/// preparation of its own, and the whole print adopting its layouts.
#[cfg(test)]
pub(super) fn printed_globals_from_a_preparation_of_its_own(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    _names: &AggregateVariantScope,
) -> Vec<PrintedGlobal> {
    if has_unknown_arity_declaration(hir) {
        return Vec::new();
    }
    let PreparedPrint {
        mut printable,
        mut decls,
        aggregate_typedefs,
        ..
    } = prepare_print(hir, options);
    adopt_function_aggregate_layouts(&mut printable, &mut decls, &aggregate_typedefs);
    printed_global_list(decls, options)
}

/// Each declared global with the address its name stands for.
fn printed_global_list(
    decls: BTreeMap<String, NirType>,
    options: &MlilPreviewOptions,
) -> Vec<PrintedGlobal> {
    let symbols = fission_midend_core::ir::GlobalNameIndex::of(&options.global_names);
    decls
        .into_iter()
        .map(|(name, ty)| {
            let address = match symbols.addresses(name.as_str()) {
                [only] => Some(*only),
                [] => name
                    .strip_prefix("tmp_")
                    .or_else(|| name.strip_prefix("DAT_"))
                    .and_then(|hex| u64::from_str_radix(hex, 16).ok()),
                // The loader also names a GOT slot or an import stub after
                // the symbol it serves. In C the name is the object, so the
                // one candidate that is a sized data definition is meant.
                candidates => {
                    let mut objects = candidates
                        .iter()
                        .filter(|address| options.global_sizes.contains_key(address));
                    match (objects.next(), objects.next()) {
                        (Some(object), None) => Some(*object),
                        _ => None,
                    }
                }
            };
            PrintedGlobal {
                name,
                printed_type: Some(print_type(&ty)),
                ty,
                address,
            }
        })
        .collect()
}

/// The string literals the printed code spells, as objects of their own: a
/// literal's text (`"\"hello\""`, as printed) names the bytes the builder
/// read it from. `None` when this function read the same text from more
/// than one address, so the text does not say which copy it means.
///
/// A literal is not declared, but it is an address the code passes and
/// compares like any global's, and a consumer checking the code against the
/// machine needs that address -- a search of the image for the same bytes
/// cannot stand in, since a short literal is often the tail of a longer
/// string as well (`"%s\n"`).
pub(crate) fn printed_string_literals<'s>(
    literals: impl IntoIterator<Item = (&'s String, &'s Option<u64>)>,
) -> Vec<PrintedGlobal> {
    let mut out: Vec<PrintedGlobal> = literals
        .into_iter()
        .map(|(name, address)| PrintedGlobal {
            name: name.clone(),
            // One character of the literal: a byte, or a UTF-16 code unit.
            ty: NirType::Int {
                bits: fission_midend_core::ir::string_literal_width(name)
                    .map_or(8, |width| width.unit_bits()),
                signed: false,
            },
            address: *address,
            printed_type: None,
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// The functions the printed code calls whose prototype is declared rather
/// than recovered: a signature someone chose or a type library supplies, or
/// one `<stdio.h>` declares. An argument that differs from the machine's at a
/// call to one of these is a difference; at any other call it may be the
/// recovered prototype that is wrong.
pub(crate) fn printed_declared_callees(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
) -> std::collections::BTreeSet<String> {
    collect_called_externs(hir)
        .into_keys()
        .filter(|name| {
            options.declared_signatures.contains_key(name) || is_stdio_declared_symbol(name)
        })
        .collect()
}

/// The file-scope objects `hir` references, with their types: what the Go and
/// Rust prints declare. The C print declares these plus a `DAT_<hex>` for
/// each constant-address access it names ([`printed_global_decls`]); the other
/// languages print those accesses through the address.
pub(in crate::render) fn referenced_global_decls(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
) -> BTreeMap<String, NirType> {
    collect_referenced_global_decls(hir, options)
}

pub(super) fn collect_candidate_global_var_names<'a>(
    hir: &'a HirFunction,
    exclude_fn_name: bool,
) -> FxHashSet<&'a str> {
    let mut shadowed = FxHashSet::with_capacity_and_hasher(
        usize::from(exclude_fn_name) + hir.params.len() + hir.locals.len(),
        Default::default(),
    );
    if exclude_fn_name {
        shadowed.insert(hir.name.as_str());
    }
    for binding in &hir.params {
        shadowed.insert(binding.name.as_str());
    }
    for binding in &hir.locals {
        shadowed.insert(binding.name.as_str());
    }

    let mut out = FxHashSet::default();
    fn visit_expr<'a>(
        expr: &'a HirExpr,
        shadowed: &FxHashSet<&'a str>,
        out: &mut FxHashSet<&'a str>,
    ) {
        match expr {
            HirExpr::Var(name) | HirExpr::AddressOfGlobal(name) | HirExpr::AddressOfLocal(name) => {
                if is_c_identifier(name) && !shadowed.contains(name.as_str()) {
                    out.insert(name.as_str());
                }
            }
            HirExpr::Const(_, _) => {}
            HirExpr::Cast { expr, .. }
            | HirExpr::Unary { expr, .. }
            | HirExpr::Load { ptr: expr, .. }
            | HirExpr::PtrOffset { base: expr, .. }
            | HirExpr::AggregateCopy { src: expr, .. }
            | HirExpr::FieldAccess { base: expr, .. } => visit_expr(expr, shadowed, out),
            HirExpr::Binary { lhs, rhs, .. }
            | HirExpr::Index {
                base: lhs,
                index: rhs,
                ..
            } => {
                visit_expr(lhs, shadowed, out);
                visit_expr(rhs, shadowed, out);
            }
            HirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                visit_expr(cond, shadowed, out);
                visit_expr(then_expr, shadowed, out);
                visit_expr(else_expr, shadowed, out);
            }
            HirExpr::Call { args, .. } => {
                for arg in args {
                    visit_expr(arg, shadowed, out);
                }
            }
        }
    }
    fn visit_lvalue<'a>(
        lvalue: &'a HirLValue,
        shadowed: &FxHashSet<&'a str>,
        out: &mut FxHashSet<&'a str>,
    ) {
        match lvalue {
            HirLValue::Var(name) => {
                if is_c_identifier(name) && !shadowed.contains(name.as_str()) {
                    out.insert(name.as_str());
                }
            }
            HirLValue::Deref { ptr, .. } | HirLValue::FieldAccess { base: ptr, .. } => {
                visit_expr(ptr, shadowed, out);
            }
            HirLValue::Index { base, index, .. } => {
                visit_expr(base, shadowed, out);
                visit_expr(index, shadowed, out);
            }
        }
    }
    fn visit_stmts<'a>(
        stmts: &'a [HirStmt],
        shadowed: &FxHashSet<&'a str>,
        out: &mut FxHashSet<&'a str>,
    ) {
        for stmt in stmts {
            match stmt {
                HirStmt::Assign { lhs, rhs, .. } => {
                    visit_lvalue(lhs, shadowed, out);
                    visit_expr(rhs, shadowed, out);
                }
                HirStmt::Expr(expr, _) | HirStmt::Return(Some(expr), _) => {
                    visit_expr(expr, shadowed, out);
                }
                HirStmt::VaStart { va_list, .. } => visit_expr(va_list, shadowed, out),
                HirStmt::Block(body) => visit_stmts(body, shadowed, out),
                HirStmt::While { cond, body, .. } | HirStmt::DoWhile { body, cond, .. } => {
                    visit_expr(cond, shadowed, out);
                    visit_stmts(body, shadowed, out);
                }
                HirStmt::Switch {
                    expr,
                    cases,
                    default,
                    ..
                } => {
                    visit_expr(expr, shadowed, out);
                    for case in cases {
                        visit_stmts(&case.body, shadowed, out);
                    }
                    visit_stmts(default, shadowed, out);
                }
                HirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    visit_expr(cond, shadowed, out);
                    visit_stmts(then_body, shadowed, out);
                    visit_stmts(else_body, shadowed, out);
                }
                HirStmt::For {
                    init,
                    cond,
                    update,
                    body,
                    ..
                } => {
                    if let Some(init) = init.as_deref() {
                        visit_stmts(std::slice::from_ref(init), shadowed, out);
                    }
                    if let Some(cond) = cond.as_ref() {
                        visit_expr(cond, shadowed, out);
                    }
                    if let Some(update) = update.as_deref() {
                        visit_stmts(std::slice::from_ref(update), shadowed, out);
                    }
                    visit_stmts(body, shadowed, out);
                }
                HirStmt::Return(None, _)
                | HirStmt::Label(_)
                | HirStmt::Goto(_)
                | HirStmt::Break
                | HirStmt::Continue => {}
            }
        }
    }

    visit_stmts(&hir.body, &shadowed, &mut out);
    for initializer in hir
        .locals
        .iter()
        .filter_map(|binding| binding.initializer.as_ref())
    {
        visit_expr(initializer, &shadowed, &mut out);
    }
    out
}
