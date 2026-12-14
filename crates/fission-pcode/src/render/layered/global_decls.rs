//! Global declaration collection for the printed function.

use super::*;

/// The file-scope declarations `hir` prints with, and how it spells its
/// constant addresses: the globals it references, plus a `DAT_<hex>` for each
/// constant-address access the printer names
/// ([`super::super::globals::address_names`]).
pub(crate) fn printed_global_decls(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
) -> (
    BTreeMap<String, NirType>,
    super::super::globals::AddressSpelling,
) {
    printed_global_decls_with_context(hir, options, None)
}

pub(super) fn printed_global_decls_with_context(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
) -> (
    BTreeMap<String, NirType>,
    super::super::globals::AddressSpelling,
) {
    let mut decls = collect_referenced_global_decls_with_context(hir, options, type_context);
    let names = super::super::globals::address_names(hir, options, &decls);
    for (name, ty) in names.values() {
        decls.entry(name.clone()).or_insert_with(|| ty.clone());
    }
    let spelling = super::super::globals::AddressSpelling {
        names,
        hex: super::super::globals::address_constants(hir, options),
    };
    (decls, spelling)
}

pub(super) fn collect_referenced_global_decls(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
) -> BTreeMap<String, NirType> {
    collect_referenced_global_decls_with_context(hir, options, None)
}

pub(super) fn collect_referenced_global_decls_with_context(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
) -> BTreeMap<String, NirType> {
    let candidates = collect_candidate_global_var_names(hir, true);
    let mut global_names = HashSet::new();
    let mut global_decl_types = HashMap::new();
    if !candidates.is_empty() && !options.global_names.is_empty() {
        // Two file-scope statics in different translation units may share a
        // name, and the emitted C has one declaration for the name -- so the
        // highest-addressed entry with a valid type wins deterministically,
        // matching ascending address-order insertion without sorting every
        // global in the binary.
        let mut best_type_addr: FxHashMap<&str, u64> = FxHashMap::default();
        for (&addr, name) in &options.global_names {
            if !candidates.contains(name.as_str()) {
                continue;
            }
            if !global_names.contains(name.as_str()) {
                global_names.insert(name.clone());
            }
            if let Some(size) = options.global_sizes.get(&addr)
                && let Some(ty) = global_decl_type_from_size(*size)
                && best_type_addr
                    .get(name.as_str())
                    .is_none_or(|&prev| addr > prev)
            {
                best_type_addr.insert(name.as_str(), addr);
                global_decl_types.insert(name.clone(), ty);
            }
        }
    }
    // Direct rust-sleigh RAM outputs in stripped binaries have no symbol and
    // therefore use their mapped address as the stable name. They are still
    // file-scope objects and need the same declaration treatment as named
    // loader globals. Add them after the ordinary local-shadowing filter.
    collect_address_named_globals(hir, options, &mut global_names);
    if global_names.is_empty() {
        return BTreeMap::new();
    }

    let binding_types = hir
        .params
        .iter()
        .chain(hir.locals.iter())
        .map(|binding| (binding.name.clone(), binding.ty.clone()))
        .collect::<HashMap<_, _>>();
    let mut decls = BTreeMap::new();
    collect_global_decls_from_stmts(
        &hir.body,
        &global_names,
        &global_decl_types,
        &binding_types,
        &mut decls,
    );
    // A local's initializer runs too: `uint64_t *slot = &g + 4;` names `g`
    // as surely as a statement does.
    for initializer in hir
        .locals
        .iter()
        .filter_map(|binding| binding.initializer.as_ref())
    {
        collect_global_decls_from_expr(
            initializer,
            &global_names,
            &global_decl_types,
            &binding_types,
            &mut decls,
        );
    }
    if let Some(type_context) = type_context {
        refine_pointer_globals_from_imports(hir, options, type_context, &global_names, &mut decls);
    }
    decls
}

#[derive(Default)]
struct ApiGlobalTypeEvidence {
    pointer_type: Option<NirType>,
    has_non_pointer_use: bool,
    conflicts: bool,
}

fn refine_pointer_globals_from_imports(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    type_context: &NirTypeContext,
    global_names: &HashSet<String>,
    decls: &mut BTreeMap<String, NirType>,
) {
    let mut evidence = HashMap::<String, ApiGlobalTypeEvidence>::new();
    for (target, call) in collect_called_externs(hir) {
        let Some(signature) = imported_api_signature(&target, options, Some(type_context)) else {
            continue;
        };
        for arguments in call.arguments {
            for (index, argument) in arguments.iter().enumerate() {
                let HirExpr::Var(name) = argument else {
                    continue;
                };
                if !global_names.contains(name) {
                    continue;
                }
                let Some(param) = signature.params.get(index) else {
                    continue;
                };
                let surface = runtime_api_parameter_surface_type(&target, index, &param.type_name);
                let slot = evidence.entry(name.clone()).or_default();
                let Some(pointer_type) = api_pointer_type(&surface, options) else {
                    slot.has_non_pointer_use = true;
                    continue;
                };
                if slot.conflicts {
                    continue;
                }
                match slot.pointer_type.as_ref() {
                    None => slot.pointer_type = Some(pointer_type),
                    Some(existing) if *existing == pointer_type => {}
                    Some(NirType::Ptr(pointee)) if **pointee == NirType::Unknown => {
                        slot.pointer_type = Some(pointer_type);
                    }
                    Some(NirType::Ptr(_)) if pointer_to_unknown(&pointer_type) => {}
                    Some(_) => slot.conflicts = true,
                }
            }
        }
    }

    for (name, evidence) in evidence {
        if evidence.has_non_pointer_use || evidence.conflicts {
            continue;
        }
        if let Some(pointer_type) = evidence.pointer_type {
            decls.insert(name, pointer_type);
        }
    }
}

fn pointer_to_unknown(ty: &NirType) -> bool {
    matches!(ty, NirType::Ptr(pointee) if **pointee == NirType::Unknown)
}

pub(super) fn api_pointer_type(surface: &str, options: &MlilPreviewOptions) -> Option<NirType> {
    let pointer_depth = surface.chars().filter(|ch| *ch == '*').count();
    if pointer_depth == 0 {
        return None;
    }
    let base = surface
        .split('*')
        .next()?
        .split_whitespace()
        .filter(|word| !matches!(*word, "const" | "volatile" | "restrict"))
        .collect::<Vec<_>>()
        .join(" ");
    let mut ty = match base.as_str() {
        "void" => NirType::Unknown,
        "char" | "signed char" | "int8_t" => NirType::Int {
            bits: 8,
            signed: true,
        },
        "unsigned char" | "uint8_t" => NirType::Int {
            bits: 8,
            signed: false,
        },
        "short" | "signed short" | "int16_t" => NirType::Int {
            bits: 16,
            signed: true,
        },
        "unsigned short" | "uint16_t" => NirType::Int {
            bits: 16,
            signed: false,
        },
        "int" | "signed" | "signed int" | "int32_t" => NirType::Int {
            bits: 32,
            signed: true,
        },
        "unsigned" | "unsigned int" | "uint32_t" => NirType::Int {
            bits: 32,
            signed: false,
        },
        "long" | "signed long" => NirType::Int {
            bits: if options.format.starts_with("PE") || !options.is_64bit {
                32
            } else {
                64
            },
            signed: true,
        },
        "unsigned long" => NirType::Int {
            bits: if options.format.starts_with("PE") || !options.is_64bit {
                32
            } else {
                64
            },
            signed: false,
        },
        "size_t" | "uintptr_t" => NirType::Int {
            bits: options.pointer_size.saturating_mul(8),
            signed: false,
        },
        "ssize_t" => NirType::Int {
            bits: options.pointer_size.saturating_mul(8),
            signed: true,
        },
        "long long" | "signed long long" | "int64_t" => NirType::Int {
            bits: 64,
            signed: true,
        },
        "unsigned long long" | "uint64_t" => NirType::Int {
            bits: 64,
            signed: false,
        },
        _ => NirType::Unknown,
    };
    for _ in 0..pointer_depth {
        ty = NirType::Ptr(Box::new(ty));
    }
    Some(ty)
}

pub(super) fn collect_global_decls_from_stmts(
    stmts: &[HirStmt],
    global_names: &HashSet<String>,
    global_decl_types: &HashMap<String, NirType>,
    binding_types: &HashMap<String, NirType>,
    decls: &mut BTreeMap<String, NirType>,
) {
    for stmt in stmts {
        match stmt {
            HirStmt::Assign { lhs, rhs, .. } => {
                collect_global_decls_from_lvalue(
                    lhs,
                    Some(infer_global_decl_expr_type(rhs, binding_types)),
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
                collect_global_decls_from_expr(
                    rhs,
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
            }
            HirStmt::Expr(expr, _) | HirStmt::Return(Some(expr), _) => {
                collect_global_decls_from_expr(
                    expr,
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
            }
            HirStmt::VaStart { va_list, .. } => {
                collect_global_decls_from_expr(
                    va_list,
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
            }
            HirStmt::Block(body) => {
                collect_global_decls_from_stmts(
                    body,
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
            }
            HirStmt::While { cond, body, .. } => {
                collect_global_decls_from_expr(
                    cond,
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
                collect_global_decls_from_stmts(
                    body,
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
            }
            HirStmt::DoWhile { body, cond, .. } => {
                collect_global_decls_from_stmts(
                    body,
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
                collect_global_decls_from_expr(
                    cond,
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                collect_global_decls_from_expr(
                    expr,
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
                for case in cases {
                    collect_global_decls_from_stmts(
                        &case.body,
                        global_names,
                        global_decl_types,
                        binding_types,
                        decls,
                    );
                }
                collect_global_decls_from_stmts(
                    default,
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_global_decls_from_expr(
                    cond,
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
                collect_global_decls_from_stmts(
                    then_body,
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
                collect_global_decls_from_stmts(
                    else_body,
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    collect_global_decls_from_stmts(
                        std::slice::from_ref(init.as_ref()),
                        global_names,
                        global_decl_types,
                        binding_types,
                        decls,
                    );
                }
                if let Some(cond) = cond {
                    collect_global_decls_from_expr(
                        cond,
                        global_names,
                        global_decl_types,
                        binding_types,
                        decls,
                    );
                }
                if let Some(update) = update {
                    collect_global_decls_from_stmts(
                        std::slice::from_ref(update.as_ref()),
                        global_names,
                        global_decl_types,
                        binding_types,
                        decls,
                    );
                }
                collect_global_decls_from_stmts(
                    body,
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
            }
            HirStmt::Return(None, _)
            | HirStmt::Label(_)
            | HirStmt::Goto(_)
            | HirStmt::Break
            | HirStmt::Continue => {}
        }
    }
}

pub(super) fn collect_global_decls_from_lvalue(
    lhs: &HirLValue,
    assigned_ty: Option<NirType>,
    global_names: &HashSet<String>,
    global_decl_types: &HashMap<String, NirType>,
    binding_types: &HashMap<String, NirType>,
    decls: &mut BTreeMap<String, NirType>,
) {
    match lhs {
        HirLValue::Var(name) if global_names.contains(name) => {
            let ty = global_decl_types
                .get(name)
                .cloned()
                .or(assigned_ty)
                .unwrap_or(NirType::Unknown);
            merge_global_decl_type(decls, name, ty);
        }
        HirLValue::Deref { ptr, .. } => collect_global_decls_from_expr(
            ptr,
            global_names,
            global_decl_types,
            binding_types,
            decls,
        ),
        HirLValue::Index { base, index, .. } => {
            collect_global_decls_from_expr(
                base,
                global_names,
                global_decl_types,
                binding_types,
                decls,
            );
            collect_global_decls_from_expr(
                index,
                global_names,
                global_decl_types,
                binding_types,
                decls,
            );
        }
        HirLValue::Var(_) => {}
        HirLValue::FieldAccess { base, .. } => {
            collect_global_decls_from_expr(
                base,
                global_names,
                global_decl_types,
                binding_types,
                decls,
            );
        }
    }
}

pub(super) fn collect_global_decls_from_expr(
    expr: &HirExpr,
    global_names: &HashSet<String>,
    global_decl_types: &HashMap<String, NirType>,
    binding_types: &HashMap<String, NirType>,
    decls: &mut BTreeMap<String, NirType>,
) {
    match expr {
        HirExpr::Var(name) | HirExpr::AddressOfGlobal(name) | HirExpr::AddressOfLocal(name)
            if global_names.contains(name) =>
        {
            let ty = global_decl_types.get(name).cloned().unwrap_or_else(|| {
                if matches!(
                    expr,
                    HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_)
                ) {
                    NirType::Unknown
                } else {
                    infer_global_decl_expr_type(expr, binding_types)
                }
            });
            merge_global_decl_type(decls, name, ty);
        }
        HirExpr::Cast { expr, .. }
        | HirExpr::Unary { expr, .. }
        | HirExpr::Load { ptr: expr, .. } => {
            collect_global_decls_from_expr(
                expr,
                global_names,
                global_decl_types,
                binding_types,
                decls,
            );
        }
        HirExpr::Binary { lhs, rhs, .. }
        | HirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            collect_global_decls_from_expr(
                lhs,
                global_names,
                global_decl_types,
                binding_types,
                decls,
            );
            collect_global_decls_from_expr(
                rhs,
                global_names,
                global_decl_types,
                binding_types,
                decls,
            );
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_global_decls_from_expr(
                cond,
                global_names,
                global_decl_types,
                binding_types,
                decls,
            );
            collect_global_decls_from_expr(
                then_expr,
                global_names,
                global_decl_types,
                binding_types,
                decls,
            );
            collect_global_decls_from_expr(
                else_expr,
                global_names,
                global_decl_types,
                binding_types,
                decls,
            );
        }
        HirExpr::Call { args, .. } => {
            for arg in args {
                collect_global_decls_from_expr(
                    arg,
                    global_names,
                    global_decl_types,
                    binding_types,
                    decls,
                );
            }
        }
        HirExpr::PtrOffset { base, .. }
        | HirExpr::AggregateCopy { src: base, .. }
        | HirExpr::FieldAccess { base, .. } => {
            collect_global_decls_from_expr(
                base,
                global_names,
                global_decl_types,
                binding_types,
                decls,
            );
        }
        HirExpr::Var(_)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::Const(_, _) => {}
    }
}

pub(super) fn infer_global_decl_expr_type(
    expr: &HirExpr,
    binding_types: &HashMap<String, NirType>,
) -> NirType {
    match expr {
        HirExpr::Var(name) | HirExpr::AddressOfGlobal(name) | HirExpr::AddressOfLocal(name) => {
            binding_types
                .get(name)
                .cloned()
                .unwrap_or_else(|| expr_type(expr))
        }
        HirExpr::Cast { ty, .. }
        | HirExpr::Unary { ty, .. }
        | HirExpr::Binary { ty, .. }
        | HirExpr::Select { ty, .. }
        | HirExpr::Call { ty, .. }
        | HirExpr::Load { ty, .. } => ty.clone(),
        HirExpr::Index { elem_ty, .. } => elem_ty.clone(),
        HirExpr::Const(_, ty) => ty.clone(),
        HirExpr::PtrOffset { .. } => expr_type(expr),
        HirExpr::FieldAccess { ty, .. } => ty.clone(),
        HirExpr::AggregateCopy { size, .. } => NirType::Aggregate {
            size: *size,
            fields: Vec::new(),
        },
    }
}

pub(super) fn global_decl_type_from_size(size: u64) -> Option<NirType> {
    match size {
        1 => Some(NirType::Int {
            bits: 8,
            signed: false,
        }),
        2 => Some(NirType::Int {
            bits: 16,
            signed: false,
        }),
        4 => Some(NirType::Int {
            bits: 32,
            signed: false,
        }),
        8 => Some(NirType::Int {
            bits: 64,
            signed: false,
        }),
        size if size <= u64::from(u32::MAX) => Some(NirType::Aggregate {
            size: size as u32,
            fields: Vec::new(),
        }),
        _ => None,
    }
}

/// How an undetermined global is spelled once nothing more can be learned.
///
/// `NirType::Unknown` is [`merge_global_decl_type`]'s "not known yet" marker --
/// a real type may still replace it, which is why the merge cannot commit and
/// this does. Rendering is the last point at which the answer is still open.
///
/// Printed as `undefined`, the spelling states no width at all, and the
/// benchmark's uniform recompilation fixup resolves it to `unsigned char`. So
/// a global we go on to dereference eight bytes wide gets defined as one, and
/// the codegen that follows is not the program's. `stdout` is the case that
/// showed it: declared `undefined`, read as `ulonglong *`.
///
/// Pointer width is the default because it is never *narrower* than the access
/// that made us name the global, which is the failure that matters here. It
/// remains a default rather than a recovery -- when the size table or the
/// assignment context knows better, `merge_global_decl_type` has already taken
/// that answer and this never runs.
pub(super) fn print_global_decl_type(ty: &NirType, options: &MlilPreviewOptions) -> String {
    if *ty != NirType::Unknown {
        return print_type(ty);
    }
    let bits = u32::try_from(options.pointer_size)
        .unwrap_or(8)
        .saturating_mul(8);
    print_type(&NirType::Int {
        bits: if bits == 0 { 64 } else { bits },
        signed: false,
    })
}

pub(super) fn merge_global_decl_type(
    decls: &mut BTreeMap<String, NirType>,
    name: &str,
    ty: NirType,
) {
    if ty == NirType::Unknown {
        decls.entry(name.to_string()).or_insert(NirType::Unknown);
        return;
    }
    match decls.get(name) {
        Some(existing) if *existing != NirType::Unknown => {}
        _ => {
            decls.insert(name.to_string(), ty);
        }
    }
}
