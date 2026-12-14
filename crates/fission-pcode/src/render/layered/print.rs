//! Printing one function: global/aggregate preparation and the provenance-tracking print.

use super::*;

pub(super) fn render_hir_function_with_profile(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    profile: PrintProfile,
) -> String {
    render_hir_function_with_provenance(hir, options, None, profile, &HashMap::new()).0
}

/// What printing `hir` starts from: the tree with its mapped-address globals
/// declared at file scope, and the aggregate layouts it references.
pub(super) struct PreparedPrint {
    pub(super) printable: HirFunction,
    pub(super) decls: BTreeMap<String, NirType>,
    pub(super) address_spelling: super::super::globals::AddressSpelling,
    pub(super) aggregate_typedefs: AggregateLayouts,
}

pub(super) fn prepare_print(hir: &HirFunction, options: &MlilPreviewOptions) -> PreparedPrint {
    prepare_print_with_context(hir, options, None)
}

fn prepare_print_with_context(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
) -> PreparedPrint {
    let mut printable = hir.clone();
    if has_unknown_arity_declaration(hir) {
        // An unknown-arity thunk is a declaration in C11. Its forwarding
        // body cannot be defined faithfully without knowing its parameters.
        printable.body.clear();
        printable.locals.clear();
    }
    let (decls, address_spelling) =
        printed_global_decls_with_context(&printable, options, type_context);
    // Address-spelled globals could have acquired a rescue Temp binding in an
    // older/alternate lowering path. Once the mapped address and a referenced
    // global declaration prove the storage class, do not print a shadowing
    // automatic declaration for the same object.
    printable
        .locals
        .retain(|binding| !decls.contains_key(&binding.name));
    give_fieldless_references_their_reads(&mut printable);
    let aggregate_typedefs = collect_referenced_aggregate_typedefs(&printable, decls.values());
    PreparedPrint {
        printable,
        decls,
        address_spelling,
        aggregate_typedefs,
    }
}

fn cast_imported_pointer_arguments(
    function: &mut HirFunction,
    signatures: &HashMap<String, &'static ApiSignature>,
    options: &MlilPreviewOptions,
    argument_type: &impl Fn(&HirExpr) -> Option<String>,
) {
    for local in &mut function.locals {
        if let Some(initializer) = &mut local.initializer {
            cast_imported_pointer_arguments_in_expr(
                initializer,
                signatures,
                options,
                argument_type,
            );
        }
    }
    cast_imported_pointer_arguments_in_stmts(
        &mut function.body,
        signatures,
        options,
        argument_type,
    );
}

fn cast_imported_pointer_arguments_in_stmts(
    statements: &mut [HirStmt],
    signatures: &HashMap<String, &'static ApiSignature>,
    options: &MlilPreviewOptions,
    argument_type: &impl Fn(&HirExpr) -> Option<String>,
) {
    for statement in statements {
        match statement {
            HirStmt::Assign { lhs, rhs, .. } => {
                match lhs {
                    HirLValue::Var(_) => {}
                    HirLValue::Deref { ptr, .. } | HirLValue::FieldAccess { base: ptr, .. } => {
                        cast_imported_pointer_arguments_in_expr(
                            ptr,
                            signatures,
                            options,
                            argument_type,
                        );
                    }
                    HirLValue::Index { base, index, .. } => {
                        cast_imported_pointer_arguments_in_expr(
                            base,
                            signatures,
                            options,
                            argument_type,
                        );
                        cast_imported_pointer_arguments_in_expr(
                            index,
                            signatures,
                            options,
                            argument_type,
                        );
                    }
                }
                cast_imported_pointer_arguments_in_expr(rhs, signatures, options, argument_type);
            }
            HirStmt::VaStart { va_list, .. }
            | HirStmt::Expr(va_list, _)
            | HirStmt::Return(Some(va_list), _) => {
                cast_imported_pointer_arguments_in_expr(
                    va_list,
                    signatures,
                    options,
                    argument_type,
                );
            }
            HirStmt::Block(body) => {
                cast_imported_pointer_arguments_in_stmts(body, signatures, options, argument_type)
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                cast_imported_pointer_arguments_in_expr(expr, signatures, options, argument_type);
                for case in cases {
                    cast_imported_pointer_arguments_in_stmts(
                        &mut case.body,
                        signatures,
                        options,
                        argument_type,
                    );
                }
                cast_imported_pointer_arguments_in_stmts(
                    default,
                    signatures,
                    options,
                    argument_type,
                );
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                cast_imported_pointer_arguments_in_expr(cond, signatures, options, argument_type);
                cast_imported_pointer_arguments_in_stmts(
                    then_body,
                    signatures,
                    options,
                    argument_type,
                );
                cast_imported_pointer_arguments_in_stmts(
                    else_body,
                    signatures,
                    options,
                    argument_type,
                );
            }
            HirStmt::While { cond, body, .. } | HirStmt::DoWhile { cond, body, .. } => {
                cast_imported_pointer_arguments_in_expr(cond, signatures, options, argument_type);
                cast_imported_pointer_arguments_in_stmts(body, signatures, options, argument_type);
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    cast_imported_pointer_arguments_in_stmts(
                        std::slice::from_mut(init.as_mut()),
                        signatures,
                        options,
                        argument_type,
                    );
                }
                if let Some(cond) = cond {
                    cast_imported_pointer_arguments_in_expr(
                        cond,
                        signatures,
                        options,
                        argument_type,
                    );
                }
                if let Some(update) = update {
                    cast_imported_pointer_arguments_in_stmts(
                        std::slice::from_mut(update.as_mut()),
                        signatures,
                        options,
                        argument_type,
                    );
                }
                cast_imported_pointer_arguments_in_stmts(body, signatures, options, argument_type);
            }
            HirStmt::Label(_)
            | HirStmt::Goto(_)
            | HirStmt::Return(None, _)
            | HirStmt::Break
            | HirStmt::Continue => {}
        }
    }
}

fn cast_imported_pointer_arguments_in_expr(
    expression: &mut HirExpr,
    signatures: &HashMap<String, &'static ApiSignature>,
    options: &MlilPreviewOptions,
    argument_type: &impl Fn(&HirExpr) -> Option<String>,
) {
    match expression {
        HirExpr::Call { target, args, .. } => {
            if let Some(signature) = signatures.get(target) {
                for (index, argument) in args.iter_mut().enumerate() {
                    let Some(parameter) = signature.params.get(index) else {
                        continue;
                    };
                    let surface =
                        runtime_api_parameter_surface_type(target, index, &parameter.type_name);
                    let Some(expected_type) = api_pointer_type(&surface, options) else {
                        continue;
                    };
                    let NirType::Ptr(pointee) = &expected_type else {
                        continue;
                    };
                    if **pointee == NirType::Unknown {
                        continue;
                    }
                    let Some(actual_type) = argument_type(argument) else {
                        continue;
                    };
                    if actual_type.contains("void *") {
                        continue;
                    }
                    if actual_type.contains('*')
                        && normalized_pointer_surface(&actual_type)
                            == normalized_pointer_surface(&print_type(&expected_type))
                    {
                        continue;
                    }
                    // The trusted import contract decides how the callee
                    // interprets this argument. Keep its recovered value
                    // intact and make a mismatched pointer conversion explicit
                    // in emitted C, whether inference recovered another
                    // pointer type or only an integer address.
                    let original = std::mem::replace(argument, HirExpr::Const(0, NirType::Unknown));
                    *argument = HirExpr::Cast {
                        ty: expected_type,
                        expr: Box::new(original),
                    };
                }
            }
            for argument in args {
                cast_imported_pointer_arguments_in_expr(
                    argument,
                    signatures,
                    options,
                    argument_type,
                );
            }
        }
        HirExpr::Cast { expr, .. }
        | HirExpr::Unary { expr, .. }
        | HirExpr::Load { ptr: expr, .. }
        | HirExpr::PtrOffset { base: expr, .. }
        | HirExpr::AggregateCopy { src: expr, .. }
        | HirExpr::FieldAccess { base: expr, .. } => {
            cast_imported_pointer_arguments_in_expr(expr, signatures, options, argument_type);
        }
        HirExpr::Binary { lhs, rhs, .. }
        | HirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            cast_imported_pointer_arguments_in_expr(lhs, signatures, options, argument_type);
            cast_imported_pointer_arguments_in_expr(rhs, signatures, options, argument_type);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            cast_imported_pointer_arguments_in_expr(cond, signatures, options, argument_type);
            cast_imported_pointer_arguments_in_expr(then_expr, signatures, options, argument_type);
            cast_imported_pointer_arguments_in_expr(else_expr, signatures, options, argument_type);
        }
        HirExpr::Var(_)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::Const(_, _) => {}
    }
}

fn normalized_pointer_surface(surface: &str) -> String {
    surface
        .split_whitespace()
        .filter(|word| !matches!(*word, "const" | "volatile" | "restrict"))
        .collect()
}

/// Run `f` with aggregate names spelled as printing `hir` spells them, so
/// the type names a consumer reads beside the code (recovered variables,
/// printed globals) are the ones the code uses.
pub(crate) fn with_printed_aggregate_names<R>(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    f: impl FnOnce(&AggregateVariantScope) -> R,
) -> R {
    let prepared = prepare_print(hir, options);
    let names = AggregateVariantScope::enter(prepared.aggregate_typedefs.variants);
    f(&names)
}

pub(crate) fn render_hir_function_with_provenance(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
    profile: PrintProfile,
    definitions: &HashMap<String, u64>,
) -> (String, Vec<super::RecoveredLineMapping>) {
    let PreparedPrint {
        mut printable,
        mut decls,
        address_spelling,
        aggregate_typedefs,
    } = prepare_print_with_context(hir, options, type_context);
    adopt_function_aggregate_layouts(&mut printable, &mut decls, &aggregate_typedefs);
    insert_variant_casts(&mut printable, &aggregate_typedefs);
    // Layouts of one size that disagree about a member print under distinct
    // names for as long as this function is being printed. Always entered,
    // so a table from an enclosing print can never apply to this one.
    let _variant_names = AggregateVariantScope::enter(aggregate_typedefs.variants.clone());
    // A call to a name this unit does not define needs a declaration for the
    // result to compile as a project rather than as one loose function.
    let imported_api_signatures = {
        let mut calls = collect_called_externs(&printable);
        declare_internal_sentinels_as_printed(&mut calls, profile);
        calls
            .keys()
            .filter_map(|target| {
                imported_api_signature(target, options, type_context)
                    .map(|signature| (target.clone(), signature))
            })
            .collect::<HashMap<_, _>>()
    };
    if !imported_api_signatures.is_empty() {
        let argument_type = call_argument_type(hir, &options.global_names, profile);
        cast_imported_pointer_arguments(
            &mut printable,
            &imported_api_signatures,
            options,
            &argument_type,
        );
    }
    let undefined_types = collect_undefined_surface_types(&printable, options);
    let mut called_externs = collect_called_externs(&printable);
    declare_internal_sentinels_as_printed(&mut called_externs, profile);
    let calls_stdio = called_externs.keys().any(|name| {
        is_stdio_declared_symbol(name)
            || called_api_uses_file_surface(name)
            || imported_api_signatures
                .get(name)
                .is_some_and(|signature| api_signature_mentions_type(signature, "FILE"))
    });
    let needs_stddef = imported_api_signatures
        .values()
        .any(|signature| api_signature_mentions_type(signature, "size_t"));
    let needs_sys_types = !options.format.starts_with("PE")
        && imported_api_signatures
            .values()
            .any(|signature| api_signature_mentions_type(signature, "ssize_t"));
    called_externs.retain(|name, _| {
        !decls.contains_key(name)
            && (!is_stdio_declared_symbol(name) || options.declared_signatures.contains_key(name))
    });
    let include_stdio = function_uses_file_surface(&printable) || calls_stdio;
    if decls.is_empty()
        && aggregate_typedefs.layouts.is_empty()
        && called_externs.is_empty()
        && undefined_types.is_empty()
        && !include_stdio
    {
        return super::super::printer::print_hir_function_with_address_spelling(
            &printable,
            Some(&options.global_names),
            Some(&address_spelling),
            profile,
            definitions,
        );
    }

    let mut rendered = String::new();
    if needs_stddef {
        rendered.push_str("#include <stddef.h>\n");
    }
    if needs_sys_types {
        rendered.push_str("#include <sys/types.h>\n");
    }
    if include_stdio {
        rendered.push_str("#include <stdio.h>\n");
    }
    let abi = TargetCLayout::from_options(options);
    let mut emitted_agg_layouts: HashMap<(u32, u32), EmittedAggregate> = HashMap::new();
    let mut defined_undefined: HashSet<u32> = HashSet::new();
    for (&(size, variant), layout) in &aggregate_typedefs.layouts {
        let (typedef_src, emitted) = render_aggregate_typedef_with_variant(
            size,
            variant,
            &layout.fields,
            abi,
            &emitted_agg_layouts,
            &mut defined_undefined,
        );
        rendered.push_str(&typedef_src);
        rendered.push_str(&render_copied_aggregate_alias(size, layout));
        emitted_agg_layouts.insert((size, variant), emitted);
    }
    for (name, ty) in decls {
        rendered.push_str(&format!(
            "{} {};\n",
            print_global_decl_type(&ty, options),
            name
        ));
    }
    for (name, definition) in &undefined_types {
        if let Some(function_type) = options.function_type_aliases.get(name) {
            rendered.push_str(&format!(
                "typedef {};\n",
                render_function_type_definition(function_type, name)
            ));
        } else {
            rendered.push_str(&format!("typedef {definition} {name};\n"));
        }
    }
    let argument_type = call_argument_type(&printable, &options.global_names, profile);
    for (target, call) in &called_externs {
        if let Some(signature) = imported_api_signatures.get(target)
            && let Some(declaration) = render_imported_api_extern(target, signature, options)
        {
            rendered.push_str(&declaration);
            continue;
        }
        let callee = type_context.and_then(|context| context.call_prototype_summaries.get(target));
        rendered.push_str(&render_called_extern(
            target,
            &call.return_type,
            options.declared_signatures.get(target),
            call.inferred_parameters(&argument_type, callee),
        ));
    }
    rendered.push('\n');
    let prefix_lines = rendered.bytes().filter(|byte| *byte == b'\n').count();
    let (code, mut mappings) = super::super::printer::print_hir_function_with_address_spelling(
        &printable,
        Some(&options.global_names),
        Some(&address_spelling),
        profile,
        definitions,
    );
    for mapping in &mut mappings {
        mapping.line_number += prefix_lines;
    }
    rendered.push_str(&code);
    (rendered, mappings)
}
