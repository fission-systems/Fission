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
///
/// One preparation serves every reader of one print. The code, the type
/// names reported beside it and the globals it declares are all read off the
/// same tree under the same options, so the caller that needs several of
/// them prepares once and hands the preparation to each.
#[derive(Debug, PartialEq)]
pub(crate) struct PreparedPrint {
    pub(super) printable: HirFunction,
    pub(super) decls: BTreeMap<String, NirType>,
    pub(super) address_spelling: super::super::globals::AddressSpelling,
    pub(super) aggregate_typedefs: AggregateLayouts,
    /// The print is a declaration alone (`has_unknown_arity_declaration`):
    /// it has no body, and so declares no global.
    pub(super) declaration_only: bool,
}

impl PreparedPrint {
    /// Run `f` with aggregate names spelled as this print spells them, so
    /// the type names a consumer reads beside the code (recovered variables,
    /// printed globals) are the ones the code uses.
    pub(crate) fn with_aggregate_names<R>(&self, f: impl FnOnce(&AggregateVariantScope) -> R) -> R {
        let names = AggregateVariantScope::enter(self.aggregate_typedefs.variants.clone());
        f(&names)
    }
}

pub(crate) fn prepare_print(hir: &HirFunction, options: &MlilPreviewOptions) -> PreparedPrint {
    let mut printable = hir.clone();
    let declaration_only = has_unknown_arity_declaration(hir);
    if declaration_only {
        // An unknown-arity thunk is a declaration in C11. Its forwarding
        // body cannot be defined faithfully without knowing its parameters.
        printable.body.clear();
        printable.locals.clear();
    }
    let (decls, address_spelling) = printed_global_decls(&printable, options);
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
        declaration_only,
    }
}

pub(crate) fn render_hir_function_with_provenance(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
    profile: PrintProfile,
    definitions: &HashMap<String, u64>,
) -> (String, Vec<super::RecoveredLineMapping>) {
    render_prepared_print(
        prepare_print(hir, options),
        options,
        type_context,
        profile,
        definitions,
    )
}

/// Print the tree `prepared` was prepared from, under the options it was
/// prepared with.
pub(crate) fn render_prepared_print(
    prepared: PreparedPrint,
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
        declaration_only: _,
    } = prepared;
    adopt_function_aggregate_layouts(&mut printable, &mut decls, &aggregate_typedefs);
    insert_variant_casts(&mut printable, &aggregate_typedefs);
    // Layouts of one size that disagree about a member print under distinct
    // names for as long as this function is being printed. Always entered,
    // so a table from an enclosing print can never apply to this one.
    let _variant_names = AggregateVariantScope::enter(aggregate_typedefs.variants.clone());
    // A call to a name this unit does not define needs a declaration for the
    // result to compile as a project rather than as one loose function.
    let undefined_types = collect_undefined_surface_types(&printable, options);
    let mut called_externs = collect_called_externs(&printable);
    declare_internal_sentinels_as_printed(&mut called_externs, profile);
    let calls_stdio = called_externs
        .keys()
        .any(|name| is_stdio_declared_symbol(name) || called_api_uses_file_surface(name));
    called_externs.retain(|name, _| {
        !decls.contains_key(name)
            && (!is_stdio_declared_symbol(name) || options.declared_signatures.contains_key(name))
    });
    let include_stdio = function_uses_file_surface(&printable) || calls_stdio;
    let has_declarations = !decls.is_empty()
        || !aggregate_typedefs.layouts.is_empty()
        || !called_externs.is_empty()
        || !undefined_types.is_empty();
    // Names this output declares as functions or objects are not types here.
    let ordinary = ordinary_names(&printable, decls.keys().chain(called_externs.keys()));

    let mut declarations = String::new();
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
        declarations.push_str(&typedef_src);
        declarations.push_str(&render_copied_aggregate_alias(size, layout));
        emitted_agg_layouts.insert((size, variant), emitted);
    }
    for (name, ty) in decls {
        declarations.push_str(&format!(
            "{} {};\n",
            print_global_decl_type(&ty, options),
            name
        ));
    }
    for (name, definition) in &undefined_types {
        declarations.push_str(&render_undefined_surface_type(name, definition, options));
    }
    if !called_externs.is_empty() {
        let argument_type = call_argument_type(&printable, &options.global_names, profile);
        for (target, call) in &called_externs {
            let callee =
                type_context.and_then(|context| context.call_prototype_summaries.get(target));
            declarations.push_str(&render_called_extern(
                target,
                &call.return_type,
                options.declared_signatures.get(target),
                call.inferred_parameters(&argument_type, callee),
            ));
        }
    }
    let (code, mut mappings) = super::super::printer::print_hir_function_with_address_spelling(
        &printable,
        Some(&options.global_names),
        Some(&address_spelling),
        profile,
        definitions,
    );
    // The type names C does not define, wherever the text above or the
    // function itself uses them (#2765). They go first: the aggregate members
    // and prototypes in `declarations` are written in terms of them.
    let mut prelude = TypePrelude::for_texts([declarations.as_str(), code.as_str()], &ordinary);
    if include_stdio {
        prelude.include("stdio.h");
    }
    if !has_declarations && prelude.is_empty() {
        return (code, mappings);
    }

    let mut rendered = prelude.render();
    rendered.push_str(&declarations);
    rendered.push('\n');
    let prefix_lines = rendered.bytes().filter(|byte| *byte == b'\n').count();
    for mapping in &mut mappings {
        mapping.line_number += prefix_lines;
    }
    rendered.push_str(&code);
    (rendered, mappings)
}
