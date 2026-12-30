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

/// Each aggregate's members as its definition declares them: aggregate name
/// (without the keyword) to offset to member name and C type. A member spelled
/// as a byte array has no C type to read it as and is left out.
pub(super) type AggregateMembers = BTreeMap<String, BTreeMap<u32, (String, String)>>;

/// The definitions of every aggregate `aggregate_typedefs` names, and the
/// members they declare. Names follow the caller's variant scope.
pub(super) fn render_aggregate_declarations(
    aggregate_typedefs: &AggregateLayouts,
    abi: TargetCLayout,
) -> (String, AggregateMembers) {
    let mut declarations = String::new();
    let mut members = AggregateMembers::new();
    let mut emitted_agg_layouts: HashMap<(u32, u32), EmittedAggregate> = HashMap::new();
    let mut defined_undefined: HashSet<u32> = HashSet::new();
    for (&(size, variant), layout) in &aggregate_typedefs.layouts {
        let (resolved, _, _) =
            resolve_aggregate_members(size, &layout.fields, abi, &emitted_agg_layouts);
        let declared: BTreeMap<u32, (String, String)> = resolved
            .into_iter()
            .filter(|member| !member.is_byte_array)
            .map(|member| (member.offset, (member.name, member.c_type)))
            .collect();
        let name = aggregate_variant_type_name(size, variant);
        let name = name.strip_prefix("struct ").unwrap_or(&name).to_string();
        let (typedef_src, emitted) = render_aggregate_typedef_with_variant(
            size,
            variant,
            &layout.fields,
            abi,
            &emitted_agg_layouts,
            &mut defined_undefined,
        );
        declarations.push_str(&typedef_src);
        let alias = render_copied_aggregate_alias(size, layout);
        if !alias.is_empty() {
            members.insert(aggregate_type_name(size, false), declared.clone());
        }
        declarations.push_str(&alias);
        members.insert(name, declared);
        emitted_agg_layouts.insert((size, variant), emitted);
    }
    (declarations, members)
}

/// One block of what the C print emits before the function.
pub(super) enum UnitDecl {
    /// The struct definitions.
    Aggregates(String),
    /// A file-scope object.
    Global { name: String, text: String },
    /// A type name C does not define.
    Typedef { text: String },
    /// A prototype of a called function.
    Extern { name: String, text: String },
}

impl UnitDecl {
    pub(super) fn text(&self) -> &str {
        match self {
            Self::Aggregates(text)
            | Self::Global { text, .. }
            | Self::Typedef { text }
            | Self::Extern { text, .. } => text,
        }
    }
}

/// Everything the C print emits before the function. The declaration gate reads
/// this too, so whatever is added here is compared.
pub(super) struct UnitDeclarations {
    /// In print order.
    pub(super) blocks: Vec<UnitDecl>,
    /// The type names the unit defines, with their definitions.
    pub(super) type_names: Vec<(String, String)>,
    pub(super) members: AggregateMembers,
    pub(super) include_stdio: bool,
    /// Names the unit declares as functions or objects.
    pub(super) ordinary: HashSet<String>,
}

/// The declarations `printable` prints with. The caller holds the variant scope
/// of `aggregate_typedefs`.
pub(super) fn unit_declarations(
    printable: &HirFunction,
    decls: BTreeMap<String, NirType>,
    aggregate_typedefs: &AggregateLayouts,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
    profile: PrintProfile,
) -> UnitDeclarations {
    // A call to a name this unit does not define needs a declaration for the
    // result to compile as a project rather than as one loose function.
    let mut called_externs = collect_called_externs(printable);
    declare_internal_sentinels_as_printed(&mut called_externs, profile);
    let calls_stdio = called_externs
        .keys()
        .any(|name| is_stdio_declared_symbol(name) || called_api_uses_file_surface(name));
    called_externs.retain(|name, _| {
        !decls.contains_key(name)
            && (!is_stdio_declared_symbol(name) || options.declared_signatures.contains_key(name))
    });
    let include_stdio = function_uses_file_surface(printable) || calls_stdio;
    // Names this output declares as functions or objects are not types here.
    let ordinary = ordinary_names(printable, decls.keys().chain(called_externs.keys()));
    let type_names = collect_undefined_surface_types(printable, options, type_context, &ordinary);

    let mut blocks = Vec::new();
    let abi = TargetCLayout::from_options(options);
    let (aggregates, members) = render_aggregate_declarations(aggregate_typedefs, abi);
    if !aggregate_typedefs.layouts.is_empty() {
        blocks.push(UnitDecl::Aggregates(aggregates));
    }
    for (name, ty) in decls {
        let text = format!("{} {};\n", print_global_decl_type(&ty, options), name);
        blocks.push(UnitDecl::Global { name, text });
    }
    for (name, definition) in &type_names {
        let text = render_undefined_surface_type(name, definition, options, type_context);
        blocks.push(UnitDecl::Typedef { text });
    }
    if !called_externs.is_empty() {
        let argument_type = call_argument_type(printable, &options.global_names, profile);
        for (target, call) in &called_externs {
            let callee =
                type_context.and_then(|context| context.call_prototype_summaries.get(target));
            let text = render_called_extern(
                target,
                &call.return_type,
                options.declared_signatures.get(target),
                call.inferred_parameters(&argument_type, callee),
            );
            blocks.push(UnitDecl::Extern {
                name: target.clone(),
                text,
            });
        }
    }
    UnitDeclarations {
        blocks,
        type_names,
        members,
        include_stdio,
        ordinary,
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
    let global_decl_text = decls
        .iter()
        .map(|(name, ty)| (name.clone(), print_global_decl_type(ty, options)))
        .collect();
    let unit = unit_declarations(
        &printable,
        decls,
        &aggregate_typedefs,
        options,
        type_context,
        profile,
    );
    strip_clashing_surface_types(&mut printable, &unit.ordinary);
    let declarations: String = unit.blocks.iter().map(UnitDecl::text).collect();
    let (code, mut mappings) = super::super::printer::print_hir_function_with_address_spelling(
        &printable,
        Some(&options.global_names),
        Some(&address_spelling),
        profile,
        definitions,
        super::super::printer::CTarget::from_options(options),
        global_decl_text,
    );
    // The type names C does not define, wherever the text above or the
    // function itself uses them (#2765). They go first: the aggregate members
    // and prototypes in `declarations` are written in terms of them.
    let mut prelude =
        TypePrelude::for_texts([declarations.as_str(), code.as_str()], &unit.ordinary);
    if unit.include_stdio {
        prelude.include("stdio.h");
    }
    if unit.blocks.is_empty() && prelude.is_empty() {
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
