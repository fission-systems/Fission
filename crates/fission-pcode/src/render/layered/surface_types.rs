//! Typedef stubs for undefined surface type names and stdio `FILE` surface detection.

use super::*;

/// Type names the declarations keep, paired with what to define each as.
///
/// The printer keeps a `surface_type_name` only when the recovered type can
/// define it (see `surface_type_definition_source`), so every name reaching
/// here has an exact definition available: `typedef unsigned long long HWND;`,
/// `typedef struct s16 *LPRECT;`. Emitting them makes the unit compile
/// without the name meaning anything the recovered type did not already say --
/// same width, same stride, same arithmetic. Names the aggregate typedefs or C
/// itself already provide are left alone.
pub(super) fn collect_undefined_surface_types(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
) -> Vec<(String, String)> {
    // A parameter and its O0 spill can carry the same debug spelling while
    // only the parameter has been promoted to an aggregate. Keep the most
    // informative definition instead of letting the later scalar spill
    // overwrite the aggregate alias.
    let mut names: BTreeMap<String, (u8, String)> = BTreeMap::new();
    let mut valid_memo: BTreeMap<String, bool> = BTreeMap::new();
    let mut in_progress: HashSet<String> = HashSet::new();
    // The return type is not a binding, and leaving it out left every name
    // that only ever appears there undefined: `BOOL __dyn_tls_dtor(...)` with
    // no `BOOL`. Debug info supplies plenty of those.
    let return_surface = hir
        .surface_return_type_name
        .as_ref()
        .map(|name| (name.clone(), hir.return_type.clone()));
    let bindings = hir
        .params
        .iter()
        .chain(hir.locals.iter())
        .map(|binding| (binding.surface_type_name.clone(), binding.ty.clone()))
        .chain(return_surface.map(|(name, ty)| (Some(name), ty)));
    for (surface, ty) in bindings {
        let Some(surface) = surface.as_deref() else {
            continue;
        };
        let Some(base) = surface_type_alias_name(surface) else {
            continue;
        };
        // Anything C, the output's type declarations or an aggregate
        // typedef already provides.
        if is_aggregate_type_name(base) || is_known_c_type_name(base) {
            continue;
        }
        if lookup_function_type_alias(base, options, type_context).is_some() {
            names.insert(base.to_string(), (5, String::new()));
            continue;
        }
        if let Some(target) = type_context.and_then(|ctx| ctx.typedef_aliases.get(base))
            && typedef_dependencies_valid(
                base,
                options,
                type_context,
                &mut valid_memo,
                &mut in_progress,
            )
        {
            names.insert(base.to_string(), (5, target.clone()));
            continue;
        }
        let Some(source) = surface_type_definition_source(surface, &ty) else {
            continue;
        };
        let candidate = print_type(source);
        let candidate_rank = surface_type_definition_rank(source);
        let replace = names
            .get(base)
            .is_none_or(|(current_rank, _)| candidate_rank > *current_rank);
        if replace {
            names.insert(base.to_string(), (candidate_rank, candidate));
        }
    }

    // Expand transitive typedef dependencies (e.g. Bytef -> Byte, uLongf ->
    // uLong, z_streamp -> z_stream, alloc_func -> voidpf/uInt) and emit them
    // in deterministic topological order so every alias follows its target.
    let mut all_defs: BTreeMap<String, String> = names
        .into_iter()
        .map(|(name, (_, definition))| (name, definition))
        .collect();
    let mut expand_queue: Vec<String> = all_defs.keys().cloned().collect();
    while let Some(name) = expand_queue.pop() {
        for dep in typedef_dependencies(&name, options, type_context) {
            if is_aggregate_type_name(&dep)
                || is_known_c_type_name(&dep)
                || all_defs.contains_key(&dep)
            {
                continue;
            }
            if lookup_function_type_alias(&dep, options, type_context).is_some() {
                all_defs.insert(dep.clone(), String::new());
                expand_queue.push(dep);
            } else if let Some(target) = type_context.and_then(|ctx| ctx.typedef_aliases.get(&dep))
            {
                all_defs.insert(dep.clone(), target.clone());
                expand_queue.push(dep);
            }
        }
    }

    let mut ordered = Vec::with_capacity(all_defs.len());
    let mut visited = HashSet::new();
    let mut visiting = HashSet::new();
    let keys: Vec<String> = all_defs.keys().cloned().collect();
    for key in keys {
        topo_visit_typedef(
            &key,
            &all_defs,
            options,
            type_context,
            &mut visited,
            &mut visiting,
            &mut ordered,
        );
    }
    ordered
}

pub(super) fn lookup_function_type_alias<'a>(
    name: &str,
    options: &'a MlilPreviewOptions,
    type_context: Option<&'a NirTypeContext>,
) -> Option<&'a NirFunctionType> {
    options
        .function_type_aliases
        .get(name)
        .or_else(|| type_context.and_then(|ctx| ctx.function_type_aliases.get(name)))
}

fn typedef_dependencies(
    name: &str,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
) -> Vec<String> {
    let mut deps = Vec::new();
    if let Some(fn_ty) = lookup_function_type_alias(name, options, type_context) {
        deps.extend(referenced_type_identifiers(&fn_ty.return_type));
        for param in &fn_ty.param_types {
            deps.extend(referenced_type_identifiers(param));
        }
    } else if let Some(target) = type_context.and_then(|ctx| ctx.typedef_aliases.get(name)) {
        deps.extend(referenced_type_identifiers(target));
    }
    deps.sort();
    deps.dedup();
    deps
}

fn typedef_dependencies_valid(
    name: &str,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
    memo: &mut BTreeMap<String, bool>,
    in_progress: &mut HashSet<String>,
) -> bool {
    if let Some(&cached) = memo.get(name) {
        return cached;
    }
    if !in_progress.insert(name.to_string()) {
        return false;
    }
    let valid = if let Some(fn_ty) = lookup_function_type_alias(name, options, type_context) {
        !fn_ty.return_type.contains("<anonymous>")
            && fn_ty
                .param_types
                .iter()
                .all(|param| !param.contains("<anonymous>"))
            && typedef_dependencies(name, options, type_context)
                .into_iter()
                .all(|dep| {
                    is_known_c_type_name(&dep)
                        || is_aggregate_type_name(&dep)
                        || ((lookup_function_type_alias(&dep, options, type_context).is_some()
                            || type_context
                                .is_some_and(|ctx| ctx.typedef_aliases.contains_key(&dep)))
                            && typedef_dependencies_valid(
                                &dep,
                                options,
                                type_context,
                                memo,
                                in_progress,
                            ))
                })
    } else if let Some(target) = type_context.and_then(|ctx| ctx.typedef_aliases.get(name)) {
        !target.is_empty()
            && !target.contains("<anonymous>")
            && typedef_dependencies(name, options, type_context)
                .into_iter()
                .all(|dep| {
                    is_known_c_type_name(&dep)
                        || is_aggregate_type_name(&dep)
                        || ((lookup_function_type_alias(&dep, options, type_context).is_some()
                            || type_context
                                .is_some_and(|ctx| ctx.typedef_aliases.contains_key(&dep)))
                            && typedef_dependencies_valid(
                                &dep,
                                options,
                                type_context,
                                memo,
                                in_progress,
                            ))
                })
    } else {
        false
    };
    in_progress.remove(name);
    memo.insert(name.to_string(), valid);
    valid
}

fn topo_visit_typedef(
    name: &str,
    all_defs: &BTreeMap<String, String>,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
    visited: &mut HashSet<String>,
    visiting: &mut HashSet<String>,
    ordered: &mut Vec<(String, String)>,
) {
    if visited.contains(name) || !visiting.insert(name.to_string()) {
        return;
    }
    for dep in typedef_dependencies(name, options, type_context) {
        if all_defs.contains_key(&dep) {
            topo_visit_typedef(
                &dep,
                all_defs,
                options,
                type_context,
                visited,
                visiting,
                ordered,
            );
        }
    }
    visiting.remove(name);
    visited.insert(name.to_string());
    if let Some(definition) = all_defs.get(name) {
        ordered.push((name.to_string(), definition.clone()));
    }
}

/// Extract non-keyword, non-tag C type identifiers from a type expression so
/// transitive typedef dependencies are declared before their dependents.
fn referenced_type_identifiers(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut skip_next_tag = false;
    let mut current = String::new();
    let flush = |word: &mut String, skip_next_tag: &mut bool, out: &mut Vec<String>| {
        if word.is_empty() {
            return;
        }
        let token = std::mem::take(word);
        if *skip_next_tag {
            *skip_next_tag = false;
            return;
        }
        if matches!(token.as_str(), "struct" | "union" | "enum" | "class") {
            *skip_next_tag = true;
            return;
        }
        if matches!(
            token.as_str(),
            "const" | "volatile" | "restrict" | "signed" | "unsigned"
        ) || is_known_c_type_name(&token)
        {
            return;
        }
        if is_c_identifier(&token) {
            out.push(token);
        }
    };
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            current.push(ch);
        } else {
            flush(&mut current, &mut skip_next_tag, &mut tokens);
        }
    }
    flush(&mut current, &mut skip_next_tag, &mut tokens);
    tokens
}

/// The typedef that defines one name [`collect_undefined_surface_types`]
/// found: a function-pointer alias when the options know the name as one,
/// otherwise the recovered definition.
pub(super) fn render_undefined_surface_type(
    name: &str,
    definition: &str,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
) -> String {
    match lookup_function_type_alias(name, options, type_context) {
        Some(function_type) => format!(
            "typedef {};\n",
            render_function_type_definition(function_type, name)
        ),
        None => format!("typedef {definition} {name};\n"),
    }
}

pub(super) fn render_function_type_definition(
    function_type: &NirFunctionType,
    alias: &str,
) -> String {
    let return_type = if function_type.return_type.trim().is_empty() {
        "void"
    } else {
        function_type.return_type.trim()
    };
    let mut params = function_type
        .param_types
        .iter()
        .map(|param| param.trim())
        .filter(|param| !param.is_empty())
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    if function_type.variadic {
        params.push("...".to_string());
    }
    let params = if params.is_empty() {
        "void".to_string()
    } else {
        params.join(", ")
    };
    format!("{return_type} (*{alias})({params})")
}

/// Rank competing definitions for one recovered C surface alias.
///
/// Debug information can describe a formal and its compiler-generated spill
/// with the same source-level name. The formal may have a recovered aggregate
/// layout while the spill is still represented as a scalar pointer. Aggregate
/// structure is the stronger declaration contract for both field accesses and
/// the emitted typedef, so it must win the merge.
pub(super) fn surface_type_definition_rank(ty: &NirType) -> u8 {
    match ty {
        NirType::Aggregate { fields, .. } => {
            if fields.is_empty() {
                3
            } else {
                4
            }
        }
        NirType::Ptr(inner) => 1 + surface_type_definition_rank(inner),
        NirType::Int { .. } | NirType::Float { .. } | NirType::Bool | NirType::Vector(_) => 1,
        NirType::Unknown => 0,
    }
}

/// Extract the identifier of a user-defined surface type after its C
/// qualifiers. `surface_type_name` is a declaration spelling, so a debug
/// parameter may legitimately arrive as `const tm *`; the old declaration
/// collector treated `const tm` as one non-identifier token and omitted the
/// typedef that makes the recovered name compile.
pub(super) fn surface_type_alias_name(surface: &str) -> Option<&str> {
    let base = surface
        .trim_end_matches(|c: char| c == '*' || c.is_whitespace())
        .trim();
    let mut alias = None;
    for word in base.split_whitespace() {
        if matches!(word, "const" | "volatile" | "restrict") {
            continue;
        }
        if alias.is_some() {
            return None;
        }
        alias = Some(word);
    }
    alias.filter(|name| is_c_identifier(name))
}

/// Whether C, `<stdio.h>` or the output's own type declarations
/// ([`OUTPUT_TYPE_DECLARATIONS`](super::super::printer::OUTPUT_TYPE_DECLARATIONS))
/// already provide `name`; a typedef for one would be a redefinition.
pub(super) fn is_known_c_type_name(name: &str) -> bool {
    name == "FILE" || C_TYPE_KEYWORDS.contains(&name) || is_output_declared_type(name)
}

pub(super) fn function_uses_file_surface(hir: &HirFunction) -> bool {
    hir.params
        .iter()
        .chain(hir.locals.iter())
        .filter_map(|binding| binding.surface_type_name.as_deref())
        .chain(hir.surface_return_type_name.as_deref())
        .any(|surface| surface_type_alias_name(surface) == Some("FILE"))
}

pub(super) fn is_stdio_declared_symbol(name: &str) -> bool {
    let canonical = name
        .rsplit_once('!')
        .map(|(_, symbol)| symbol)
        .unwrap_or(name);
    let canonical = canonical.strip_prefix("__imp_").unwrap_or(canonical);
    let canonical = canonical.trim_start_matches('_');
    matches!(canonical, "fopen" | "setvbuf")
}

pub(super) fn known_variadic_api_signature(name: &str) -> Option<ApiSignature> {
    if !is_known_variadic_runtime_symbol(name) {
        return None;
    }
    let canonical = canonical_variadic_runtime_symbol(name);
    SIGNATURE_RESOURCES
        .api_signature(name)
        .or_else(|| SIGNATURE_RESOURCES.api_signature(&canonical))
        .cloned()
}

pub(super) fn called_api_uses_file_surface(name: &str) -> bool {
    known_variadic_api_signature(name).is_some_and(|signature| {
        signature
            .params
            .iter()
            .any(|param| surface_type_alias_name(&param.type_name) == Some("FILE"))
    })
}
