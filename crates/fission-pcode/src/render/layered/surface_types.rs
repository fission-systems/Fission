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
/// itself already provide are left alone, and a name the C implementation
/// provides never gets here: its spelling carries its definition in place of
/// the name instead ([`c_surface_type_name`]), because the output cannot
/// define it.
pub(super) fn collect_undefined_surface_types(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
    ordinary: &HashSet<String>,
) -> Vec<(String, String)> {
    // A parameter and its O0 spill can carry the same debug spelling while
    // only the parameter has been promoted to an aggregate. Keep the most
    // informative definition instead of letting the later scalar spill
    // overwrite the aggregate alias.
    let mut names: BTreeMap<String, (u8, String)> = BTreeMap::new();
    let mut valid_memo: BTreeMap<String, bool> = BTreeMap::new();
    let mut in_progress: HashSet<String> = HashSet::new();
    // Aliases still to declare, each with the recovered type it stands for
    // where the code shows one.
    let mut aliases: Vec<(String, Option<NirType>)> = Vec::new();
    // The return type is not a binding, and leaving it out left every name
    // that only ever appears there undefined: `BOOL __dyn_tls_dtor(...)` with
    // no `BOOL`. Debug info supplies plenty of those.
    let return_surface =
        c_surface_type_name(hir.surface_return_type_name.as_deref(), &hir.return_type)
            .map(|name| (name, &hir.return_type));
    let bindings = hir
        .params
        .iter()
        .chain(hir.locals.iter())
        .filter_map(|binding| {
            c_surface_type_name(binding.surface_type_name.as_deref(), &binding.ty)
                .map(|name| (name, &binding.ty))
        })
        .chain(return_surface);
    for (surface, ty) in bindings {
        let surface = surface.as_ref();
        let Some(base) = surface_type_alias_name(surface) else {
            continue;
        };
        // Anything C, the output's type declarations, an aggregate typedef,
        // or an ordinary function/object name already provides.
        if is_aggregate_type_name(base) || is_known_c_type_name(base) || ordinary.contains(base) {
            continue;
        }
        // A function-pointer alias spells its own signature, so it is
        // declared as given; only its dependencies are checked below.
        if lookup_function_type_alias(base, options, type_context).is_some()
            || typedef_dependencies_valid(
                base,
                options,
                type_context,
                ordinary,
                &mut valid_memo,
                &mut in_progress,
            )
        {
            let stands_for = surface_type_definition_source(surface, ty).cloned();
            aliases.push((base.to_string(), stands_for));
            continue;
        }
        let Some(source) = surface_type_definition_source(surface, ty) else {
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

    // Declare each alias and, transitively, what it depends on (e.g. Bytef ->
    // Byte, z_streamp -> z_stream, alloc_func -> voidpf/uInt), to be emitted
    // in deterministic topological order so every alias follows its target.
    // Validity rejects cycles, so this walk ends; each name is visited once per
    // recovered type it stands for.
    let mut declared: HashSet<(String, Option<String>)> = HashSet::new();
    // Names whose uses recovered different layouts for the tag behind them.
    let mut disputed: HashSet<String> = HashSet::new();
    while let Some((name, stands_for)) = aliases.pop() {
        if ordinary.contains(&name)
            || !declared.insert((name.clone(), stands_for.as_ref().map(print_type)))
        {
            continue;
        }
        let mut behind_target = None;
        let (rank, definition) = if lookup_function_type_alias(&name, options, type_context)
            .is_some()
        {
            (5, String::new())
        } else if let Some(target) = type_context.and_then(|ctx| ctx.typedef_aliases.get(&name)) {
            let stands_for = stands_for.as_ref();
            match stands_for.and_then(|ty| define_tag_from_recovered_type(target, ty)) {
                Some(recovered) => recovered,
                None => {
                    let stars = target.matches('*').count();
                    behind_target = stands_for.and_then(|ty| pointee_after(ty, stars));
                    (5, target.clone())
                }
            }
        } else {
            continue;
        };
        match names.get(&name) {
            Some((current_rank, current)) if rank == 7 && *current_rank == 7 => {
                if *current != definition {
                    disputed.insert(name.clone());
                }
            }
            Some((current_rank, _)) if rank <= *current_rank => {}
            _ => {
                names.insert(name.clone(), (rank, definition));
            }
        }
        for dep in typedef_dependencies(&name, options, type_context) {
            if is_aggregate_type_name(&dep) || is_known_c_type_name(&dep) || ordinary.contains(&dep)
            {
                continue;
            }
            // Declaring an alias with a missing dependency would only move the
            // undefined name one line up, and the C library's headers define
            // its own names.
            if !is_implementation_type_name(&dep)
                && typedef_dependencies_valid(
                    &dep,
                    options,
                    type_context,
                    ordinary,
                    &mut valid_memo,
                    &mut in_progress,
                )
            {
                aliases.push((dep, behind_target.cloned()));
            }
        }
    }
    // No one layout is right for a disputed name, so it keeps its tag,
    // whatever order the uses came in.
    for name in disputed {
        if let Some(target) = type_context.and_then(|ctx| ctx.typedef_aliases.get(&name)) {
            names.insert(name, (5, target.clone()));
        }
    }
    let all_defs: BTreeMap<String, String> = names
        .into_iter()
        .map(|(name, (_, definition))| (name, definition))
        .collect();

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

/// Clear any debug-info surface type spelling whose alias name clashes with
/// an ordinary function or object declared in the same output (#2787).
///
/// The binding then prints with its recovered type (e.g. `struct s8 *`) while
/// `struct stat *` tag spellings are left untouched because they are not
/// single-word typedef aliases.
pub(super) fn strip_clashing_surface_types(hir: &mut HirFunction, ordinary: &HashSet<String>) {
    let clashes = |surface: &str, ty: &NirType| {
        let Some(surface) = c_surface_type_name(Some(surface), ty) else {
            return false;
        };
        let declared = super::super::printer::surface_array_declarator(Some(surface.as_ref()))
            .map_or(surface.as_ref(), |(base, _)| base);
        surface_type_alias_name(declared).is_some_and(|name| {
            !is_aggregate_type_name(name) && !is_known_c_type_name(name) && ordinary.contains(name)
        })
    };
    if hir
        .surface_return_type_name
        .as_deref()
        .is_some_and(|surface| clashes(surface, &hir.return_type))
    {
        hir.surface_return_type_name = None;
    }
    for binding in hir.params.iter_mut().chain(hir.locals.iter_mut()) {
        if binding
            .surface_type_name
            .as_deref()
            .is_some_and(|surface| clashes(surface, &binding.ty))
        {
            binding.surface_type_name = None;
        }
    }
}

fn typedef_dependencies_valid(
    name: &str,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
    ordinary: &HashSet<String>,
    memo: &mut BTreeMap<String, bool>,
    in_progress: &mut HashSet<String>,
) -> bool {
    if ordinary.contains(name) {
        return false;
    }
    if let Some(&cached) = memo.get(name) {
        return cached;
    }
    if !in_progress.insert(name.to_string()) {
        return false;
    }
    let spelled = if let Some(fn_ty) = lookup_function_type_alias(name, options, type_context) {
        !fn_ty.return_type.contains("<anonymous>")
            && fn_ty
                .param_types
                .iter()
                .all(|param| !param.contains("<anonymous>"))
    } else if let Some(target) = type_context.and_then(|ctx| ctx.typedef_aliases.get(name)) {
        // `typedef <target> <name>;` has no room for an array bound or a
        // parameter list, which C writes around the name.
        !target.is_empty() && !target.contains("<anonymous>") && !target.contains(['(', '['])
    } else {
        false
    };
    let valid = spelled
        && typedef_dependencies(name, options, type_context)
            .into_iter()
            .all(|dep| {
                is_known_c_type_name(&dep)
                    || is_aggregate_type_name(&dep)
                    // The C library's headers define its own names, so a second
                    // definition here would conflict with theirs.
                    || (!ordinary.contains(&dep)
                        && !is_implementation_type_name(&dep)
                        && typedef_dependencies_valid(
                            &dep,
                            options,
                            type_context,
                            ordinary,
                            memo,
                            in_progress,
                        ))
            });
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

/// `ty` with `levels` pointers removed, if it has that many.
fn pointee_after(mut ty: &NirType, levels: usize) -> Option<&NirType> {
    for _ in 0..levels {
        let NirType::Ptr(pointee) = ty else {
            return None;
        };
        ty = pointee;
    }
    Some(ty)
}

/// `target` with the `struct`, `union` or `enum` tag it names spelled as the
/// recovered type, ranked above the tag left as it is.
///
/// The output never defines a tag, so `typedef struct node node_t;` leaves the
/// name incomplete. Where the code reads fields through it or holds an enum's
/// value, the name has to be declared from what was recovered; `None` keeps
/// the tag.
fn define_tag_from_recovered_type(target: &str, stands_for: &NirType) -> Option<(u8, String)> {
    let mut keyword = None;
    let mut tag = None;
    crate::render::visit_c_identifiers(target, |start, end, word| match keyword {
        None if matches!(word, "struct" | "union" | "enum") => keyword = Some((start, word)),
        Some((from, kind)) if tag.is_none() => tag = Some((from, end, kind)),
        _ => {}
    });
    let (start, end, kind) = tag?;
    let pointee = pointee_after(stands_for, target.matches('*').count())?;
    match pointee {
        NirType::Aggregate { fields, .. } if kind != "enum" && !fields.is_empty() => {}
        NirType::Int { .. } | NirType::Bool if kind == "enum" => {}
        _ => return None,
    }
    let definition = format!(
        "{}{}{}",
        &target[..start],
        print_type(pointee),
        &target[end..]
    );
    Some((7, definition))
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

pub(super) fn known_non_variadic_api_signature(name: &str) -> Option<ApiSignature> {
    if is_known_variadic_runtime_symbol(name) {
        return None;
    }
    let canonical = canonical_variadic_runtime_symbol(name);
    let signature = SIGNATURE_RESOURCES
        .api_signature(name)
        .or_else(|| SIGNATURE_RESOURCES.api_signature(&canonical))?;
    if signature.is_variadic
        || !signature.scalar_int_is_informative
        || signature.informative_type_count() == 0
    {
        return None;
    }
    if signature.return_type.trim().is_empty()
        || signature
            .params
            .iter()
            .any(|p| p.type_name.trim().is_empty() || p.type_name.contains('('))
    {
        return None;
    }
    Some(signature.clone())
}

pub(super) fn called_api_uses_file_surface(name: &str) -> bool {
    let uses_file = |signature: &ApiSignature| {
        surface_type_alias_name(&signature.return_type) == Some("FILE")
            || signature
                .params
                .iter()
                .any(|param| surface_type_alias_name(&param.type_name) == Some("FILE"))
    };
    known_variadic_api_signature(name)
        .as_ref()
        .is_some_and(uses_file)
        || known_non_variadic_api_signature(name)
            .as_ref()
            .is_some_and(uses_file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::HirBinaryOp;

    fn int(bits: u32, signed: bool) -> NirType {
        NirType::Int { bits, signed }
    }

    fn binding(name: &str, ty: NirType, surface: &str, index: usize) -> NirBinding {
        NirBinding {
            name: name.into(),
            ty,
            surface_type_name: Some(surface.into()),
            origin: Some(NirBindingOrigin::ParamIndex(index)),
            initializer: None,
        }
    }

    /// `pid` and `text` carry names the C library defines, `window` one it
    /// does not; the return type is spelled `__off_t` too.
    fn function_with_library_spellings() -> HirFunction {
        HirFunction {
            name: "probe".into(),
            params: vec![
                binding("pid", int(32, true), "__pid_t", 0),
                binding(
                    "text",
                    NirType::Ptr(Box::new(int(8, false))),
                    "const wchar_t *",
                    1,
                ),
                binding("window", int(64, false), "HWND", 2),
            ],
            return_type: int(64, true),
            surface_return_type_name: Some("__off_t".into()),
            body: vec![HirStmt::Return(
                Some(HirExpr::Var("pid".into())),
                Default::default(),
            )],
            ..Default::default()
        }
    }

    #[test]
    fn names_the_c_library_defines_are_spelled_by_their_definitions() {
        let rendered = render_hir_function_with_global_decls(
            &function_with_library_spellings(),
            &MlilPreviewOptions::default(),
        );
        // No `typedef int __pid_t;` or `typedef uchar wchar_t;` to contradict
        // the headers: each spelling holds what that typedef would have said.
        // `HWND`, which no header the output includes defines, keeps its own.
        assert_eq!(
            rendered,
            "typedef unsigned char uchar;\n\
             typedef unsigned long long HWND;\n\
             \n\
             long long probe(int pid, const uchar * text, HWND window)\n\
             {\n    return pid;\n}\n"
        );
    }

    #[test]
    fn a_pointer_spelling_stays_a_pointer_when_its_name_is_replaced() {
        // The spelling says pointer, the recovered type says integer; a
        // prototype's `wchar_t *` over a 32-bit value is the measured case.
        // The declaration keeps the spelling's pointer, as `wchar_t *` with
        // `typedef uint wchar_t;` did, and the operand is a pointer to C, so
        // `&` needs it as an integer.
        let function = HirFunction {
            name: "low_bits".into(),
            params: vec![binding("text", int(32, false), "wchar_t *", 0)],
            return_type: int(64, true),
            body: vec![HirStmt::Return(
                Some(HirExpr::Binary {
                    op: HirBinaryOp::And,
                    lhs: Box::new(HirExpr::Var("text".into())),
                    rhs: Box::new(HirExpr::Const(7, int(64, true))),
                    ty: int(64, true),
                }),
                Default::default(),
            )],
            ..Default::default()
        };
        let rendered =
            render_hir_function_with_global_decls(&function, &MlilPreviewOptions::default());
        assert!(
            rendered.contains("long long low_bits(uint * text)"),
            "{rendered}"
        );
        assert!(
            rendered.contains("(unsigned long long)text & 7"),
            "{rendered}"
        );
    }

    #[test]
    fn a_platform_prototype_keeps_its_standard_type_through_the_header() {
        // The binding's `wchar_t` spelling goes, so nothing in the output
        // defines `wchar_t` from a recovered type any more; the prototype
        // still spells the platform's `wchar_t` and gets it from its header.
        let function = HirFunction {
            name: "say".into(),
            params: vec![binding(
                "format",
                NirType::Ptr(Box::new(int(32, true))),
                "wchar_t *",
                0,
            )],
            return_type: int(32, true),
            body: vec![HirStmt::Return(
                Some(HirExpr::Call {
                    origin: None,
                    target: "wprintf".into(),
                    args: vec![HirExpr::Var("format".into())],
                    ty: int(32, true),
                }),
                Default::default(),
            )],
            ..Default::default()
        };
        let rendered =
            render_hir_function_with_global_decls(&function, &MlilPreviewOptions::default());
        assert!(rendered.starts_with("#include <stddef.h>\n"), "{rendered}");
        assert!(
            rendered.contains("extern int wprintf(wchar_t* __format, ...);"),
            "{rendered}"
        );
        assert!(rendered.contains("int say(int * format)"), "{rendered}");
        assert!(!rendered.contains("typedef"), "{rendered}");
    }

    #[test]
    fn a_declared_prototype_keeps_fpos_t_through_stdio() {
        // `pos` no longer defines `fpos_t` with a typedef, so the declared
        // prototype that names it needs the header that does.
        let function = HirFunction {
            name: "save".into(),
            params: vec![binding(
                "pos",
                NirType::Ptr(Box::new(int(64, true))),
                "fpos_t *",
                0,
            )],
            return_type: int(32, true),
            body: vec![HirStmt::Return(
                Some(HirExpr::Call {
                    origin: None,
                    target: "inspect".into(),
                    args: vec![HirExpr::Var("pos".into())],
                    ty: int(32, true),
                }),
                Default::default(),
            )],
            ..Default::default()
        };
        let mut options = MlilPreviewOptions::default();
        options
            .declared_signatures
            .insert("inspect".into(), "int inspect(fpos_t * pos)".into());
        let rendered = render_hir_function_with_global_decls(&function, &options);
        assert!(rendered.starts_with("#include <stdio.h>\n"), "{rendered}");
        assert!(
            rendered.contains("extern int inspect(fpos_t * pos);"),
            "{rendered}"
        );
        assert!(rendered.contains("int save(long long * pos)"), "{rendered}");
        assert!(!rendered.contains("typedef"), "{rendered}");
    }

    #[test]
    fn a_qualifier_on_a_name_for_a_pointer_stays_on_the_pointer() {
        // `const __caddr_t p` is a read-only pointer to characters that can
        // be written: `*p = 0` compiles. `const char * p` would reject it.
        let function = HirFunction {
            name: "clear".into(),
            params: vec![binding(
                "p",
                NirType::Ptr(Box::new(int(8, true))),
                "const __caddr_t",
                0,
            )],
            return_type: int(32, true),
            body: vec![HirStmt::Return(
                Some(HirExpr::Const(0, int(32, true))),
                Default::default(),
            )],
            ..Default::default()
        };
        let rendered =
            render_hir_function_with_global_decls(&function, &MlilPreviewOptions::default());
        assert!(rendered.contains("int clear(char * const p)"), "{rendered}");
        assert!(!rendered.contains("typedef"), "{rendered}");
    }

    #[test]
    fn an_array_declared_from_its_recovered_type_is_not_a_pointer_to_c() {
        // `wchar_t *[4]` has no definition for its element, so the binding is
        // declared from its recovered type, and the stars in the spelling no
        // longer describe what C sees.
        let function = HirFunction {
            name: "low_bits".into(),
            params: vec![binding("table", int(64, true), "wchar_t *[4]", 0)],
            return_type: int(64, true),
            body: vec![HirStmt::Return(
                Some(HirExpr::Binary {
                    op: HirBinaryOp::And,
                    lhs: Box::new(HirExpr::Var("table".into())),
                    rhs: Box::new(HirExpr::Const(7, int(64, true))),
                    ty: int(64, true),
                }),
                Default::default(),
            )],
            ..Default::default()
        };
        let rendered =
            render_hir_function_with_global_decls(&function, &MlilPreviewOptions::default());
        assert!(
            rendered.contains("long long low_bits(long long table)"),
            "{rendered}"
        );
        assert!(rendered.contains("return table & 7;"), "{rendered}");
    }

    #[test]
    fn variables_beside_the_code_spell_what_the_code_declares() {
        let function = function_with_library_spellings();
        let names = AggregateVariantScope::enter(Default::default());
        let types: Vec<String> = crate::render::recovered_variables(&function)
            .into_iter()
            .map(|variable| variable.type_name)
            .collect();
        assert_eq!(types, ["int", "const uchar *", "HWND"]);
        assert_eq!(
            crate::render::recovered_return_type(&function, &names),
            "long long"
        );
    }
}
