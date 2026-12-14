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
) -> BTreeMap<String, String> {
    // A parameter and its O0 spill can carry the same debug spelling while
    // only the parameter has been promoted to an aggregate. Keep the most
    // informative definition instead of letting the later scalar spill
    // overwrite the aggregate alias.
    let mut names: BTreeMap<String, (u8, String)> = BTreeMap::new();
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
        // Anything the prelude or an aggregate typedef already provides.
        if is_aggregate_type_name(base) || KNOWN_C_TYPE_NAMES.contains(&base) {
            continue;
        }
        if options.function_type_aliases.contains_key(base) {
            names.insert(base.to_string(), (5, String::new()));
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
    names
        .into_iter()
        .map(|(name, (_, definition))| (name, definition))
        .collect()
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

/// Spelled out rather than derived: these are the names the emitted prelude
/// and C itself already provide, and a typedef for one would be a redefinition.
pub(super) const KNOWN_C_TYPE_NAMES: &[&str] = &[
    "void",
    "char",
    "short",
    "int",
    "long",
    "float",
    "double",
    "signed",
    "unsigned",
    "_Bool",
    "bool",
    "size_t",
    "ptrdiff_t",
    "intptr_t",
    "uintptr_t",
    "uint",
    "ushort",
    "uchar",
    "ulong",
    "int8_t",
    "int16_t",
    "int32_t",
    "int64_t",
    "uint8_t",
    "uint16_t",
    "uint32_t",
    "uint64_t",
    "FILE",
    "__int128",
    "int128",
    "undefined",
    "undefined1",
    "undefined2",
    "undefined4",
    "undefined8",
];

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

/// The trusted API signature for a call target proven to be an import.
///
/// The signature database also contains user-visible API names that a binary
/// can define itself. Requiring import provenance keeps those local functions
/// on the ordinary call-site inference path.
pub(super) fn imported_api_signature(
    target: &str,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
) -> Option<&'static ApiSignature> {
    let context = type_context?;
    let target_ref = context
        .call_target_refs
        .values()
        .chain(context.iat_target_refs.values())
        .find(|target_ref| {
            target_ref.provenance == CallTargetProvenance::Import
                && (target_ref.symbol == target
                    || sanitize_c_identifier(&target_ref.symbol) == target)
        })?;
    let signature = SIGNATURE_RESOURCES
        .api_signature_for_bitness(&target_ref.symbol, options.is_64bit)
        .or_else(|| {
            symbol_for_win_api_database_lookup(&target_ref.symbol).and_then(|name| {
                SIGNATURE_RESOURCES.api_signature_for_bitness(name, options.is_64bit)
            })
        });
    signature
}

pub(super) fn api_signature_mentions_type(signature: &ApiSignature, type_name: &str) -> bool {
    let contains = |surface: &str| {
        surface
            .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
            .any(|token| token == type_name)
    };
    contains(&signature.return_type)
        || signature
            .params
            .iter()
            .any(|param| contains(&param.type_name))
}

pub(super) fn called_api_uses_file_surface(name: &str) -> bool {
    known_variadic_api_signature(name).is_some_and(|signature| {
        signature
            .params
            .iter()
            .any(|param| surface_type_alias_name(&param.type_name) == Some("FILE"))
    })
}
