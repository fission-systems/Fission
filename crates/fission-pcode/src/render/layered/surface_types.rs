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
) -> BTreeMap<String, String> {
    // A parameter and its O0 spill can carry the same debug spelling while
    // only the parameter has been promoted to an aggregate. Keep the most
    // informative definition instead of letting the later scalar spill
    // overwrite the aggregate alias.
    let mut names: BTreeMap<String, (u8, String)> = BTreeMap::new();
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
        // Anything C, the output's type declarations or an aggregate
        // typedef already provides.
        if is_aggregate_type_name(base) || is_known_c_type_name(base) {
            continue;
        }
        if options.function_type_aliases.contains_key(base) {
            names.insert(base.to_string(), (5, String::new()));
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
    names
        .into_iter()
        .map(|(name, (_, definition))| (name, definition))
        .collect()
}

/// The typedef that defines one name [`collect_undefined_surface_types`]
/// found: a function-pointer alias when the options know the name as one,
/// otherwise the recovered definition.
pub(super) fn render_undefined_surface_type(
    name: &str,
    definition: &str,
    options: &MlilPreviewOptions,
) -> String {
    match options.function_type_aliases.get(name) {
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

pub(super) fn called_api_uses_file_surface(name: &str) -> bool {
    known_variadic_api_signature(name).is_some_and(|signature| {
        signature
            .params
            .iter()
            .any(|param| surface_type_alias_name(&param.type_name) == Some("FILE"))
    })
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
