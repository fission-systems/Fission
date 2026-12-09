//! Dual-layer print orchestration and global declaration stubs.
//!
//! Owns `render_layered_pseudocode` and print-time global/aggregate decls.
//! Global pointer recovery lives in [`super::globals`].

use super::globals::is_c_identifier;
#[cfg(test)]
use super::layer::LayeredPseudocode;
use super::layer::{PrintProfile, RecoveredLineMapping};
use super::presentation::apply_hir_presentation_with_globals;
use super::printer::has_unknown_arity_declaration;
use super::printer::{
    AggregateShapeKey, AggregateVariantScope, AggregateVariantTable, aggregate_shape_key,
    aggregate_type_name, aggregate_variant_of, aggregate_variant_type_name, call_argument_type,
    is_aggregate_type_name, print_inferred_extern, print_unknown_arity_extern,
    surface_type_definition_source, type_byte_size,
};
use super::{
    HirExpr, HirFunction, HirLValue, HirStmt, MlilPreviewOptions, NirBinding, NirBindingOrigin,
    NirFunctionType, NirType, expr_type, print_hir_function, print_hir_function_with_global_names,
    print_hir_function_with_profile, print_type,
};
use fission_midend_core::ir::{
    NirCallPrototypeSummary, NirTypeContext, StructField, sanitize_c_identifier,
};
use fission_signatures::{
    ApiSignature, SIGNATURE_RESOURCES, canonical_variadic_runtime_symbol,
    is_known_variadic_runtime_symbol, runtime_api_parameter_surface_type,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub(crate) fn render_hir_function_with_global_decls(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
) -> String {
    render_hir_function_with_profile(hir, options, PrintProfile::Nir)
}

/// The final pseudocode surface: the structured tree after HIR presentation.
///
/// There is one surface. Presentation runs on a clone, so the caller's tree is
/// not touched (ADR 0011), and the structuring that produced the tree was
/// selected on the accuracy axis (ADR 0015).
pub(crate) fn render_pseudocode_with_provenance(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    definitions: &HashMap<String, u64>,
) -> (String, Vec<RecoveredLineMapping>) {
    let hir_tree = printed_hir_tree(hir, options);
    render_hir_function_with_provenance(&hir_tree, options, None, PrintProfile::Hir, definitions)
}

/// The tree [`render_pseudocode_with_provenance`] prints: `hir` after HIR
/// presentation.
///
/// Anything that checks the output against the program has to check this
/// tree, not `hir`: presentation folds, inlines and deletes assignments, so a
/// fault it introduces is in the text and not in `hir`.
pub(crate) fn printed_hir_tree(hir: &HirFunction, options: &MlilPreviewOptions) -> HirFunction {
    let mut hir_tree = hir.clone();
    // Presentation must know which names are file-scope, or its
    // dead-assignment pass deletes stores to globals -- the write is the
    // observable effect even when this function never reads it back.
    // Scan the function AST first so we touch `options.global_names` in at
    // most a single filtered pass instead of cloning every symbol in the binary.
    let candidates = collect_candidate_global_var_names(hir, false);
    let mut global_names = HashSet::new();
    if !candidates.is_empty() && !options.global_names.is_empty() {
        for name in options.global_names.values() {
            if candidates.contains(name.as_str()) {
                global_names.insert(name.clone());
                if global_names.len() == candidates.len() {
                    break;
                }
            }
        }
    }
    // A global the binary carries no symbol for still prints under its address
    // (`tmp_1a004`, `DAT_1a004`), and it is no less a global for being
    // unnamed. Added after the shadowing filter, not before: the builder
    // declares these among the locals, and dropping them for that would put
    // the write back in reach of the dead-assignment pass -- which is the
    // whole reason the set exists.
    collect_address_named_globals(hir, options, &mut global_names);
    apply_hir_presentation_with_globals(&mut hir_tree, &global_names);
    hir_tree
}

/// Test helper: the mechanical print next to the final surface, so the
/// printer's two profiles can still be compared in one place.
#[cfg(test)]
pub(crate) fn render_layered_pseudocode(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
) -> LayeredPseudocode {
    render_layered_pseudocode_with_provenance(hir, options, &HashMap::new())
}

#[cfg(test)]
pub(crate) fn render_layered_pseudocode_with_provenance(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    definitions: &HashMap<String, u64>,
) -> LayeredPseudocode {
    let (nir, nir_line_mappings) =
        render_hir_function_with_provenance(hir, options, None, PrintProfile::Nir, definitions);
    let (hir_code, hir_line_mappings) =
        render_pseudocode_with_provenance(hir, options, definitions);
    LayeredPseudocode {
        nir,
        hir: hir_code,
        nir_line_mappings,
        hir_line_mappings,
    }
}

#[cfg(test)]
mod layered_tests {
    use super::*;
    use crate::midend::{
        HirExpr, HirStmt, NirBinding, NirBindingOrigin, NirFunctionType, NirType, StructField,
    };

    #[test]
    fn definition_provenance_tracks_prefixes_and_each_layer_independently() {
        let ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let hir = HirFunction {
            name: "caller".into(),
            return_type: ty.clone(),
            locals: vec![NirBinding {
                name: "value".into(),
                ty: ty.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            }],
            body: vec![
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("value".into()),
                    rhs: HirExpr::Call {
                        origin: None,
                        target: "external".into(),
                        args: vec![],
                        ty,
                    },
                },
                HirStmt::Return(Some(HirExpr::Var("value".into())), Default::default()),
            ],
            ..HirFunction::default()
        };
        let options = MlilPreviewOptions::default();
        let baseline = render_layered_pseudocode(&hir, &options);
        let traced = render_layered_pseudocode_with_provenance(
            &hir,
            &options,
            &HashMap::from([("value".to_string(), 0x1000)]),
        );
        assert_eq!(baseline.nir, traced.nir);
        assert_eq!(baseline.hir, traced.hir);
        assert!(traced.nir.starts_with("extern"));
        assert_eq!(traced.nir_line_mappings.len(), 1);
        for (code, mappings) in [
            (&traced.nir, &traced.nir_line_mappings),
            (&traced.hir, &traced.hir_line_mappings),
        ] {
            for mapping in mappings {
                assert!(
                    code.lines()
                        .nth(mapping.line_number - 1)
                        .unwrap()
                        .contains("value = external(")
                );
                assert_eq!(mapping.addresses, vec![0x1000]);
            }
        }
    }

    #[test]
    fn c_external_declaration_and_pre_mapped_call_share_the_symbol() {
        let symbol = sanitize_c_identifier("external.part.0");
        let hir = HirFunction {
            name: "caller".to_string(),
            body: vec![HirStmt::Expr(
                HirExpr::Call {
                    origin: None,
                    // Call-target recovery can reuse the C-safe address map.
                    target: symbol.clone(),
                    args: Vec::new(),
                    ty: NirType::Unknown,
                },
                Default::default(),
            )],
            ..HirFunction::default()
        };

        let rendered = render_hir_function_with_global_decls(&hir, &MlilPreviewOptions::default());

        assert!(
            rendered.contains(&format!("extern unsigned long long {symbol}(void);")),
            "{rendered}"
        );
        assert!(rendered.contains(&format!("{symbol}();")), "{rendered}");
        assert!(!rendered.contains("external.part.0"), "{rendered}");
    }

    #[test]
    fn render_import_thunk_declares_unknown_arity_in_both_dialects() {
        let hir = HirFunction {
            name: "import_thunk".to_string(),
            has_unknown_arity_prototype: true,
            return_type: NirType::Int {
                bits: 64,
                signed: false,
            },
            body: vec![HirStmt::Expr(
                HirExpr::Call {
                    origin: None,
                    target: "__fission_branchind".to_string(),
                    args: vec![HirExpr::Var("callee".to_string())],
                    ty: NirType::Unknown,
                },
                Default::default(),
            )],
            ..HirFunction::default()
        };

        let rendered = render_hir_function_with_global_decls(&hir, &MlilPreviewOptions::default());

        assert!(
            rendered.contains("extern unsigned long long import_thunk();"),
            "{rendered}"
        );
        assert!(!rendered.contains("import_thunk()\n{"), "{rendered}");
        assert!(
            rendered.contains("extern unsigned long long import_thunk(...);"),
            "{rendered}"
        );
        assert!(!rendered.contains("__fission_branchind"), "{rendered}");
    }

    #[test]
    fn unknown_arity_called_extern_accepts_arguments_in_both_dialects() {
        assert_eq!(
            render_called_extern("callee", &NirType::Float { bits: 64 }, None, None),
            print_unknown_arity_extern("double", "callee")
        );
    }

    #[test]
    fn called_externs_follow_typed_arguments_and_fall_back_on_conflicts() {
        let int = NirType::Int {
            bits: 32,
            signed: true,
        };
        let call = |target: &str, args| HirExpr::Call {
            origin: None,
            target: target.into(),
            args,
            ty: int.clone(),
        };
        let hir = HirFunction {
            name: "caller".into(),
            return_type: int.clone(),
            params: vec![NirBinding {
                name: "value".into(),
                ty: NirType::Float { bits: 64 },
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            body: vec![
                HirStmt::Expr(call("conflicting", vec![]), Default::default()),
                HirStmt::While {
                    origin: Default::default(),
                    cond: call("conflicting", vec![HirExpr::Const(1, int.clone())]),
                    body: vec![HirStmt::Break],
                },
                HirStmt::Return(
                    Some(call("sub_1234", vec![HirExpr::Var("value".into())])),
                    Default::default(),
                ),
            ],
            ..HirFunction::default()
        };
        let rendered = render_hir_function_with_global_decls(&hir, &MlilPreviewOptions::default());
        assert!(
            rendered.contains("extern int sub_1234(double); /* inferred from calls */"),
            "{rendered}"
        );
        assert!(rendered.contains("#if defined(__STDC_VERSION__) && __STDC_VERSION__ > 201710L\nextern int conflicting(...);"), "{rendered}");
        assert!(
            rendered.contains("#else\nextern int conflicting();\n#endif"),
            "{rendered}"
        );
    }

    #[test]
    fn called_extern_uses_the_type_of_a_printed_string_literal() {
        let address = 0x2000;
        let int = NirType::Int {
            bits: 64,
            signed: true,
        };
        let hir = HirFunction {
            name: "caller".into(),
            body: vec![HirStmt::Expr(
                HirExpr::Call {
                    origin: None,
                    target: "take_string".into(),
                    args: vec![HirExpr::Const(address, int.clone())],
                    ty: int,
                },
                Default::default(),
            )],
            ..HirFunction::default()
        };
        let options = MlilPreviewOptions {
            global_names: HashMap::from([(address as u64, "\"text\"".into())]),
            ..MlilPreviewOptions::default()
        };
        let output = render_hir_function_with_global_decls(&hir, &options);
        assert!(
            output.contains("extern long long take_string(const char *);"),
            "{output}"
        );
        assert!(output.contains("take_string(\"text\");"), "{output}");
    }

    #[test]
    fn called_extern_respects_pointer_arguments_in_printed_c() {
        let int = NirType::Int {
            bits: 64,
            signed: false,
        };
        let hir = HirFunction {
            name: "caller".into(),
            params: vec![NirBinding {
                name: "p".into(),
                ty: int.clone(),
                surface_type_name: Some("unsigned long long *".into()),
                origin: None,
                initializer: None,
            }],
            body: vec![HirStmt::Expr(
                HirExpr::Call {
                    origin: None,
                    target: "take_pointer".into(),
                    args: vec![HirExpr::Binary {
                        op: super::super::HirBinaryOp::Add,
                        lhs: Box::new(HirExpr::Var("p".into())),
                        rhs: Box::new(HirExpr::Const(1, int.clone())),
                        ty: int.clone(),
                    }],
                    ty: int,
                },
                Default::default(),
            )],
            ..HirFunction::default()
        };
        let output = render_hir_function_with_global_decls(&hir, &MlilPreviewOptions::default());
        assert!(output.contains("take_pointer(p + 1);"), "{output}");
        assert!(
            output.contains("extern unsigned long long take_pointer(...);"),
            "{output}"
        );
        assert!(
            !output.contains("extern unsigned long long take_pointer(unsigned long long);"),
            "{output}"
        );
    }

    #[test]
    fn declared_variadic_arity_controls_call_site_inference() {
        let int = NirType::Int {
            bits: 32,
            signed: true,
        };
        let fixed = [HirExpr::Const(1, int.clone())];
        let with_tail = [
            HirExpr::Const(2, int.clone()),
            HirExpr::Const(3, int.clone()),
        ];
        let call = CalledExtern {
            return_type: int,
            arguments: vec![&fixed, &with_tail],
        };
        let callee = NirCallPrototypeSummary {
            variadic_fixed_arity: Some(1),
            ..Default::default()
        };
        let hir = HirFunction::default();
        let global_names = HashMap::new();
        let argument_type = call_argument_type(&hir, &global_names, PrintProfile::Hir);
        assert_eq!(call.inferred_parameters(&argument_type, None), None);
        assert_eq!(
            call.inferred_parameters(&argument_type, Some(&callee)),
            Some(vec!["int".into(), "...".into()])
        );
    }

    #[test]
    fn called_externs_find_calls_in_initializers_and_nested_memory_expressions() {
        let call = |target: &str| HirExpr::Call {
            origin: None,
            target: target.into(),
            args: vec![],
            ty: NirType::Unknown,
        };
        let hir = HirFunction {
            name: "caller".into(),
            locals: vec![NirBinding {
                name: "initial".into(),
                ty: NirType::Unknown,
                surface_type_name: None,
                origin: None,
                initializer: Some(call("initialize")),
            }],
            body: vec![
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Index {
                        base: Box::new(HirExpr::PtrOffset {
                            base: Box::new(call("array_base")),
                            offset: 8,
                        }),
                        index: Box::new(call("array_index")),
                        elem_ty: NirType::Unknown,
                    },
                    rhs: HirExpr::AggregateCopy {
                        src: Box::new(call("copy_source")),
                        size: 16,
                    },
                },
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::FieldAccess {
                        base: Box::new(call("field_base")),
                        field_name: "member".into(),
                        offset: 0,
                        ty: NirType::Unknown,
                    },
                    rhs: HirExpr::Var("initial".into()),
                },
            ],
            ..HirFunction::default()
        };
        let names = collect_called_externs(&hir).into_keys().collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "array_base",
                "array_index",
                "copy_source",
                "field_base",
                "initialize"
            ]
        );
    }

    #[test]
    fn known_variadic_api_extern_uses_its_fixed_prefix_and_file_surface() {
        let declaration = render_called_extern(
            "fprintf",
            &NirType::Int {
                bits: 32,
                signed: true,
            },
            None,
            None,
        );
        assert_eq!(
            declaration,
            "extern int fprintf(FILE* __stream, const char* __format, ...);\n"
        );
        assert!(called_api_uses_file_surface("fprintf"));
    }

    #[test]
    fn fprintf_keeps_each_argument_for_a_multi_conversion_format() {
        // HIR stores the format pointer as a parameter rather than a literal;
        // keep the conversion/variadic-operand count tied to the fixture.
        let format = "%s %s %g %g %g";
        let args = [
            "stream",
            "format",
            "first_text",
            "second_text",
            "first_value",
            "second_value",
            "third_value",
        ]
        .into_iter()
        .map(|name| HirExpr::Var(name.to_string()))
        .collect::<Vec<_>>();
        assert_eq!(format.matches('%').count(), args.len() - 2);
        let params = [
            ("stream", "FILE*"),
            ("format", "const char*"),
            ("first_text", "const char*"),
            ("second_text", "const char*"),
            ("first_value", "double"),
            ("second_value", "double"),
            ("third_value", "double"),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (name, surface_type_name))| NirBinding {
            name: name.to_string(),
            ty: NirType::Unknown,
            surface_type_name: Some(surface_type_name.to_string()),
            origin: Some(NirBindingOrigin::ParamIndex(index)),
            initializer: None,
        })
        .collect();
        let hir = HirFunction {
            name: "report_values".to_string(),
            params,
            body: vec![HirStmt::Expr(
                HirExpr::Call {
                    origin: None,
                    target: "fprintf".to_string(),
                    args,
                    ty: NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                },
                Default::default(),
            )],
            ..HirFunction::default()
        };

        let rendered = render_hir_function_with_global_decls(&hir, &MlilPreviewOptions::default());
        assert!(
            rendered.contains("extern int fprintf(FILE* __stream, const char* __format, ...);"),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                "fprintf(stream, format, first_text, second_text, first_value, second_value, third_value);"
            ),
            "{rendered}"
        );
    }

    #[test]
    fn known_variadic_api_without_stream_keeps_its_typed_prefix() {
        let declaration = render_called_extern(
            "snprintf",
            &NirType::Int {
                bits: 32,
                signed: true,
            },
            None,
            None,
        );
        assert_eq!(
            declaration,
            "extern int snprintf(char* __s, size_t __maxlen, const char* __format, ...);\n"
        );
        assert!(!called_api_uses_file_surface("snprintf"));
    }

    #[test]
    fn file_surface_uses_stdio_header_instead_of_synthesized_aliases() {
        let file_ptr = NirType::Ptr(Box::new(NirType::Unknown));
        let char_ptr = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: true,
        }));
        let func = HirFunction {
            name: "open_reader".into(),
            params: vec![NirBinding {
                name: "path".into(),
                ty: char_ptr.clone(),
                surface_type_name: Some("const char*".into()),
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: vec![
                NirBinding {
                    name: "rax".into(),
                    ty: file_ptr.clone(),
                    surface_type_name: Some("FILE*".into()),
                    origin: Some(NirBindingOrigin::Temp),
                    initializer: None,
                },
                NirBinding {
                    name: "saved".into(),
                    ty: file_ptr.clone(),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::Temp),
                    initializer: None,
                },
            ],
            return_type: file_ptr.clone(),
            surface_return_type_name: Some("FILE*".into()),
            body: vec![
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("rax".into()),
                    rhs: HirExpr::Call {
                        origin: None,
                        target: "fopen".into(),
                        args: vec![HirExpr::Var("path".into()), HirExpr::Const(0, char_ptr)],
                        ty: file_ptr.clone(),
                    },
                },
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("saved".into()),
                    rhs: HirExpr::Var("rax".into()),
                },
                HirStmt::Expr(
                    HirExpr::Call {
                        origin: None,
                        target: "setvbuf".into(),
                        args: vec![
                            HirExpr::Var("rax".into()),
                            HirExpr::Const(
                                0,
                                NirType::Int {
                                    bits: 32,
                                    signed: true,
                                },
                            ),
                            HirExpr::Const(
                                0,
                                NirType::Int {
                                    bits: 32,
                                    signed: true,
                                },
                            ),
                            HirExpr::Const(
                                4096,
                                NirType::Int {
                                    bits: 64,
                                    signed: false,
                                },
                            ),
                        ],
                        ty: NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    },
                    Default::default(),
                ),
                HirStmt::Return(Some(HirExpr::Var("saved".into())), Default::default()),
            ],
            ..Default::default()
        };

        let rendered = render_hir_function_with_global_decls(&func, &MlilPreviewOptions::default());

        assert!(rendered.starts_with("#include <stdio.h>\n"), "{rendered}");
        assert!(rendered.contains("FILE* open_reader("), "{rendered}");
        assert!(rendered.contains("FILE* rax;"), "{rendered}");
        assert!(rendered.contains("fopen(path"), "{rendered}");
        assert!(
            !rendered.contains("typedef unsigned long long FILE;"),
            "{rendered}"
        );
        assert!(!rendered.contains("typedef undefined FILE;"), "{rendered}");
        assert!(
            !rendered.contains("extern unsigned long long fopen"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("extern unsigned long long setvbuf"),
            "{rendered}"
        );
    }

    #[test]
    fn layered_pseudocode_hir_drops_unused_home_local() {
        let func = HirFunction {
            name: "f".into(),
            params: vec![],
            locals: vec![
                NirBinding {
                    name: "home_0".into(),
                    ty: NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::Temp),
                    initializer: None,
                },
                NirBinding {
                    name: "x".into(),
                    ty: NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::Temp),
                    initializer: None,
                },
            ],
            return_type: NirType::Int {
                bits: 32,
                signed: true,
            },
            body: vec![HirStmt::Return(
                Some(HirExpr::Var("x".into())),
                Default::default(),
            )],
            ..Default::default()
        };
        let options = MlilPreviewOptions::default();
        let layered = render_layered_pseudocode(&func, &options);
        assert!(
            layered.nir.contains("home_0"),
            "NIR should keep mechanical locals:\n{}",
            layered.nir
        );
        assert!(
            !layered.hir.contains("home_0"),
            "HIR should drop unused home scaffold:\n{}",
            layered.hir
        );
        assert!(layered.hir.contains("x"));
    }

    /// A mapped-address global reached only through a `for` body still has to
    /// earn its file-scope declaration.
    ///
    /// The decl walk descends into every other compound statement, so a name
    /// used before the loop was hoisted and one used only inside it was not --
    /// it stayed a rescued Temp local and printed as a local that is read and
    /// never assigned. ARM PC-relative literal pools hit this constantly:
    /// `sub_800a178` in the ARM corpus has four adjacent pool slots, and the
    /// two read inside its loop were exactly the two that lost their
    /// declaration.
    #[test]
    fn global_referenced_only_in_for_body_is_declared_at_file_scope() {
        let func = HirFunction {
            name: "pool_loop".into(),
            params: vec![],
            locals: vec![NirBinding {
                name: "tmp_14001040".into(),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            }],
            return_type: NirType::Int {
                bits: 32,
                signed: false,
            },
            body: vec![HirStmt::For {
                origin: Default::default(),
                init: None,
                cond: None,
                update: None,
                body: vec![HirStmt::Return(
                    Some(HirExpr::Var("tmp_14001040".into())),
                    Default::default(),
                )],
            }],
            ..Default::default()
        };
        let options = MlilPreviewOptions {
            sections: vec![(0x1400_1000, 0x1400_2000)],
            ..Default::default()
        };

        let code = render_hir_function_with_global_decls(&func, &options);
        let first_mention = code
            .find("tmp_14001040")
            .expect("the name is referenced, so it must appear in the output");
        let signature = code
            .find("pool_loop(")
            .expect("rendered output must contain the function signature");
        assert!(
            first_mention < signature,
            "a mapped-address global reached only through a `for` body must be \
             declared at file scope, not left as a local nothing assigns:\n{code}"
        );
    }

    #[test]
    fn qualified_surface_type_gets_a_compilable_alias() {
        let aggregate = NirType::Aggregate {
            size: 8,
            fields: vec![
                StructField {
                    offset: 0,
                    ty: NirType::Unknown,
                    name: "first".into(),
                },
                StructField {
                    offset: 4,
                    ty: NirType::Unknown,
                    name: "second".into(),
                },
            ],
        };
        let func = HirFunction {
            name: "tm_year_of".into(),
            params: vec![NirBinding {
                name: "t".into(),
                ty: NirType::Ptr(Box::new(aggregate)),
                surface_type_name: Some("const tm *".into()),
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            return_type: NirType::Int {
                bits: 32,
                signed: true,
            },
            body: vec![HirStmt::Return(
                Some(HirExpr::Const(
                    0,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                )),
                Default::default(),
            )],
            ..Default::default()
        };

        let rendered = render_hir_function_with_global_decls(&func, &MlilPreviewOptions::default());
        assert!(rendered.contains("typedef struct s8 tm;"), "{rendered}");
        assert!(
            rendered.contains("undefined4 first;\n    undefined4 second;"),
            "{rendered}"
        );
        assert!(!rendered.contains("_pad_1[3]"), "{rendered}");
        assert!(rendered.contains("const tm * t"), "{rendered}");
    }

    #[test]
    fn aggregate_surface_alias_wins_over_scalar_spill_definition() {
        let aggregate = NirType::Aggregate {
            size: 8,
            fields: vec![StructField {
                offset: 4,
                ty: NirType::Unknown,
                name: "tm_year".into(),
            }],
        };
        let func = HirFunction {
            name: "tm_year_of".into(),
            params: vec![NirBinding {
                name: "t".into(),
                ty: NirType::Ptr(Box::new(aggregate)),
                surface_type_name: Some("const tm *".into()),
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: vec![NirBinding {
                name: "spill_t".into(),
                ty: NirType::Ptr(Box::new(NirType::Int {
                    bits: 32,
                    signed: true,
                })),
                surface_type_name: Some("const tm *".into()),
                origin: Some(NirBindingOrigin::StackOffset(16)),
                initializer: None,
            }],
            return_type: NirType::Int {
                bits: 32,
                signed: true,
            },
            body: vec![HirStmt::Return(
                Some(HirExpr::Const(
                    0,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                )),
                Default::default(),
            )],
            ..Default::default()
        };

        let rendered = render_hir_function_with_global_decls(&func, &MlilPreviewOptions::default());
        assert!(rendered.contains("typedef struct s8 tm;"), "{rendered}");
        assert!(!rendered.contains("typedef int tm;"), "{rendered}");
    }

    #[test]
    fn function_pointer_surface_alias_uses_callable_signature() {
        let func = HirFunction {
            name: "apply_binop".into(),
            params: vec![NirBinding {
                name: "op".into(),
                ty: NirType::Ptr(Box::new(NirType::Unknown)),
                surface_type_name: Some("binop_fn".into()),
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            return_type: NirType::Int {
                bits: 32,
                signed: true,
            },
            body: vec![HirStmt::Return(
                Some(HirExpr::Const(
                    0,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                )),
                Default::default(),
            )],
            ..Default::default()
        };
        let mut options = MlilPreviewOptions::default();
        options.function_type_aliases.insert(
            "binop_fn".into(),
            NirFunctionType {
                return_type: "int".into(),
                param_types: vec!["int".into(), "int".into()],
                variadic: false,
            },
        );

        let rendered = render_hir_function_with_global_decls(&func, &options);
        assert!(
            rendered.contains("typedef int (*binop_fn)(int, int);"),
            "{rendered}"
        );
        assert!(!rendered.contains("typedef void * binop_fn;"), "{rendered}");
    }
}

fn render_hir_function_with_profile(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    profile: PrintProfile,
) -> String {
    render_hir_function_with_provenance(hir, options, None, profile, &HashMap::new()).0
}

/// What printing `hir` starts from: the tree with its mapped-address globals
/// declared at file scope, and the aggregate layouts it references.
struct PreparedPrint {
    printable: HirFunction,
    decls: BTreeMap<String, NirType>,
    address_spelling: super::globals::AddressSpelling,
    aggregate_typedefs: AggregateLayouts,
}

fn prepare_print(hir: &HirFunction, options: &MlilPreviewOptions) -> PreparedPrint {
    let mut printable = hir.clone();
    if has_unknown_arity_declaration(hir) {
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
    }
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
    } = prepare_print(hir, options);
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
    if decls.is_empty()
        && aggregate_typedefs.layouts.is_empty()
        && called_externs.is_empty()
        && undefined_types.is_empty()
        && !include_stdio
    {
        return super::printer::print_hir_function_with_address_spelling(
            &printable,
            Some(&options.global_names),
            Some(&address_spelling),
            profile,
            definitions,
        );
    }

    let mut rendered = String::new();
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
    let (code, mut mappings) = super::printer::print_hir_function_with_address_spelling(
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

/// Type names the declarations keep, paired with what to define each as.
///
/// The printer keeps a `surface_type_name` only when the recovered type can
/// define it (see `surface_type_definition_source`), so every name reaching
/// here has an exact definition available: `typedef unsigned long long HWND;`,
/// `typedef struct s16 *LPRECT;`. Emitting them makes the unit compile
/// without the name meaning anything the recovered type did not already say --
/// same width, same stride, same arithmetic. Names the aggregate typedefs or C
/// itself already provide are left alone.
fn collect_undefined_surface_types(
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

fn render_function_type_definition(function_type: &NirFunctionType, alias: &str) -> String {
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
fn surface_type_definition_rank(ty: &NirType) -> u8 {
    match ty {
        NirType::Aggregate { fields, .. } => {
            if fields.is_empty() {
                3
            } else {
                4
            }
        }
        NirType::Ptr(inner) => 1 + surface_type_definition_rank(inner),
        NirType::Int { .. } | NirType::Float { .. } | NirType::Bool => 1,
        NirType::Unknown => 0,
    }
}

/// Extract the identifier of a user-defined surface type after its C
/// qualifiers. `surface_type_name` is a declaration spelling, so a debug
/// parameter may legitimately arrive as `const tm *`; the old declaration
/// collector treated `const tm` as one non-identifier token and omitted the
/// typedef that makes the recovered name compile.
fn surface_type_alias_name(surface: &str) -> Option<&str> {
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
const KNOWN_C_TYPE_NAMES: &[&str] = &[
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

fn function_uses_file_surface(hir: &HirFunction) -> bool {
    hir.params
        .iter()
        .chain(hir.locals.iter())
        .filter_map(|binding| binding.surface_type_name.as_deref())
        .chain(hir.surface_return_type_name.as_deref())
        .any(|surface| surface_type_alias_name(surface) == Some("FILE"))
}

fn is_stdio_declared_symbol(name: &str) -> bool {
    let canonical = name
        .rsplit_once('!')
        .map(|(_, symbol)| symbol)
        .unwrap_or(name);
    let canonical = canonical.strip_prefix("__imp_").unwrap_or(canonical);
    let canonical = canonical.trim_start_matches('_');
    matches!(canonical, "fopen" | "setvbuf")
}

fn known_variadic_api_signature(name: &str) -> Option<ApiSignature> {
    if !is_known_variadic_runtime_symbol(name) {
        return None;
    }
    let canonical = canonical_variadic_runtime_symbol(name);
    SIGNATURE_RESOURCES
        .api_signature(name)
        .or_else(|| SIGNATURE_RESOURCES.api_signature(&canonical))
        .cloned()
}

fn called_api_uses_file_surface(name: &str) -> bool {
    known_variadic_api_signature(name).is_some_and(|signature| {
        signature
            .params
            .iter()
            .any(|param| surface_type_alias_name(&param.type_name) == Some("FILE"))
    })
}

/// Call-site evidence used only for forward declarations in the emitted C.
struct CalledExtern<'a> {
    return_type: NirType,
    arguments: Vec<&'a [HirExpr]>,
}

impl CalledExtern<'_> {
    fn inferred_parameters(
        &self,
        argument_type: &impl Fn(&HirExpr) -> Option<String>,
        callee: Option<&NirCallPrototypeSummary>,
    ) -> Option<Vec<String>> {
        let variadic = callee.and_then(|summary| summary.variadic_fixed_arity);
        let fixed = callee.and_then(|summary| summary.locked_exact_arity);
        if variadic == Some(0) {
            return None;
        }
        let mut sites = self.arguments.iter();
        let parameter_types = |args: &&[HirExpr]| {
            if fixed.is_some_and(|arity| args.len() != arity) {
                return None;
            }
            let args = args.get(..variadic.unwrap_or(args.len()))?;
            args.iter().map(argument_type).collect::<Option<Vec<_>>>()
        };
        let mut first = parameter_types(sites.next()?)?;
        if !sites.all(|args| parameter_types(args).as_ref() == Some(&first)) {
            return None;
        }
        if variadic.is_some() {
            first.push("...".into());
        }
        Some(first)
    }
}

/// Declarations follow what the printer prints for an internal sentinel
/// call target. An opaque indirect call prints as a call through its pointer
/// in every profile, so nothing is declared for it. In the output profile an
/// unresolved indirect jump prints the same way, and the unrecovered-argument
/// marker prints under its surface name, which is the one declared.
fn declare_internal_sentinels_as_printed(
    calls: &mut BTreeMap<String, CalledExtern<'_>>,
    profile: PrintProfile,
) {
    use fission_midend_core::labels::{
        OPAQUE_INDIRECT_CALL, UNRECOVERED_ARGUMENT, UNRECOVERED_ARGUMENT_SURFACE, is_indirect_jump,
    };
    calls.remove(OPAQUE_INDIRECT_CALL);
    if !matches!(profile, PrintProfile::Hir) {
        return;
    }
    calls.retain(|name, _| !is_indirect_jump(name));
    if let Some(call) = calls.remove(UNRECOVERED_ARGUMENT) {
        calls.insert(UNRECOVERED_ARGUMENT_SURFACE.to_string(), call);
    }
}

fn collect_called_externs(hir: &HirFunction) -> BTreeMap<String, CalledExtern<'_>> {
    let mut calls = BTreeMap::new();
    collect_called_externs_from_stmts(&hir.body, &mut calls);
    for initializer in hir
        .locals
        .iter()
        .filter_map(|local| local.initializer.as_ref())
    {
        collect_called_externs_from_expr(initializer, &mut calls);
    }
    calls.retain(|name, _| {
        *name != hir.name
            && !hir
                .params
                .iter()
                .chain(&hir.locals)
                .any(|binding| *name == binding.name)
    });
    calls
}

fn collect_called_externs_from_stmts<'a>(
    stmts: &'a [HirStmt],
    calls: &mut BTreeMap<String, CalledExtern<'a>>,
) {
    for stmt in stmts {
        match stmt {
            HirStmt::Assign { lhs, rhs, .. } => {
                match lhs {
                    HirLValue::Var(_) => {}
                    HirLValue::Deref { ptr: base, .. } | HirLValue::FieldAccess { base, .. } => {
                        collect_called_externs_from_expr(base, calls);
                    }
                    HirLValue::Index { base, index, .. } => {
                        collect_called_externs_from_expr(base, calls);
                        collect_called_externs_from_expr(index, calls);
                    }
                }
                collect_called_externs_from_expr(rhs, calls);
            }
            HirStmt::VaStart { va_list: expr, .. }
            | HirStmt::Expr(expr, _)
            | HirStmt::Return(Some(expr), _) => collect_called_externs_from_expr(expr, calls),
            HirStmt::Block(body) => collect_called_externs_from_stmts(body, calls),
            HirStmt::While { cond, body, .. } | HirStmt::DoWhile { cond, body, .. } => {
                collect_called_externs_from_expr(cond, calls);
                collect_called_externs_from_stmts(body, calls);
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_called_externs_from_expr(cond, calls);
                collect_called_externs_from_stmts(then_body, calls);
                collect_called_externs_from_stmts(else_body, calls);
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                for stmt in [init, update].into_iter().flatten() {
                    collect_called_externs_from_stmts(std::slice::from_ref(stmt.as_ref()), calls);
                }
                if let Some(cond) = cond {
                    collect_called_externs_from_expr(cond, calls);
                }
                collect_called_externs_from_stmts(body, calls);
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                collect_called_externs_from_expr(expr, calls);
                for case in cases {
                    collect_called_externs_from_stmts(&case.body, calls);
                }
                collect_called_externs_from_stmts(default, calls);
            }
            HirStmt::Label(_)
            | HirStmt::Goto(_)
            | HirStmt::Return(None, _)
            | HirStmt::Break
            | HirStmt::Continue => {}
        }
    }
}

fn collect_called_externs_from_expr<'a>(
    expr: &'a HirExpr,
    calls: &mut BTreeMap<String, CalledExtern<'a>>,
) {
    match expr {
        HirExpr::Call {
            target, args, ty, ..
        } => {
            if is_c_identifier(target) || target.starts_with("__pcodeop_") {
                let name = if target.starts_with("__pcodeop_") {
                    sanitize_c_identifier(target)
                } else {
                    target.clone()
                };
                let call = calls.entry(name).or_insert_with(|| CalledExtern {
                    return_type: ty.clone(),
                    arguments: Vec::new(),
                });
                if target.starts_with("__pcodeop_") {
                    call.return_type = merge_opaque_pcodeop_return_type(&call.return_type, ty);
                } else if matches!(call.return_type, NirType::Unknown)
                    && !matches!(ty, NirType::Unknown)
                {
                    call.return_type = ty.clone();
                }
                call.arguments.push(args);
            }
            for arg in args {
                collect_called_externs_from_expr(arg, calls);
            }
        }
        HirExpr::Binary { lhs, rhs, .. }
        | HirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            collect_called_externs_from_expr(lhs, calls);
            collect_called_externs_from_expr(rhs, calls);
        }
        HirExpr::Unary { expr: inner, .. }
        | HirExpr::Cast { expr: inner, .. }
        | HirExpr::Load { ptr: inner, .. }
        | HirExpr::PtrOffset { base: inner, .. }
        | HirExpr::AggregateCopy { src: inner, .. }
        | HirExpr::FieldAccess { base: inner, .. } => {
            collect_called_externs_from_expr(inner, calls)
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_called_externs_from_expr(cond, calls);
            collect_called_externs_from_expr(then_expr, calls);
            collect_called_externs_from_expr(else_expr, calls);
        }
        HirExpr::Var(_)
        | HirExpr::Const(_, _)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_) => {}
    }
}

fn merge_opaque_pcodeop_return_type(existing: &NirType, next: &NirType) -> NirType {
    if existing == next || *next == NirType::Unknown {
        return existing.clone();
    }
    if *existing == NirType::Unknown {
        return next.clone();
    }
    match (existing, next) {
        (NirType::Aggregate { .. }, _) | (_, NirType::Aggregate { .. }) => existing.clone(),
        (NirType::Ptr(_), _) | (_, NirType::Ptr(_)) => existing.clone(),
        (
            NirType::Int {
                bits: existing_bits,
                signed: existing_signed,
            },
            NirType::Int {
                bits: next_bits,
                signed: next_signed,
            },
        ) => NirType::Int {
            bits: (*existing_bits).max(*next_bits),
            signed: *existing_signed || *next_signed,
        },
        (
            NirType::Float {
                bits: existing_bits,
            },
            NirType::Float { bits: next_bits },
        ) => NirType::Float {
            bits: (*existing_bits).max(*next_bits),
        },
        _ => existing.clone(),
    }
}

/// Explicit declarations and modeled runtime prototypes take precedence over
/// call-site evidence. Only consistent argument lists get a fixed prototype.
fn render_called_extern(
    target: &str,
    return_ty: &NirType,
    declared: Option<&String>,
    inferred_params: Option<Vec<String>>,
) -> String {
    if let Some(declaration) = declared {
        return format!("extern {declaration};\n");
    }
    if let Some(signature) = known_variadic_api_signature(target) {
        let mut params = signature
            .params
            .iter()
            .enumerate()
            .filter(|param| {
                !param.1.type_name.trim().eq_ignore_ascii_case("void")
                    || !param.1.name.trim().is_empty()
            })
            .map(|(index, param)| {
                let ty = runtime_api_parameter_surface_type(target, index, &param.type_name);
                let name = param.name.trim();
                if name.is_empty() {
                    ty
                } else {
                    format!("{ty} {name}")
                }
            })
            .collect::<Vec<_>>();
        if !params.is_empty() {
            params.push("...".to_string());
            return format!(
                "extern {} {target}({});\n",
                signature.return_type.trim(),
                params.join(", ")
            );
        }
    }
    let return_type = match return_ty {
        NirType::Unknown => "unsigned long long".to_string(),
        _ => print_type(return_ty),
    };
    let Some(params) = inferred_params.filter(|_| !is_known_variadic_runtime_symbol(target)) else {
        return print_unknown_arity_extern(&return_type, target);
    };
    print_inferred_extern(&return_type, target, &params)
}

/// One recovered aggregate size in a function: the fields every reference
/// contributed, and whether a whole-object copy (`AggregateCopy`) names it.
#[derive(Debug, Default, Clone)]
struct AggregateLayout {
    fields: BTreeMap<u32, (String, NirType)>,
    copied: bool,
}

/// The aggregate definitions of one function.
///
/// Layouts are keyed by byte size and a variant number. Almost always a size
/// has one layout (variant 0, `struct sN`) and every reference of that size
/// contributes its fields to it. Two references of one size whose members
/// disagree (same offset, different name or type) cannot share a definition:
/// merging them would keep one member and silently drop the other, leaving
/// the output to reference a member its own typedef does not declare. Such
/// references get their own variant (`struct sN_variant_2`, ...).
#[derive(Debug, Default)]
struct AggregateLayouts {
    layouts: BTreeMap<(u32, u32), AggregateLayout>,
    /// (size, exact field set of a reference) -> the variant it prints as.
    variants: AggregateVariantTable,
}

impl AggregateLayouts {
    fn has_conflicting_layouts(&self) -> bool {
        self.layouts.keys().any(|&(_, variant)| variant > 0)
    }

    /// The layout a reference that recovered no fields of its own prints as.
    fn field_less_layout(&self, size: u32) -> Option<&AggregateLayout> {
        let variant = self
            .variants
            .get(&(size, AggregateShapeKey::new()))
            .copied()
            .unwrap_or(0);
        self.layouts.get(&(size, variant))
    }
}

type Members = BTreeMap<u32, (String, NirType)>;

/// What the references of one exact field set contributed.
#[derive(Debug, Default)]
struct ShapeContribution {
    fields: Members,
    /// Members recovered by field accesses through an element of this shape.
    accessed: Members,
    /// Names the body reads members of this shape by, as (offset, name).
    read: AccessedNames,
}

/// Every aggregate reference of a function, grouped by exact field set and
/// not yet merged: merging is decided afterwards, over the whole function, so
/// it cannot depend on the order the references were met in.
#[derive(Debug, Default)]
struct AggregateShapes {
    shapes: BTreeMap<(u32, AggregateShapeKey), ShapeContribution>,
    copied: BTreeSet<u32>,
    /// The recovered type of each parameter and local, to tell which shape a
    /// member read through a variable belongs to.
    var_types: HashMap<String, NirType>,
    /// Pairs of shapes the function treats as one value: an assignment, a
    /// return, an argument of the same callee, the arms of a select, a pointer
    /// cast, a copy carried through casts. Such a pair is joined into one
    /// layout only when the join loses and narrows no member the body uses
    /// (see `ResolvedComponent::can_join`); two layouts that really disagree
    /// stay two; the printed types then differ, so `insert_variant_casts` spells
    /// them as a pointer cast to the expected type at an assignment, a local
    /// initializer, a return, the arms of a select, the second operand of a
    /// binary operation, and the arguments of a call of the function to itself
    /// (call arguments of other functions are left alone: an extern prototype
    /// already falls back). The edges are a set:
    /// call arguments and linked variables star around their smallest node, the
    /// rest are pairs, and they are joined sorted, so the result does not
    /// depend on statement order.
    flows: Vec<(ShapeNode, ShapeNode)>,
    return_type: Option<NirType>,
    /// Per (callee, argument index, pointer depth): the shapes passed there.
    /// They are one value, joined as a star around the smallest node, so the
    /// edges do not depend on which call came first.
    call_arguments: BTreeMap<(String, usize, usize), BTreeSet<ShapeNode>>,
    /// Pairs of variables one value is copied between, through casts: the
    /// carrier may be an integer (`p = (long)q; r = (T *)p`), which has no
    /// shape of its own but still hands the pointer on.
    var_links: Vec<(String, String)>,
    /// The members the body reads through each variable whose type recovered
    /// no members (see `give_fieldless_references_their_reads`).
    var_reads: BTreeMap<String, Members>,
}

type ShapeNode = (u32, AggregateShapeKey);

impl AggregateShapes {
    /// The type `expr` has where it is used.
    fn flow_type(&self, expr: &HirExpr) -> NirType {
        match expr {
            HirExpr::Var(name) => self
                .var_types
                .get(name)
                .cloned()
                .unwrap_or(NirType::Unknown),
            other => expr_type(other),
        }
    }

    fn lvalue_type(&self, lhs: &HirLValue) -> NirType {
        match lhs {
            HirLValue::Var(name) => self
                .var_types
                .get(name)
                .cloned()
                .unwrap_or(NirType::Unknown),
            HirLValue::Deref { ty, .. } | HirLValue::FieldAccess { ty, .. } => ty.clone(),
            HirLValue::Index { elem_ty, .. } => elem_ty.clone(),
        }
    }

    /// Record that a value of type `a` is used as a value of type `b`.
    fn flow(&mut self, a: &NirType, b: &NirType) {
        match (a, b) {
            (NirType::Ptr(a), NirType::Ptr(b)) => self.flow(a, b),
            (
                NirType::Aggregate {
                    size: a_size,
                    fields: a_fields,
                },
                NirType::Aggregate {
                    size: b_size,
                    fields: b_fields,
                },
            ) if a_size == b_size => {
                self.add_type(*a_size, a_fields);
                self.add_type(*b_size, b_fields);
                self.flows.push((
                    (*a_size, aggregate_shape_key(a_fields)),
                    (*b_size, aggregate_shape_key(b_fields)),
                ));
            }
            _ => {}
        }
    }

    /// Record that `lhs` is assigned the value of variable `rhs`, however many
    /// casts it passes through.
    fn link(&mut self, lhs: &HirLValue, rhs: &HirExpr) {
        let HirLValue::Var(target) = lhs else {
            return;
        };
        let mut value = rhs;
        while let HirExpr::Cast { expr, .. } = value {
            value = expr;
        }
        if let HirExpr::Var(source) = value {
            self.var_links.push((target.clone(), source.clone()));
        }
    }

    fn flow_argument(&mut self, target: &str, index: usize, ty: &NirType) {
        let mut depth = 0;
        let mut current = ty;
        while let NirType::Ptr(inner) = current {
            depth += 1;
            current = inner;
        }
        if let NirType::Aggregate { size, fields } = current {
            self.add_type(*size, fields);
            self.call_arguments
                .entry((target.to_string(), index, depth))
                .or_default()
                .insert((*size, aggregate_shape_key(fields)));
        }
    }

    /// Edges from the smallest node of each size to the others.
    fn star(flows: &mut Vec<(ShapeNode, ShapeNode)>, nodes: &BTreeSet<ShapeNode>) {
        let mut first: BTreeMap<u32, &ShapeNode> = BTreeMap::new();
        for node in nodes {
            match first.get(&node.0) {
                Some(min) => flows.push(((*min).clone(), node.clone())),
                None => {
                    first.insert(node.0, node);
                }
            }
        }
    }

    fn add_type(&mut self, size: u32, fields: &[StructField]) -> &mut ShapeContribution {
        let entry = self
            .shapes
            .entry((size, aggregate_shape_key(fields)))
            .or_default();
        for f in fields {
            entry
                .fields
                .entry(f.offset)
                .or_insert_with(|| (f.name.clone(), f.ty.clone()));
        }
        entry
    }

    /// Variables copied between one another are one value: the pointer shapes
    /// among a class of linked variables are one layout, whatever carried them.
    fn join_linked_variables(&mut self) {
        let mut parent: BTreeMap<String, String> = BTreeMap::new();
        fn root(parent: &BTreeMap<String, String>, name: &str) -> String {
            let mut current = name.to_string();
            while let Some(next) = parent.get(&current) {
                current = next.clone();
            }
            current
        }
        for (a, b) in &self.var_links {
            let (ra, rb) = (root(&parent, a), root(&parent, b));
            if ra != rb {
                let (low, high) = if ra < rb { (ra, rb) } else { (rb, ra) };
                parent.insert(high, low);
            }
        }
        let mut classes: BTreeMap<String, BTreeSet<ShapeNode>> = BTreeMap::new();
        for name in self.var_links.iter().flat_map(|(a, b)| [a, b]) {
            let mut ty = self.var_types.get(name);
            while let Some(NirType::Ptr(inner)) = ty {
                ty = Some(inner);
            }
            if let Some(NirType::Aggregate { size, fields }) = ty {
                classes
                    .entry(root(&parent, name))
                    .or_default()
                    .insert((*size, aggregate_shape_key(fields)));
            }
        }
        for nodes in classes.into_values() {
            Self::star(&mut self.flows, &nodes);
        }
        for nodes in std::mem::take(&mut self.call_arguments).into_values() {
            Self::star(&mut self.flows, &nodes);
        }
    }

    /// Cluster the shapes of each size into layouts.
    ///
    /// Shapes the function treats as one value (see `flows`) are joined into
    /// one component when the join loses or narrows no member the body uses
    /// (`ResolvedComponent::can_join`); shapes that really disagree stay in
    /// separate components. Components are then
    /// visited fullest first (most members, then by key) and join the first
    /// layout they agree with. The result is a function of the shape set and
    /// the flows alone, and the plain `struct sN` is the layout that says the
    /// most.
    fn resolve(mut self) -> AggregateLayouts {
        self.join_linked_variables();
        // Joins are decided one edge at a time against what the components
        // hold by then, so the edges go in a canonical order: the result is
        // then a function of the set of edges, not of statement order.
        for (a, b) in &mut self.flows {
            if *b < *a {
                std::mem::swap(a, b);
            }
        }
        self.flows.sort();
        self.flows.dedup();
        fn find(parent: &BTreeMap<ShapeNode, ShapeNode>, node: &ShapeNode) -> ShapeNode {
            let mut current = node.clone();
            while let Some(next) = parent.get(&current) {
                current = next.clone();
            }
            current
        }
        // One component per shape, then the flow edges join the components
        // whose join loses nothing the body uses.
        let mut components: BTreeMap<ShapeNode, ResolvedComponent> = BTreeMap::new();
        for (node, shape) in self.shapes {
            let size = node.0;
            let mut effective = shape.fields;
            for (offset, member) in shape.accessed {
                merge_member(size, &mut effective, offset, member);
            }
            components.insert(
                node.clone(),
                ResolvedComponent {
                    keys: vec![node.1],
                    members: effective,
                    read: shape.read,
                },
            );
        }
        let mut parent: BTreeMap<ShapeNode, ShapeNode> = BTreeMap::new();
        for (a, b) in &self.flows {
            let (ra, rb) = (find(&parent, a), find(&parent, b));
            if ra == rb || ra.0 != rb.0 {
                continue;
            }
            let (low, high) = if ra < rb { (ra, rb) } else { (rb, ra) };
            let size = low.0;
            let joinable = match (components.get(&low), components.get(&high)) {
                (Some(low), Some(high)) => low.can_join(size, high),
                _ => false,
            };
            if joinable && let Some(high_component) = components.remove(&high) {
                if let Some(low_component) = components.get_mut(&low) {
                    low_component.join(size, high_component);
                }
                parent.insert(high, low);
            }
        }
        // size -> its components.
        let mut by_size: BTreeMap<u32, Vec<ResolvedComponent>> = BTreeMap::new();
        for size in &self.copied {
            by_size.entry(*size).or_default();
        }
        for (node, component) in components {
            by_size.entry(node.0).or_default().push(component);
        }
        let mut out = AggregateLayouts::default();
        for (size, components) in by_size {
            let mut components = components;
            components.sort_by(|a, b| {
                b.members
                    .len()
                    .cmp(&a.members.len())
                    .then_with(|| a.keys.cmp(&b.keys))
            });
            let mut groups: Vec<AggregateLayout> = Vec::new();
            let mut group_reads: Vec<AccessedNames> = Vec::new();
            for component in components {
                if component.members.is_empty() {
                    continue;
                }
                let index = groups
                    .iter()
                    .zip(&group_reads)
                    .position(|(group, group_read)| {
                        members_agree(
                            size,
                            &group.fields,
                            group_read,
                            &component.members,
                            &component.read,
                        )
                    })
                    .unwrap_or_else(|| {
                        groups.push(AggregateLayout::default());
                        group_reads.push(AccessedNames::new());
                        groups.len() - 1
                    });
                group_reads[index].extend(component.read);
                for (offset, member) in component.members {
                    merge_member(size, &mut groups[index].fields, offset, member);
                }
                for key in component.keys {
                    out.variants.insert((size, key), index as u32);
                }
            }
            if groups.is_empty() {
                groups.push(AggregateLayout::default());
            }
            if self.copied.contains(&size) {
                groups[0].copied = true;
            }
            for (index, group) in groups.into_iter().enumerate() {
                // A field-less reference adopts the layout's merged fields; it
                // then has to print as that layout.
                let adopted: Vec<StructField> = group
                    .fields
                    .iter()
                    .map(|(offset, (name, ty))| StructField {
                        offset: *offset,
                        ty: ty.clone(),
                        name: name.clone(),
                    })
                    .collect();
                if !adopted.is_empty() {
                    out.variants
                        .entry((size, aggregate_shape_key(&adopted)))
                        .or_insert(index as u32);
                }
                out.layouts.insert((size, index as u32), group);
            }
        }
        out
    }
}

/// The shapes joined by value flow, with the members they share.
struct ResolvedComponent {
    keys: Vec<AggregateShapeKey>,
    members: Members,
    read: AccessedNames,
}

impl ResolvedComponent {
    /// Whether the body reads or writes the member at `offset` by its name.
    fn accessed(&self, offset: u32, member: &(String, NirType)) -> bool {
        self.read.contains(&(offset, member.0.clone()))
    }

    /// Whether joining `other` into `self` loses or narrows no member the body
    /// uses: where both sides use the member at an offset by name, the two
    /// have to be the same member (name, type, and, for a size-only member,
    /// extent). A member only one side uses simply wins over the other's.
    fn can_join(&self, size: u32, other: &Self) -> bool {
        other
            .members
            .iter()
            .all(|(offset, member)| match self.members.get(offset) {
                Some(held) if self.accessed(*offset, held) && other.accessed(*offset, member) => {
                    member_agrees(size, *offset, held, &self.read, member, &other.read)
                }
                _ => true,
            })
    }

    /// Join `other` into `self` (after `can_join`): at an offset both have, the
    /// member the body uses wins; otherwise the one that says more, else the
    /// first.
    fn join(&mut self, size: u32, other: Self) {
        let ResolvedComponent {
            keys,
            members,
            read,
        } = other;
        for (offset, member) in members {
            let incoming_used = read.contains(&(offset, member.0.clone()));
            match self.members.get(&offset) {
                None => {
                    self.members.insert(offset, member);
                }
                Some(held) => {
                    let held_used = self.accessed(offset, held);
                    if incoming_used && !held_used {
                        self.members.insert(offset, member);
                    } else if !(held_used && !incoming_used) {
                        merge_member(size, &mut self.members, offset, member);
                    }
                }
            }
        }
        self.keys.extend(keys);
        self.keys.sort();
        self.read.extend(read);
    }
}

/// The name `sanitize_member_name` gives a member nothing named.
fn is_placeholder_member_name(name: &str, offset: u32) -> bool {
    name == format!("field_{offset:x}")
}

/// Names the function's body reads members by, as (offset, name).
type AccessedNames = BTreeSet<(u32, String)>;

/// Whether two names at one offset are the same member. A placeholder name
/// (`field_<off>`) means nothing was recovered, so it is the same member as a
/// real name, unless the body reads the member by that placeholder: then the
/// placeholder has to stay declared and the layouts are two.
fn names_agree(
    offset: u32,
    (a, a_read): (&str, &AccessedNames),
    (b, b_read): (&str, &AccessedNames),
) -> bool {
    if a == b {
        return true;
    }
    let placeholder_unread = |name: &str, read: &AccessedNames| {
        is_placeholder_member_name(name, offset) && !read.contains(&(offset, name.to_string()))
    };
    placeholder_unread(a, a_read) || placeholder_unread(b, b_read)
}

/// Whether two types at one offset are the same member type. The declared type
/// decides what a read means in C (`a->x >> 1`, `a->x + 1.0f`, `a->inner.y`),
/// so only these agree: equal types; a type with nothing recovered
/// (`Unknown`); a size-only aggregate and any other type; pointers whose
/// pointees agree. A size-only member (`undefined16`) is what a store wider
/// than the members it overlaps leaves behind: it says how many bytes were
/// written, not that a member of that extent exists, so it is not evidence
/// against a typed member of any extent. A member that would contain its own
/// struct is never emitted and is not a type to disagree with.
fn member_types_agree(size: u32, ty: &NirType, other: &NirType) -> bool {
    if ty == other
        || field_would_be_self_referential(size, ty)
        || field_would_be_self_referential(size, other)
        || *ty == NirType::Unknown
        || *other == NirType::Unknown
    {
        return true;
    }
    match (ty, other) {
        (NirType::Ptr(a), NirType::Ptr(b)) => member_types_agree(size, a, b),
        (NirType::Aggregate { fields, .. }, _) | (_, NirType::Aggregate { fields, .. })
            if fields.is_empty() =>
        {
            true
        }
        _ => false,
    }
}

/// Whether two members at one offset are the same member.
fn member_agrees(
    size: u32,
    offset: u32,
    (name, ty): &(String, NirType),
    a_read: &AccessedNames,
    (other_name, other_ty): &(String, NirType),
    b_read: &AccessedNames,
) -> bool {
    names_agree(offset, (name, a_read), (other_name, b_read))
        && member_types_agree(size, ty, other_ty)
        && extent_kept(offset, name, ty, a_read, other_ty)
        && extent_kept(offset, other_name, other_ty, b_read, ty)
}

/// A size-only member (`undefined16`) the body reads or writes by name is a
/// member of that extent: it agrees only with a member of the same extent
/// whose store is a bit copy (an integer, a pointer, or another size-only
/// member), so that a 16-byte store does not become a 4-byte one or a store of
/// 8 bytes a conversion to `double`. One the body never
/// names only records how wide some store was, and gives way.
fn extent_kept(
    offset: u32,
    name: &str,
    ty: &NirType,
    read: &AccessedNames,
    other: &NirType,
) -> bool {
    let Some(extent) = size_only_extent_of(ty) else {
        return true;
    };
    if !read.contains(&(offset, name.to_string())) || *other == NirType::Unknown {
        return true;
    }
    // The store has to stay a bit copy: a float member would turn it into a
    // conversion, an aggregate with members into something else again.
    match other {
        NirType::Float { .. } => false,
        NirType::Aggregate { fields, .. } if !fields.is_empty() => false,
        _ => size_only_extent_of(other).or_else(|| type_byte_size(other)) == Some(extent),
    }
}

/// The extent of a size-only member type (an aggregate with no members).
fn size_only_extent_of(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Aggregate { size, fields } if fields.is_empty() => Some(*size),
        _ => None,
    }
}

/// Whether `ty` says strictly less than `other` about the same member.
fn says_less(size: u32, ty: &NirType, other: &NirType) -> bool {
    if ty == other || field_would_be_self_referential(size, other) {
        return false;
    }
    match (ty, other) {
        _ if field_would_be_self_referential(size, ty) => true,
        (NirType::Unknown, _) => true,
        (NirType::Aggregate { fields, .. }, _) if fields.is_empty() => {
            !matches!(other, NirType::Aggregate { fields, .. } if fields.is_empty())
        }
        (NirType::Ptr(a), NirType::Ptr(b)) => says_less(size, a, b),
        _ => false,
    }
}

/// Whether two sets of members can be one definition: wherever both have a
/// member at an offset, it is the same member.
fn members_agree(
    size: u32,
    a: &Members,
    a_read: &AccessedNames,
    b: &Members,
    b_read: &AccessedNames,
) -> bool {
    b.iter().all(|(offset, member)| {
        a.get(offset)
            .is_none_or(|held| member_agrees(size, *offset, held, a_read, member, b_read))
    }) && !typed_member_inside_store_extent(a, b)
        && !typed_member_inside_store_extent(b, a)
}

/// Whether a size-only member of `stores` covers a typed member of `typed`
/// that starts strictly inside it. Merging the two would declare the typed
/// member overlapping the store, so they are not one layout.
fn typed_member_inside_store_extent(stores: &Members, typed: &Members) -> bool {
    stores.iter().any(|(offset, member)| {
        size_only_extent(member).is_some_and(|extent| {
            typed
                .range(offset + 1..offset.saturating_add(extent))
                .any(|(_, other)| size_only_extent(other).is_none())
        })
    })
}

/// The extent of a size-only member, when `member` is one.
fn size_only_extent(member: &(String, NirType)) -> Option<u32> {
    match &member.1 {
        NirType::Aggregate { size, fields } if fields.is_empty() => Some(*size),
        _ => None,
    }
}

/// Add `member` to `members`. Where the offset is taken by an agreeing member,
/// whatever the held one lacks (a name, a type) comes from the new one.
fn merge_member(size: u32, members: &mut Members, offset: u32, member: (String, NirType)) {
    let Some(held) = members.get_mut(&offset) else {
        members.insert(offset, member);
        return;
    };
    if is_placeholder_member_name(&held.0, offset) && !is_placeholder_member_name(&member.0, offset)
    {
        held.0 = member.0;
    }
    if says_less(size, &held.1, &member.1) {
        held.1 = member.1;
    }
}

/// Give every field-less aggregate the function's merged layout of its size.
///
/// The declarations below define one type per aggregate size, merging the
/// fields of every reference. A reference that recovered no fields of its own
/// is still that one type, so it has to be spelled the same: `struct s84`,
/// not `undefined84`. Without this, two spellings would name one object and an
/// assignment between them would stop type-checking. Types only: no
/// expression, statement or effect changes.
fn adopt_function_aggregate_layouts(
    hir: &mut HirFunction,
    global_decls: &mut BTreeMap<String, NirType>,
    layouts: &AggregateLayouts,
) {
    if !layouts
        .layouts
        .values()
        .any(|layout| !layout.fields.is_empty())
    {
        return;
    }
    adopt_aggregate_layout_in_type(&mut hir.return_type, layouts);
    for binding in hir.params.iter_mut().chain(hir.locals.iter_mut()) {
        adopt_aggregate_layout_in_type(&mut binding.ty, layouts);
        if let Some(initializer) = binding.initializer.as_mut() {
            adopt_aggregate_layout_in_expr(initializer, layouts);
        }
    }
    for ty in global_decls.values_mut() {
        adopt_aggregate_layout_in_type(ty, layouts);
    }
    adopt_aggregate_layout_in_stmts(&mut hir.body, layouts);
}

fn adopt_aggregate_layout_in_type(ty: &mut NirType, layouts: &AggregateLayouts) {
    match ty {
        NirType::Ptr(inner) => adopt_aggregate_layout_in_type(inner, layouts),
        NirType::Aggregate { size, fields } if fields.is_empty() => {
            if let Some(layout) = layouts.field_less_layout(*size) {
                fields.extend(
                    layout
                        .fields
                        .iter()
                        .map(|(offset, (name, field_ty))| StructField {
                            offset: *offset,
                            ty: field_ty.clone(),
                            name: name.clone(),
                        }),
                );
            }
        }
        NirType::Aggregate { .. }
        | NirType::Unknown
        | NirType::Bool
        | NirType::Int { .. }
        | NirType::Float { .. } => {}
    }
}

fn adopt_aggregate_layout_in_stmts(stmts: &mut [HirStmt], layouts: &AggregateLayouts) {
    for stmt in stmts {
        adopt_aggregate_layout_in_stmt(stmt, layouts);
    }
}

fn adopt_aggregate_layout_in_stmt(stmt: &mut HirStmt, layouts: &AggregateLayouts) {
    match stmt {
        HirStmt::Assign { lhs, rhs, .. } => {
            adopt_aggregate_layout_in_lvalue(lhs, layouts);
            adopt_aggregate_layout_in_expr(rhs, layouts);
        }
        HirStmt::Expr(expr, _)
        | HirStmt::VaStart { va_list: expr, .. }
        | HirStmt::Return(Some(expr), _) => adopt_aggregate_layout_in_expr(expr, layouts),
        HirStmt::Block(body) => adopt_aggregate_layout_in_stmts(body, layouts),
        HirStmt::While { cond, body, .. } | HirStmt::DoWhile { cond, body, .. } => {
            adopt_aggregate_layout_in_expr(cond, layouts);
            adopt_aggregate_layout_in_stmts(body, layouts);
        }
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            adopt_aggregate_layout_in_expr(cond, layouts);
            adopt_aggregate_layout_in_stmts(then_body, layouts);
            adopt_aggregate_layout_in_stmts(else_body, layouts);
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                adopt_aggregate_layout_in_stmt(init, layouts);
            }
            if let Some(cond) = cond {
                adopt_aggregate_layout_in_expr(cond, layouts);
            }
            if let Some(update) = update {
                adopt_aggregate_layout_in_stmt(update, layouts);
            }
            adopt_aggregate_layout_in_stmts(body, layouts);
        }
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            adopt_aggregate_layout_in_expr(expr, layouts);
            for case in cases {
                adopt_aggregate_layout_in_stmts(&mut case.body, layouts);
            }
            adopt_aggregate_layout_in_stmts(default, layouts);
        }
        HirStmt::Label(_)
        | HirStmt::Goto(_)
        | HirStmt::Return(None, _)
        | HirStmt::Break
        | HirStmt::Continue => {}
    }
}

fn adopt_aggregate_layout_in_lvalue(lhs: &mut HirLValue, layouts: &AggregateLayouts) {
    match lhs {
        HirLValue::Var(_) => {}
        HirLValue::Deref { ptr, ty } => {
            adopt_aggregate_layout_in_type(ty, layouts);
            adopt_aggregate_layout_in_expr(ptr, layouts);
        }
        HirLValue::Index {
            base,
            index,
            elem_ty,
        } => {
            adopt_aggregate_layout_in_type(elem_ty, layouts);
            adopt_aggregate_layout_in_expr(base, layouts);
            adopt_aggregate_layout_in_expr(index, layouts);
        }
        HirLValue::FieldAccess { base, ty, .. } => {
            adopt_aggregate_layout_in_type(ty, layouts);
            adopt_aggregate_layout_in_expr(base, layouts);
        }
    }
}

fn adopt_aggregate_layout_in_expr(expr: &mut HirExpr, layouts: &AggregateLayouts) {
    match expr {
        HirExpr::Var(_) | HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_) => {}
        HirExpr::Const(_, ty) => adopt_aggregate_layout_in_type(ty, layouts),
        HirExpr::Cast { ty, expr }
        | HirExpr::Unary { ty, expr, .. }
        | HirExpr::Load { ty, ptr: expr } => {
            adopt_aggregate_layout_in_type(ty, layouts);
            adopt_aggregate_layout_in_expr(expr, layouts);
        }
        HirExpr::Binary { lhs, rhs, ty, .. } => {
            adopt_aggregate_layout_in_type(ty, layouts);
            adopt_aggregate_layout_in_expr(lhs, layouts);
            adopt_aggregate_layout_in_expr(rhs, layouts);
        }
        HirExpr::Call { args, ty, .. } => {
            adopt_aggregate_layout_in_type(ty, layouts);
            for arg in args {
                adopt_aggregate_layout_in_expr(arg, layouts);
            }
        }
        HirExpr::PtrOffset { base, .. } => adopt_aggregate_layout_in_expr(base, layouts),
        HirExpr::Index {
            base,
            index,
            elem_ty,
        } => {
            adopt_aggregate_layout_in_type(elem_ty, layouts);
            adopt_aggregate_layout_in_expr(base, layouts);
            adopt_aggregate_layout_in_expr(index, layouts);
        }
        HirExpr::AggregateCopy { src, .. } => adopt_aggregate_layout_in_expr(src, layouts),
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ty,
        } => {
            adopt_aggregate_layout_in_type(ty, layouts);
            adopt_aggregate_layout_in_expr(cond, layouts);
            adopt_aggregate_layout_in_expr(then_expr, layouts);
            adopt_aggregate_layout_in_expr(else_expr, layouts);
        }
        HirExpr::FieldAccess { base, ty, .. } => {
            adopt_aggregate_layout_in_type(ty, layouts);
            adopt_aggregate_layout_in_expr(base, layouts);
        }
    }
}

/// Where two layouts of one size stayed split, pointers to two different
/// struct types meet in C only through a cast. Wherever they meet at a place
/// with an expected type (an assignment, initializer or return destination, a
/// parameter of this very function, the second operand of a binary operation,
/// whose expected type is the first operand's, the common type of a select),
/// the value is cast to that type. Types and casts
/// only: no effect changes. A call to another function is not covered (its
/// prototype is derived from the calls, see `collect_called_externs`).
fn insert_variant_casts(hir: &mut HirFunction, layouts: &AggregateLayouts) {
    if !layouts.has_conflicting_layouts() {
        return;
    }
    let ctx = VariantCasts {
        vars: hir
            .params
            .iter()
            .chain(hir.locals.iter())
            .map(|binding| (binding.name.clone(), binding.ty.clone()))
            .collect(),
        ret: hir.return_type.clone(),
        name: hir.name.clone(),
        params: hir
            .params
            .iter()
            .map(|binding| binding.ty.clone())
            .collect(),
        layouts,
    };
    for binding in &mut hir.locals {
        let ty = binding.ty.clone();
        if let Some(initializer) = binding.initializer.as_mut() {
            ctx.coerce(&ty, initializer);
            ctx.walk_expr(initializer);
        }
    }
    ctx.walk_stmts(&mut hir.body);
}

struct VariantCasts<'a> {
    vars: HashMap<String, NirType>,
    ret: NirType,
    /// This function's own name and parameter types: a call to itself has an
    /// expected type for every argument.
    name: String,
    params: Vec<NirType>,
    layouts: &'a AggregateLayouts,
}

impl VariantCasts<'_> {
    fn variant_of(&self, ty: &NirType) -> Option<(usize, u32, u32)> {
        let mut depth = 0;
        let mut current = ty;
        while let NirType::Ptr(inner) = current {
            depth += 1;
            current = inner;
        }
        match current {
            NirType::Aggregate { size, fields } if depth > 0 && !fields.is_empty() => self
                .layouts
                .variants
                .get(&(*size, aggregate_shape_key(fields)))
                .map(|variant| (depth, *size, *variant)),
            _ => None,
        }
    }

    fn type_of(&self, expr: &HirExpr) -> NirType {
        match expr {
            HirExpr::Var(name) => self.vars.get(name).cloned().unwrap_or(NirType::Unknown),
            other => expr_type(other),
        }
    }

    /// Cast `expr` to `dest` when both are pointers to different layouts of
    /// one size.
    fn coerce(&self, dest: &NirType, expr: &mut HirExpr) {
        let (Some(to), Some(from)) = (self.variant_of(dest), self.variant_of(&self.type_of(expr)))
        else {
            return;
        };
        if to.0 == from.0 && to.1 == from.1 && to.2 != from.2 {
            let mut inner = std::mem::replace(expr, HirExpr::Var(String::new()));
            // A pointer cast of a pointer cast is one cast to the last type.
            while let HirExpr::Cast {
                ty: NirType::Ptr(_),
                expr: operand,
            } = inner
            {
                inner = *operand;
            }
            *expr = HirExpr::Cast {
                ty: dest.clone(),
                expr: Box::new(inner),
            };
        }
    }

    fn lvalue_type(&self, lhs: &HirLValue) -> NirType {
        match lhs {
            HirLValue::Var(name) => self.vars.get(name).cloned().unwrap_or(NirType::Unknown),
            HirLValue::Deref { ty, .. } | HirLValue::FieldAccess { ty, .. } => ty.clone(),
            HirLValue::Index { elem_ty, .. } => elem_ty.clone(),
        }
    }

    fn walk_stmts(&self, stmts: &mut [HirStmt]) {
        for stmt in stmts {
            self.walk_stmt(stmt);
        }
    }

    fn walk_stmt(&self, stmt: &mut HirStmt) {
        match stmt {
            HirStmt::Assign { lhs, rhs, .. } => {
                let dest = self.lvalue_type(lhs);
                self.coerce(&dest, rhs);
                self.walk_expr(rhs);
            }
            HirStmt::Return(Some(expr), _) => {
                self.coerce(&self.ret, expr);
                self.walk_expr(expr);
            }
            HirStmt::Expr(expr, _) | HirStmt::VaStart { va_list: expr, .. } => self.walk_expr(expr),
            HirStmt::Block(body) => self.walk_stmts(body),
            HirStmt::While { cond, body, .. } | HirStmt::DoWhile { cond, body, .. } => {
                self.walk_expr(cond);
                self.walk_stmts(body);
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.walk_expr(cond);
                self.walk_stmts(then_body);
                self.walk_stmts(else_body);
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    self.walk_stmt(init);
                }
                if let Some(cond) = cond {
                    self.walk_expr(cond);
                }
                if let Some(update) = update {
                    self.walk_stmt(update);
                }
                self.walk_stmts(body);
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                self.walk_expr(expr);
                for case in cases {
                    self.walk_stmts(&mut case.body);
                }
                self.walk_stmts(default);
            }
            HirStmt::Label(_)
            | HirStmt::Goto(_)
            | HirStmt::Return(None, _)
            | HirStmt::Break
            | HirStmt::Continue => {}
        }
    }

    fn walk_expr(&self, expr: &mut HirExpr) {
        match expr {
            HirExpr::Var(_)
            | HirExpr::AddressOfGlobal(_)
            | HirExpr::AddressOfLocal(_)
            | HirExpr::Const(_, _) => {}
            HirExpr::Cast { expr, .. }
            | HirExpr::Unary { expr, .. }
            | HirExpr::Load { ptr: expr, .. } => self.walk_expr(expr),
            HirExpr::Binary { lhs, rhs, .. } => {
                // The second operand of any binary operation (a comparison, a
                // difference) has the type of the first.
                let first = self.type_of(lhs);
                self.coerce(&first, rhs);
                self.walk_expr(lhs);
                self.walk_expr(rhs);
            }
            HirExpr::Call { args, target, .. } => {
                if *target == self.name {
                    for (arg, param) in args.iter_mut().zip(&self.params) {
                        self.coerce(param, arg);
                    }
                }
                for arg in args {
                    self.walk_expr(arg);
                }
            }
            HirExpr::PtrOffset { base, .. } | HirExpr::FieldAccess { base, .. } => {
                self.walk_expr(base)
            }
            HirExpr::Index { base, index, .. } => {
                self.walk_expr(base);
                self.walk_expr(index);
            }
            HirExpr::AggregateCopy { src, .. } => self.walk_expr(src),
            HirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ty,
            } => {
                // The select's own type when it names a layout, else the
                // first arm's: both arms then have one type.
                let common = if self.variant_of(ty).is_some() {
                    ty.clone()
                } else {
                    self.type_of(then_expr)
                };
                self.coerce(&common, then_expr);
                self.coerce(&common, else_expr);
                self.walk_expr(cond);
                self.walk_expr(then_expr);
                self.walk_expr(else_expr);
            }
        }
    }
}

/// size → (offset → (field_name, field_ty)). Fields are merged across all
/// references so `Index`/`FieldAccess` recovery can emit named members that
/// compile (not just `unsigned char bytes[N]` placeholders).
fn collect_referenced_aggregate_typedefs<'a>(
    hir: &'a HirFunction,
    global_decl_types: impl IntoIterator<Item = &'a NirType>,
) -> AggregateLayouts {
    let mut aggs = AggregateShapes {
        return_type: Some(hir.return_type.clone()),
        ..AggregateShapes::default()
    };
    collect_aggregate_typedefs_from_type(&hir.return_type, &mut aggs);
    for binding in hir.params.iter().chain(hir.locals.iter()) {
        aggs.var_types
            .insert(binding.name.clone(), binding.ty.clone());
        collect_aggregate_typedefs_from_type(&binding.ty, &mut aggs);
    }
    for ty in global_decl_types {
        collect_aggregate_typedefs_from_type(ty, &mut aggs);
    }
    collect_aggregate_typedefs_from_stmts(&hir.body, &mut aggs);
    for initializer in hir
        .locals
        .iter()
        .filter_map(|local| local.initializer.as_ref().map(|init| (local, init)))
    {
        let (local, initializer) = initializer;
        let value = aggs.flow_type(initializer);
        aggs.flow(&value, &local.ty);
        aggs.link(&HirLValue::Var(local.name.clone()), initializer);
        collect_aggregate_typedefs_from_expr(initializer, &mut aggs);
    }
    aggs.resolve()
}

fn collect_aggregate_typedefs_from_type(ty: &NirType, aggs: &mut AggregateShapes) {
    match ty {
        NirType::Ptr(inner) => collect_aggregate_typedefs_from_type(inner, aggs),
        NirType::Aggregate { size, fields } => {
            aggs.add_type(*size, fields);
            for f in fields {
                if !field_would_be_self_referential(*size, &f.ty) {
                    collect_aggregate_typedefs_from_type(&f.ty, aggs);
                }
            }
        }
        NirType::Unknown | NirType::Bool | NirType::Int { .. } | NirType::Float { .. } => {}
    }
}

fn collect_aggregate_typedefs_from_stmts(stmts: &[HirStmt], aggs: &mut AggregateShapes) {
    for stmt in stmts {
        collect_aggregate_typedefs_from_stmt(stmt, aggs);
    }
}

fn collect_aggregate_typedefs_from_stmt(stmt: &HirStmt, aggs: &mut AggregateShapes) {
    match stmt {
        HirStmt::Assign { lhs, rhs, .. } => {
            let (target, value) = (aggs.lvalue_type(lhs), aggs.flow_type(rhs));
            aggs.flow(&value, &target);
            aggs.link(lhs, rhs);
            collect_aggregate_typedefs_from_lvalue(lhs, aggs);
            collect_aggregate_typedefs_from_expr(rhs, aggs);
        }
        HirStmt::Return(Some(value), _) => {
            let value_ty = aggs.flow_type(value);
            if let Some(returned) = aggs.return_type.clone() {
                aggs.flow(&value_ty, &returned);
            }
            collect_aggregate_typedefs_from_expr(value, aggs);
        }
        HirStmt::VaStart { va_list, .. } | HirStmt::Expr(va_list, _) => {
            collect_aggregate_typedefs_from_expr(va_list, aggs);
        }
        HirStmt::Block(body) => collect_aggregate_typedefs_from_stmts(body, aggs),
        HirStmt::While { cond, body, .. } | HirStmt::DoWhile { cond, body, .. } => {
            collect_aggregate_typedefs_from_expr(cond, aggs);
            collect_aggregate_typedefs_from_stmts(body, aggs);
        }
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            collect_aggregate_typedefs_from_expr(cond, aggs);
            collect_aggregate_typedefs_from_stmts(then_body, aggs);
            collect_aggregate_typedefs_from_stmts(else_body, aggs);
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                collect_aggregate_typedefs_from_stmt(init, aggs);
            }
            if let Some(cond) = cond {
                collect_aggregate_typedefs_from_expr(cond, aggs);
            }
            if let Some(update) = update {
                collect_aggregate_typedefs_from_stmt(update, aggs);
            }
            collect_aggregate_typedefs_from_stmts(body, aggs);
        }
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            collect_aggregate_typedefs_from_expr(expr, aggs);
            for case in cases {
                collect_aggregate_typedefs_from_stmts(&case.body, aggs);
            }
            collect_aggregate_typedefs_from_stmts(default, aggs);
        }
        HirStmt::Label(_)
        | HirStmt::Goto(_)
        | HirStmt::Return(None, _)
        | HirStmt::Break
        | HirStmt::Continue => {}
    }
}

fn collect_aggregate_typedefs_from_lvalue(lhs: &HirLValue, aggs: &mut AggregateShapes) {
    match lhs {
        HirLValue::Var(_) => {}
        HirLValue::Deref { ptr, ty } => {
            collect_aggregate_typedefs_from_type(ty, aggs);
            collect_aggregate_typedefs_from_expr(ptr, aggs);
        }
        HirLValue::Index {
            base,
            index,
            elem_ty,
        } => {
            collect_aggregate_typedefs_from_type(elem_ty, aggs);
            collect_aggregate_typedefs_from_expr(base, aggs);
            collect_aggregate_typedefs_from_expr(index, aggs);
        }
        HirLValue::FieldAccess {
            base,
            field_name,
            offset,
            ty,
        } => {
            collect_aggregate_typedefs_from_type(ty, aggs);
            collect_field_access_into_aggregate(base, field_name, *offset, ty, aggs);
            collect_aggregate_typedefs_from_expr(base, aggs);
        }
    }
}

fn collect_aggregate_typedefs_from_expr(expr: &HirExpr, aggs: &mut AggregateShapes) {
    match expr {
        HirExpr::Var(_)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::Const(_, _) => {}
        HirExpr::Cast { ty, expr } => {
            // A pointer cast hands on the same value: the layouts at its two
            // ends are one layout.
            let inner = aggs.flow_type(expr);
            aggs.flow(&inner, ty);
            collect_aggregate_typedefs_from_type(ty, aggs);
            collect_aggregate_typedefs_from_expr(expr, aggs);
        }
        HirExpr::Unary { ty, expr, .. } | HirExpr::Load { ty, ptr: expr } => {
            collect_aggregate_typedefs_from_type(ty, aggs);
            collect_aggregate_typedefs_from_expr(expr, aggs);
        }
        HirExpr::Binary { lhs, rhs, ty, .. } => {
            collect_aggregate_typedefs_from_type(ty, aggs);
            collect_aggregate_typedefs_from_expr(lhs, aggs);
            collect_aggregate_typedefs_from_expr(rhs, aggs);
        }
        HirExpr::Call {
            args, ty, target, ..
        } => {
            collect_aggregate_typedefs_from_type(ty, aggs);
            for (index, arg) in args.iter().enumerate() {
                let arg_ty = aggs.flow_type(arg);
                aggs.flow_argument(target, index, &arg_ty);
                collect_aggregate_typedefs_from_expr(arg, aggs);
            }
        }
        HirExpr::PtrOffset { base, .. } => collect_aggregate_typedefs_from_expr(base, aggs),
        HirExpr::Index {
            base,
            index,
            elem_ty,
        } => {
            collect_aggregate_typedefs_from_type(elem_ty, aggs);
            collect_aggregate_typedefs_from_expr(base, aggs);
            collect_aggregate_typedefs_from_expr(index, aggs);
        }
        HirExpr::AggregateCopy { src, size } => {
            aggs.copied.insert(*size);
            collect_aggregate_typedefs_from_expr(src, aggs);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ty,
        } => {
            for arm in [then_expr, else_expr] {
                let arm_ty = aggs.flow_type(arm);
                aggs.flow(&arm_ty, ty);
            }
            collect_aggregate_typedefs_from_type(ty, aggs);
            collect_aggregate_typedefs_from_expr(cond, aggs);
            collect_aggregate_typedefs_from_expr(then_expr, aggs);
            collect_aggregate_typedefs_from_expr(else_expr, aggs);
        }
        HirExpr::FieldAccess {
            base,
            field_name,
            offset,
            ty,
        } => {
            collect_aggregate_typedefs_from_type(ty, aggs);
            collect_field_access_into_aggregate(base, field_name, *offset, ty, aggs);
            collect_aggregate_typedefs_from_expr(base, aggs);
        }
    }
}

/// When `base[i].field` is recovered, attach `field` to the Index element
/// aggregate so the typedef has a real member (not only `bytes[N]`).
fn collect_field_access_into_aggregate(
    base: &HirExpr,
    field_name: &str,
    offset: u32,
    field_ty: &NirType,
    aggs: &mut AggregateShapes,
) {
    // The layout a read belongs to is the type of the object it is read from:
    // an element, or what a cast or a variable points to.
    let object = match base {
        HirExpr::Index { elem_ty, .. } => Some(elem_ty),
        HirExpr::Cast { ty, .. } => Some(ty),
        HirExpr::Var(name) => aggs.var_types.get(name),
        HirExpr::FieldAccess { ty, .. } => Some(ty),
        _ => None,
    };
    let aggregate = match object {
        Some(NirType::Ptr(inner)) => match inner.as_ref() {
            NirType::Aggregate { size, fields } => Some((*size, fields.clone())),
            _ => None,
        },
        Some(NirType::Aggregate { size, fields }) => Some((*size, fields.clone())),
        _ => None,
    };
    let Some((size, fields)) = aggregate else {
        return;
    };
    if fields.is_empty()
        && let HirExpr::Var(name) = base
    {
        keep_smaller_member(
            aggs.var_reads.entry(name.clone()).or_default(),
            offset,
            (field_name.to_string(), field_ty.clone()),
        );
    }
    let shape = aggs.add_type(size, &fields);
    shape.read.insert((offset, field_name.to_string()));
    if matches!(base, HirExpr::Index { .. }) || fields.is_empty() {
        // An element read adds the member to the layout. So does a read
        // through a reference that recovered no members of its own: the read
        // is all that says which layout it is. Two such reads of one offset
        // by different names keep the smaller one, whichever came first.
        keep_smaller_member(
            &mut shape.accessed,
            offset,
            (field_name.to_string(), field_ty.clone()),
        );
    }
}

/// Put `member` at `offset` unless a member that orders before it is there:
/// the choice between two members at one offset is a function of the members,
/// not of the order they were met in.
fn keep_smaller_member(members: &mut Members, offset: u32, member: (String, NirType)) {
    let rank = |member: &(String, NirType)| (member.0.clone(), format!("{:?}", member.1));
    match members.get(&offset) {
        Some(held) if rank(held) <= rank(&member) => {}
        _ => {
            members.insert(offset, member);
        }
    }
}

/// A reference that recovered no members is the layout its reads say it is.
///
/// Field-less references of one size are one shape, so what two of them are
/// read as at one offset (`p->count`, `q->flags`) could not both be declared:
/// one member won, by statement order, and the other was read but declared in
/// no type. A variable whose type recovered no members, and which the body
/// reads members through, takes exactly those members as its own; the usual
/// joining along value flow then decides, from the members, whether two such
/// variables are one layout, and where they are not they print as two types.
/// Types only: no expression, statement or effect changes.
fn give_fieldless_references_their_reads(hir: &mut HirFunction) {
    let mut aggs = AggregateShapes {
        return_type: Some(hir.return_type.clone()),
        ..AggregateShapes::default()
    };
    for binding in hir.params.iter().chain(hir.locals.iter()) {
        aggs.var_types
            .insert(binding.name.clone(), binding.ty.clone());
    }
    collect_aggregate_typedefs_from_stmts(&hir.body, &mut aggs);
    for initializer in hir
        .locals
        .iter()
        .filter_map(|local| local.initializer.as_ref())
    {
        collect_aggregate_typedefs_from_expr(initializer, &mut aggs);
    }
    for binding in hir.params.iter_mut().chain(hir.locals.iter_mut()) {
        let Some(reads) = aggs.var_reads.get(&binding.name) else {
            continue;
        };
        let aggregate = match &mut binding.ty {
            NirType::Ptr(inner) => inner.as_mut(),
            other => other,
        };
        if let NirType::Aggregate { fields, .. } = aggregate
            && fields.is_empty()
        {
            fields.extend(reads.iter().map(|(offset, (name, ty))| StructField {
                offset: *offset,
                ty: ty.clone(),
                name: name.clone(),
            }));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CTypeLayout {
    size: u32,
    align: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TargetCLayout {
    pointer_size: u32,
    scalar_64_align: u32,
    /// x87 80-bit `long double` as the target's C compiler lays it out, when
    /// the target has one: 16 bytes aligned to 16 on x86-64 SysV, 12 bytes
    /// aligned to 4 on i386.
    long_double: Option<CTypeLayout>,
}

impl TargetCLayout {
    fn for_pointer_size(pointer_size: u32) -> Self {
        let ptr = if pointer_size == 4 { 4 } else { 8 };
        // Keep 8-byte scalars at 8-byte alignment conservatively so 4-mod-8
        // placements on 32-bit targets get explicit packed protection across
        // both SysV i386 (align 4) and ARM32/Win32/LP64 (align 8).
        Self {
            pointer_size: ptr,
            scalar_64_align: 8,
            long_double: Some(if ptr == 4 {
                CTypeLayout { size: 12, align: 4 }
            } else {
                CTypeLayout {
                    size: 16,
                    align: 16,
                }
            }),
        }
    }

    fn from_options(options: &MlilPreviewOptions) -> Self {
        Self::for_pointer_size(options.pointer_size)
    }
}

struct ResolvedField {
    offset: u32,
    name: String,
    c_type: String,
    layout: CTypeLayout,
    is_byte_array: bool,
}

fn align_up(value: u32, align: u32) -> Option<u32> {
    if align <= 1 {
        return Some(value);
    }
    let rem = value % align;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(align - rem)
    }
}

fn c_member_type_and_layout(
    ty: &NirType,
    inferred_unknown_width: u32,
    abi: TargetCLayout,
    known_agg_layouts: &HashMap<(u32, u32), EmittedAggregate>,
) -> Option<(String, CTypeLayout, bool)> {
    match ty {
        NirType::Bool => Some(("bool".to_string(), CTypeLayout { size: 1, align: 1 }, false)),
        NirType::Int { bits, signed } => match (*bits, *signed) {
            (8, false) => Some((
                "uchar".to_string(),
                CTypeLayout { size: 1, align: 1 },
                false,
            )),
            (8, true) => Some(("char".to_string(), CTypeLayout { size: 1, align: 1 }, false)),
            (16, false) => Some((
                "ushort".to_string(),
                CTypeLayout { size: 2, align: 2 },
                false,
            )),
            (16, true) => Some((
                "short".to_string(),
                CTypeLayout { size: 2, align: 2 },
                false,
            )),
            (32, false) => Some(("uint".to_string(), CTypeLayout { size: 4, align: 4 }, false)),
            (32, true) => Some(("int".to_string(), CTypeLayout { size: 4, align: 4 }, false)),
            (64, false) => Some((
                "unsigned long long".to_string(),
                CTypeLayout {
                    size: 8,
                    align: abi.scalar_64_align,
                },
                false,
            )),
            (64, true) => Some((
                "long long".to_string(),
                CTypeLayout {
                    size: 8,
                    align: abi.scalar_64_align,
                },
                false,
            )),
            (128, false) if abi.pointer_size == 8 => Some((
                "unsigned __int128".to_string(),
                CTypeLayout {
                    size: 16,
                    align: 16,
                },
                false,
            )),
            (128, true) if abi.pointer_size == 8 => Some((
                "__int128".to_string(),
                CTypeLayout {
                    size: 16,
                    align: 16,
                },
                false,
            )),
            (bits, _) if bits > 0 && bits % 8 == 0 => Some((
                "unsigned char".to_string(),
                CTypeLayout {
                    size: bits / 8,
                    align: 1,
                },
                true,
            )),
            _ => None,
        },
        NirType::Float { bits } => match *bits {
            32 => Some((
                "float".to_string(),
                CTypeLayout { size: 4, align: 4 },
                false,
            )),
            64 => Some((
                "double".to_string(),
                CTypeLayout {
                    size: 8,
                    align: abi.scalar_64_align,
                },
                false,
            )),
            // An x87 80-bit value is the target's `long double`, so reading the
            // member as a scalar (`return s->value;`) compiles. Its size and
            // alignment vary by ABI; when the recovered extent cannot hold the
            // ABI's `long double`, keep the storage extent as bytes instead.
            80 if abi
                .long_double
                .is_some_and(|ld| inferred_unknown_width >= ld.size) =>
            {
                abi.long_double
                    .map(|ld| ("long double".to_string(), ld, false))
            }
            bits if bits > 0 && bits % 8 == 0 => Some((
                "unsigned char".to_string(),
                CTypeLayout {
                    size: bits / 8,
                    align: 1,
                },
                true,
            )),
            _ => None,
        },
        NirType::Ptr(_) => Some((
            print_type(ty),
            CTypeLayout {
                size: abi.pointer_size,
                align: abi.pointer_size,
            },
            false,
        )),
        NirType::Aggregate {
            size,
            fields: agg_fields,
        } if *size > 0 => {
            let variant = aggregate_variant_of(*size, agg_fields);
            let known = known_agg_layouts.get(&(*size, variant)).copied();
            let layout = known.map_or(
                CTypeLayout {
                    size: *size,
                    align: 1,
                },
                |emitted| emitted.layout,
            );
            let named = known.map_or_else(|| !agg_fields.is_empty(), |emitted| emitted.named);
            let name = if named {
                aggregate_variant_type_name(*size, variant)
            } else {
                aggregate_type_name(*size, false)
            };
            Some((name, layout, false))
        }
        NirType::Unknown => match inferred_unknown_width {
            1 => Some((
                "undefined1".to_string(),
                CTypeLayout { size: 1, align: 1 },
                false,
            )),
            2 => Some((
                "undefined2".to_string(),
                CTypeLayout { size: 2, align: 2 },
                false,
            )),
            4 => Some((
                "undefined4".to_string(),
                CTypeLayout { size: 4, align: 4 },
                false,
            )),
            8 => Some((
                "undefined8".to_string(),
                CTypeLayout {
                    size: 8,
                    align: abi.scalar_64_align,
                },
                false,
            )),
            // Widths the prelude has no integer for keep the `undefinedN`
            // spelling: a byte array would not convert to a scalar.
            n if n > 0 => Some((
                format!("undefined{n}"),
                CTypeLayout { size: n, align: 1 },
                false,
            )),
            _ => None,
        },
        _ => None,
    }
}

/// Whether a member of `field_ty` would make `struct s{size}` contain itself.
///
/// Aggregates are named by their byte size, so a field whose own type is an
/// aggregate of the same size is spelled with the name of the struct being
/// defined -- `struct s16 { struct s16 field_0; }`. That type has
/// no finite size and no compiler accepts it, which takes the whole
/// translation unit with it.
fn field_would_be_self_referential(size: u32, field_ty: &NirType) -> bool {
    matches!(field_ty, NirType::Aggregate { size: inner, .. } if *inner == size)
}

fn sanitize_member_name(raw: &str, offset: u32, used: &mut HashSet<String>) -> String {
    let base = if !raw.is_empty()
        && raw.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && raw
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
    {
        raw.to_string()
    } else {
        format!("field_{offset:x}")
    };
    let candidate = if used.contains(&base) {
        format!("{base}_{offset:x}")
    } else {
        base
    };
    let mut unique = candidate.clone();
    let mut suffix = 2u32;
    while used.contains(&unique) {
        unique = format!("{candidate}_{suffix}");
        suffix = suffix.saturating_add(1);
    }
    used.insert(unique.clone());
    unique
}

/// Names for the padding a view of an aggregate adds. Every view of an
/// overlap union is an anonymous struct, whose members share one scope, so the
/// views get different prefixes; a name a recovered field already holds is
/// never reused, and the recovered field keeps its own name.
struct PadNamer {
    taken: HashSet<String>,
    prefix: String,
}

impl PadNamer {
    fn new(taken: &HashSet<String>, prefix: impl Into<String>) -> Self {
        Self {
            taken: taken.clone(),
            prefix: prefix.into(),
        }
    }

    fn pad(&mut self, cursor: u32) -> String {
        unique_synthetic_name(&format!("{}{cursor}", self.prefix), &mut self.taken)
    }
}

fn unique_synthetic_name(base: &str, taken: &mut HashSet<String>) -> String {
    let mut name = base.to_string();
    let mut suffix = 2u32;
    while taken.contains(&name) {
        name = format!("{base}_{suffix}");
        suffix = suffix.saturating_add(1);
    }
    taken.insert(name.clone());
    name
}

fn format_member_decl(member: &ResolvedField, indent: &str) -> String {
    if member.is_byte_array {
        format!(
            "{indent}unsigned char {}[{}];\n",
            member.name, member.layout.size
        )
    } else {
        format!("{indent}{} {};\n", member.c_type, member.name)
    }
}

fn try_natural_struct_layout(
    members: &[&ResolvedField],
    total_size: u32,
    pad_to_total_size: bool,
    indent: &str,
    pads: &mut PadNamer,
) -> Option<(String, CTypeLayout)> {
    let mut body = String::new();
    let mut cursor = 0u32;
    let mut max_align = 1u32;
    for member in members {
        if member.offset < cursor {
            return None;
        }
        if member.offset > cursor {
            let gap = member.offset - cursor;
            let pad = pads.pad(cursor);
            body.push_str(&format!("{indent}unsigned char {pad}[{gap}];\n"));
            cursor = member.offset;
        }
        let placed = align_up(cursor, member.layout.align)?;
        if placed != member.offset {
            return None;
        }
        max_align = max_align.max(member.layout.align);
        body.push_str(&format_member_decl(member, indent));
        cursor = member.offset.checked_add(member.layout.size)?;
    }
    if pad_to_total_size && cursor < total_size {
        let pad = pads.pad(cursor);
        body.push_str(&format!(
            "{indent}unsigned char {pad}[{}];\n",
            total_size - cursor
        ));
        cursor = total_size;
    }
    let aligned_end = align_up(cursor, max_align)?;
    if pad_to_total_size {
        if aligned_end != total_size {
            return None;
        }
    } else if aligned_end > total_size || total_size % max_align != 0 {
        return None;
    }
    Some((
        body,
        CTypeLayout {
            size: aligned_end,
            align: max_align,
        },
    ))
}

fn render_packed_struct_body(
    members: &[&ResolvedField],
    pad_to_total_size: Option<u32>,
    indent: &str,
    pads: &mut PadNamer,
) -> String {
    let mut body = String::new();
    let mut cursor = 0u32;
    for member in members {
        if member.offset > cursor {
            let pad = pads.pad(cursor);
            body.push_str(&format!(
                "{indent}unsigned char {pad}[{}];\n",
                member.offset - cursor
            ));
            cursor = member.offset;
        }
        body.push_str(&format_member_decl(member, indent));
        cursor = cursor.max(member.offset.saturating_add(member.layout.size));
    }
    if let Some(total_size) = pad_to_total_size
        && cursor < total_size
    {
        let pad = pads.pad(cursor);
        body.push_str(&format!(
            "{indent}unsigned char {pad}[{}];\n",
            total_size - cursor
        ));
    }
    body
}

/// What a function's declarations say about an aggregate size once emitted:
/// its C layout, and whether it is `struct sN` (fields) or `undefinedN`.
#[derive(Debug, Clone, Copy)]
struct EmittedAggregate {
    layout: CTypeLayout,
    named: bool,
}

/// The layout of the size-only definition [`render_size_only_aggregate`]
/// emits (or the prelude supplies) for `size` bytes.
fn size_only_emitted(size: u32, abi: TargetCLayout) -> EmittedAggregate {
    let align = match size {
        1 | 2 | 4 => size,
        8 => abi.scalar_64_align,
        _ => 1,
    };
    EmittedAggregate {
        layout: CTypeLayout { size, align },
        named: false,
    }
}

/// Renders the definition of one aggregate size, preceded by the definitions
/// of every `undefinedN` its members name that nothing has defined yet.
/// `defined` holds the widths already defined in this output.
fn render_aggregate_typedef_with_layout(
    size: u32,
    fields: &BTreeMap<u32, (String, NirType)>,
    abi: TargetCLayout,
    known_agg_layouts: &HashMap<(u32, u32), EmittedAggregate>,
    defined: &mut HashSet<u32>,
) -> (String, EmittedAggregate) {
    render_aggregate_typedef_with_variant(size, 0, fields, abi, known_agg_layouts, defined)
}

fn render_aggregate_typedef_with_variant(
    size: u32,
    variant: u32,
    fields: &BTreeMap<u32, (String, NirType)>,
    abi: TargetCLayout,
    known_agg_layouts: &HashMap<(u32, u32), EmittedAggregate>,
    defined: &mut HashSet<u32>,
) -> (String, EmittedAggregate) {
    let mut defs = String::new();
    let (src, emitted) = render_aggregate_body_with_layout(
        size,
        variant,
        fields,
        abi,
        known_agg_layouts,
        defined,
        &mut defs,
    );
    defs.push_str(&src);
    (defs, emitted)
}

fn render_aggregate_body_with_layout(
    size: u32,
    variant: u32,
    fields: &BTreeMap<u32, (String, NirType)>,
    abi: TargetCLayout,
    known_agg_layouts: &HashMap<(u32, u32), EmittedAggregate>,
    defined: &mut HashSet<u32>,
    defs: &mut String,
) -> (String, EmittedAggregate) {
    let filtered: BTreeMap<u32, (String, NirType)> = fields
        .iter()
        .filter(|(_, (_, ty))| !field_would_be_self_referential(size, ty))
        .map(|(offset, member)| (*offset, member.clone()))
        .collect();
    let mut used_names = HashSet::new();
    let mut resolved = Vec::with_capacity(filtered.len());
    let mut omitted = Vec::new();
    let mut iter = filtered.iter().peekable();
    while let Some((&offset, (raw_name, ty))) = iter.next() {
        let next_offset = iter.peek().map(|&(&next_off, _)| next_off);
        let inferred_width = if offset < size {
            next_offset
                .unwrap_or(size)
                .min(size)
                .saturating_sub(offset)
                .max(1)
        } else {
            0
        };
        let fname = sanitize_member_name(raw_name, offset, &mut used_names);
        let Some((c_type, layout, is_byte_array)) =
            c_member_type_and_layout(ty, inferred_width, abi, known_agg_layouts)
        else {
            omitted.push((fname, offset));
            continue;
        };
        let fits = offset < size
            && offset
                .checked_add(layout.size)
                .is_some_and(|end| end <= size);
        if !fits {
            omitted.push((fname, offset));
            continue;
        }
        resolved.push(ResolvedField {
            offset,
            name: fname,
            c_type,
            layout,
            is_byte_array,
        });
    }

    // `undefinedN` members of a width the prelude has no integer for need a
    // definition of their own; each width is defined once per output.
    for field in &resolved {
        if let Some(width) = field
            .c_type
            .strip_prefix("undefined")
            .and_then(|w| w.parse::<u32>().ok())
            && defined.insert(width)
        {
            defs.push_str(&render_size_only_aggregate(width));
        }
    }

    let omitted_comment = if omitted.is_empty() {
        String::new()
    } else {
        let items = omitted
            .iter()
            .map(|(name, off)| format!("{name}@0x{off:x}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!("    /* omitted out-of-bounds members: {items} */\n")
    };

    if resolved.is_empty() {
        // Nothing but the size survived (an omitted member is out of bounds,
        // so it cannot name anything in the layout either).
        let src = if defined.insert(size) {
            render_size_only_aggregate(size)
        } else {
            String::new()
        };
        return (src, size_only_emitted(size, abi));
    }

    let refs: Vec<&ResolvedField> = resolved.iter().collect();
    let has_overlap = refs
        .windows(2)
        .any(|pair| pair[0].offset + pair[0].layout.size > pair[1].offset);

    if !has_overlap {
        let mut pads = PadNamer::new(&used_names, "_pad_");
        if let Some((members, layout)) =
            try_natural_struct_layout(&refs, size, true, "    ", &mut pads)
        {
            return (
                format!(
                    "{} {{\n{omitted_comment}{members}}};\n",
                    aggregate_variant_type_name(size, variant)
                ),
                EmittedAggregate {
                    layout,
                    named: true,
                },
            );
        }
        let mut pads = PadNamer::new(&used_names, "_pad_");
        let members = render_packed_struct_body(&refs, Some(size), "    ", &mut pads);
        return (
            format!(
                "struct __attribute__((packed)) {} {{\n{omitted_comment}{members}}};\n",
                aggregate_variant_type_name(size, variant).trim_start_matches("struct ")
            ),
            EmittedAggregate {
                layout: CTypeLayout { size, align: 1 },
                named: true,
            },
        );
    }

    // Partition overlapping members greedily into non-overlapping C struct views
    // inside a size-pinned anonymous union so sizeof/offsetof match every field.
    let mut layers: Vec<(u32, Vec<&ResolvedField>)> = Vec::new();
    for field in refs {
        let field_end = field.offset + field.layout.size;
        if let Some((layer_end, layer_fields)) = layers
            .iter_mut()
            .find(|(layer_end, _)| *layer_end <= field.offset)
        {
            *layer_end = field_end;
            layer_fields.push(field);
        } else {
            layers.push((field_end, vec![field]));
        }
    }

    let mut union_members = String::new();
    let mut union_align = 1u32;
    for (layer_index, (_, layer_fields)) in layers.into_iter().enumerate() {
        let prefix = format!("_pad_{layer_index}_");
        if let Some((body, layer_layout)) = try_natural_struct_layout(
            &layer_fields,
            size,
            false,
            "            ",
            &mut PadNamer::new(&used_names, prefix.clone()),
        ) {
            union_align = union_align.max(layer_layout.align);
            union_members.push_str("        struct {\n");
            union_members.push_str(&body);
            union_members.push_str("        };\n");
        } else {
            let body = render_packed_struct_body(
                &layer_fields,
                None,
                "            ",
                &mut PadNamer::new(&used_names, prefix),
            );
            union_members.push_str("        struct __attribute__((packed)) {\n");
            union_members.push_str(&body);
            union_members.push_str("        };\n");
        }
    }
    // The storage view only pins sizeof; a recovered `_storage` member keeps
    // its name (and its use sites), so the view takes another one.
    let storage = unique_synthetic_name("_storage", &mut used_names);
    union_members.push_str(&format!("        unsigned char {storage}[{size}];\n"));

    (
        format!(
            "{} {{\n{omitted_comment}    union {{\n{union_members}    }};\n}};\n",
            aggregate_variant_type_name(size, variant)
        ),
        EmittedAggregate {
            layout: CTypeLayout {
                size,
                align: union_align,
            },
            named: true,
        },
    )
}

#[cfg(test)]
fn render_aggregate_typedef(size: u32, fields: &BTreeMap<u32, (String, NirType)>) -> String {
    render_aggregate_typedef_with_layout(
        size,
        fields,
        TargetCLayout::for_pointer_size(8),
        &HashMap::new(),
        &mut HashSet::new(),
    )
    .0
}

/// The definition of `undefinedN`: `size` bytes of which nothing but the size
/// was recovered.
///
/// `undefined1`..`undefined8` are the prelude's unsigned integers of that
/// width, and a scalar of the right width is all a size-only aggregate says,
/// so they need no definition here. Sixteen bytes stay a scalar bit-vector too
/// (`unsigned __int128`), which keeps integer p-code operators on them
/// well-typed; the attributes keep the byte alignment and aliasing of opaque
/// memory. Any other size is a byte buffer wrapped in a struct, so that it can
/// still be assigned and copied as one value.
fn render_size_only_aggregate(size: u32) -> String {
    let name = aggregate_type_name(size, false);
    match size {
        1 | 2 | 4 | 8 => String::new(),
        16 => format!("typedef unsigned __int128 {name} __attribute__((aligned(1), may_alias));\n"),
        _ => format!(
            "typedef struct {name} {{ unsigned char bytes[{}]; }} {name};\n",
            size.max(1)
        ),
    }
}

/// `typedef struct sN undefinedN;` when a whole-object copy names a size the
/// function also recovered fields for.
///
/// A copy carries only its size, so it is spelled `*(undefinedN *)`. Here
/// that size is the same object as `struct sN`, as it always was when both
/// were one size-named type; the alias keeps them one type. The prelude
/// widths 1, 2, 4 and 8 already name integers and cannot be redefined.
fn render_copied_aggregate_alias(size: u32, layout: &AggregateLayout) -> String {
    if !layout.copied || layout.fields.is_empty() || matches!(size, 1 | 2 | 4 | 8) {
        return String::new();
    }
    format!(
        "typedef {} {};\n",
        aggregate_type_name(size, true),
        aggregate_type_name(size, false)
    )
}

/// The names in a function that denote file-scope storage, as presentation
/// decides them: a symbol name the function does not also bind as a param
/// or local, and a local spelled as a mapped address. Normalize needs the
/// same answer before presentation runs, so both read it here.
pub(crate) fn file_scope_storage_names<'a>(
    params: impl IntoIterator<Item = &'a str>,
    locals: impl IntoIterator<Item = &'a str>,
    options: &MlilPreviewOptions,
) -> HashSet<String> {
    let params: HashSet<&str> = params.into_iter().collect();
    let locals: Vec<&str> = locals.into_iter().collect();
    let mut names: HashSet<String> = options
        .global_names
        .values()
        .filter(|name| {
            is_c_identifier(name)
                && !params.contains(name.as_str())
                && !locals.contains(&name.as_str())
        })
        .cloned()
        .collect();
    names.extend(
        locals
            .iter()
            .filter(|name| !params.contains(*name) && is_address_named_global(name, options))
            .map(|name| name.to_string()),
    );
    names
}

/// A name spelled as an address (`tmp_1a004`, `DAT_1a004`) that the loader
/// mapped: the builder's name for a global the binary has no symbol for.
pub(crate) fn is_address_named_global(name: &str, options: &MlilPreviewOptions) -> bool {
    name.strip_prefix("tmp_")
        .or_else(|| name.strip_prefix("DAT_"))
        .and_then(|rest| u64::from_str_radix(rest, 16).ok())
        .is_some_and(|address| options.is_mapped_global(address))
}

/// Names spelled as an address (`tmp_1a004`, `DAT_1a004`) that the loader
/// mapped, added to the global set.
///
/// A stripped binary carries no symbol for most of its globals, so the
/// printer falls back to the address. Presentation still has to know these
/// name memory: without it, a store to one is deleted for having no reader.
fn collect_address_named_globals(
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

fn collect_assigned_names(stmts: &[HirStmt], consider: &mut impl FnMut(&str)) {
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
    printed_type: Option<String>,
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

/// The globals `hir` is printed with, as the printer declares them.
pub(crate) fn printed_globals(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    _names: &AggregateVariantScope,
) -> Vec<PrintedGlobal> {
    if has_unknown_arity_declaration(hir) {
        return Vec::new();
    }
    let mut addresses: HashMap<&str, Vec<u64>> = HashMap::new();
    for (address, name) in &options.global_names {
        addresses.entry(name.as_str()).or_default().push(*address);
    }
    // The declarations as the printer finally spells them: a field-less one
    // adopts the layout its function recovered for that size.
    let PreparedPrint {
        mut printable,
        mut decls,
        aggregate_typedefs,
        ..
    } = prepare_print(hir, options);
    adopt_function_aggregate_layouts(&mut printable, &mut decls, &aggregate_typedefs);
    decls
        .into_iter()
        .map(|(name, ty)| {
            let address = match addresses.get(name.as_str()).map(Vec::as_slice) {
                Some([only]) => Some(*only),
                // The loader also names a GOT slot or an import stub after
                // the symbol it serves. In C the name is the object, so the
                // one candidate that is a sized data definition is meant.
                Some(candidates) => {
                    let mut objects = candidates
                        .iter()
                        .filter(|address| options.global_sizes.contains_key(address));
                    match (objects.next(), objects.next()) {
                        (Some(object), None) => Some(*object),
                        _ => None,
                    }
                }
                None => name
                    .strip_prefix("tmp_")
                    .or_else(|| name.strip_prefix("DAT_"))
                    .and_then(|hex| u64::from_str_radix(hex, 16).ok()),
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
pub(super) fn referenced_global_decls(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
) -> BTreeMap<String, NirType> {
    collect_referenced_global_decls(hir, options)
}

fn collect_candidate_global_var_names<'a>(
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

/// The file-scope declarations `hir` prints with, and how it spells its
/// constant addresses: the globals it references, plus a `DAT_<hex>` for each
/// constant-address access the printer names
/// ([`super::globals::address_names`]).
pub(crate) fn printed_global_decls(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
) -> (BTreeMap<String, NirType>, super::globals::AddressSpelling) {
    let mut decls = collect_referenced_global_decls(hir, options);
    let names = super::globals::address_names(hir, options, &decls);
    for (name, ty) in names.values() {
        decls.entry(name.clone()).or_insert_with(|| ty.clone());
    }
    let spelling = super::globals::AddressSpelling {
        names,
        hex: super::globals::address_constants(hir, options),
    };
    (decls, spelling)
}

fn collect_referenced_global_decls(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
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
    decls
}

fn collect_global_decls_from_stmts(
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

fn collect_global_decls_from_lvalue(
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

fn collect_global_decls_from_expr(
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

fn infer_global_decl_expr_type(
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

fn global_decl_type_from_size(size: u64) -> Option<NirType> {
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
fn print_global_decl_type(ty: &NirType, options: &MlilPreviewOptions) -> String {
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

fn merge_global_decl_type(decls: &mut BTreeMap<String, NirType>, name: &str, ty: NirType) {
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

#[cfg(test)]
mod global_decl_tests {
    use super::*;
    use crate::midend::{CallingConvention, StructuringEngineKind};

    #[test]
    fn layered_keeps_a_write_to_an_address_named_global_declared_as_a_local() {
        // The builder declares an unnamed global among the locals -- it has no
        // symbol to name it by -- so filtering the global set against `locals`
        // (right for deciding what to *declare*, since a local shadows a
        // global) put the write back in reach of presentation's
        // dead-assignment pass: it reached NIR and vanished from the HIR
        // surface that ships. 0x2000 is inside this fixture's mapped section.
        let options = preview_options_with_global("unused");
        let int32 = NirType::Int {
            bits: 32,
            signed: true,
        };
        let hir = HirFunction {
            name: "f".to_string(),
            locals: vec![NirBinding {
                name: "tmp_2000".to_string(),
                ty: int32.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            }],
            body: vec![HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("tmp_2000".to_string()),
                rhs: HirExpr::Const(1, int32),
            }],
            ..HirFunction::default()
        };
        let layered = render_layered_pseudocode(&hir, &options);
        assert!(layered.nir.contains("tmp_2000 = 1;"), "{}", layered.nir);
        assert!(layered.hir.contains("tmp_2000 = 1;"), "{}", layered.hir);
        assert!(
            layered.nir.starts_with("int tmp_2000;\n"),
            "the mapped address must be declared at file scope:\n{}",
            layered.nir
        );
        assert!(
            !layered.nir.contains("    int tmp_2000;"),
            "the rescue binding must not shadow mapped RAM:\n{}",
            layered.nir
        );
    }

    #[test]
    fn an_address_named_parameter_is_not_declared_at_file_scope() {
        // A parameter is never file-scope storage, whatever it is called.
        // Declaring one as a global would leave the function carrying both a
        // file-scope object and a parameter of that name, since the render
        // step only strips shadowing *locals*.
        let options = preview_options_with_global("unused");
        let int32 = NirType::Int {
            bits: 32,
            signed: true,
        };
        let hir = HirFunction {
            name: "f".to_string(),
            params: vec![NirBinding {
                name: "tmp_2000".to_string(),
                ty: int32.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            body: vec![HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("tmp_2000".to_string()),
                rhs: HirExpr::Const(1, int32),
            }],
            ..HirFunction::default()
        };
        let layered = render_layered_pseudocode(&hir, &options);
        assert!(
            !layered.nir.starts_with("int tmp_2000;"),
            "a parameter must not gain a file-scope declaration:\n{}",
            layered.nir
        );
        assert!(layered.nir.contains("tmp_2000 = 1;"), "{}", layered.nir);
    }

    fn preview_options_with_global(name: &str) -> MlilPreviewOptions {
        let mut global_names = HashMap::new();
        global_names.insert(0x2000, name.to_string());
        MlilPreviewOptions {
            pe_x64_only: false,
            is_64bit: true,
            is_big_endian: false,
            pointer_size: 8,
            format: "ELF64".to_string(),
            image_base: 0,
            sections: vec![(0x1000, 0x3000)],
            region_linearize_structuring: false,
            force_linear_structuring: false,
            structuring_engine: StructuringEngineKind::GraphCollapseV1,
            conservative_irreducible_fallback: false,
            global_names,
            global_sizes: HashMap::new(),
            relocation_names: HashMap::new(),
            calling_convention: CallingConvention::AArch64,
            ..Default::default()
        }
    }

    #[test]
    fn render_hir_declares_referenced_loader_global() {
        let hir = HirFunction {
            name: "store_global".to_string(),
            int_param_offsets: Vec::new(),
            params: vec![NirBinding {
                name: "param_1".to_string(),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            return_type: NirType::Unknown,
            body: vec![HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("math_sink".to_string()),
                rhs: HirExpr::Var("param_1".to_string()),
            }],
            ..HirFunction::default()
        };
        let rendered =
            render_hir_function_with_global_decls(&hir, &preview_options_with_global("math_sink"));

        assert!(rendered.starts_with("uint math_sink;\n\n"), "{rendered}");
        assert!(rendered.contains("math_sink = param_1;"), "{rendered}");
    }

    /// `uint *slot = (uint *)(&current_user + 8);` names `current_user` as
    /// surely as a statement does, but only the body was scanned for
    /// declarations: the object went undeclared, and the verifier had no
    /// address for it.
    #[test]
    fn a_global_named_only_in_a_local_initializer_is_declared() {
        let mut options = preview_options_with_global("current_user");
        options.global_sizes.insert(0x2000, 40);
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let hir = HirFunction {
            name: "f".to_string(),
            locals: vec![NirBinding {
                name: "slot_8".to_string(),
                ty: NirType::Ptr(Box::new(u32_ty.clone())),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: Some(HirExpr::PtrOffset {
                    base: Box::new(HirExpr::AddressOfGlobal("current_user".to_string())),
                    offset: 8,
                }),
            }],
            body: vec![HirStmt::Return(
                Some(HirExpr::Load {
                    ptr: Box::new(HirExpr::Var("slot_8".to_string())),
                    ty: u32_ty,
                }),
                Default::default(),
            )],
            ..HirFunction::default()
        };
        let globals = printed_globals(
            &hir,
            &options,
            &AggregateVariantScope::enter(Default::default()),
        );
        assert!(
            globals
                .iter()
                .any(|global| global.name == "current_user" && global.address == Some(0x2000)),
            "{globals:?}"
        );
    }

    #[test]
    fn printed_global_type_name_is_the_declared_c_type() {
        let global = PrintedGlobal {
            name: "counter".to_string(),
            ty: NirType::Ptr(Box::new(NirType::Int {
                bits: 32,
                signed: false,
            })),
            address: Some(0x4010),
            printed_type: None,
        };
        assert_eq!(global.type_name(), print_type(&global.ty));
        assert!(
            global.type_name().contains("uint"),
            "{}",
            global.type_name()
        );
        assert!(global.type_name().contains('*'), "{}", global.type_name());
        let unknown = PrintedGlobal {
            ty: NirType::Unknown,
            ..global
        };
        assert_eq!(unknown.type_name(), "undefined");
    }

    #[test]
    fn recover_global_symbol_accesses_follows_constant_pointer_alias() {
        let mut hir = HirFunction {
            name: "store_global_alias".to_string(),
            int_param_offsets: Vec::new(),
            params: vec![NirBinding {
                name: "param_1".to_string(),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: vec![NirBinding {
                name: "uVar1".to_string(),
                ty: NirType::Ptr(Box::new(NirType::Int {
                    bits: 32,
                    signed: false,
                })),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::TempPreserved),
                initializer: None,
            }],
            return_type: NirType::Unknown,
            body: vec![
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("uVar1".to_string()),
                    rhs: HirExpr::Const(
                        0x2000,
                        NirType::Ptr(Box::new(NirType::Int {
                            bits: 32,
                            signed: false,
                        })),
                    ),
                },
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Deref {
                        ptr: Box::new(HirExpr::Var("uVar1".to_string())),
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    },
                    rhs: HirExpr::Var("param_1".to_string()),
                },
            ],
            ..HirFunction::default()
        };
        let options = preview_options_with_global("math_sink");

        crate::render::recover_global_symbol_accesses(&mut hir, &options);
        let rendered = render_hir_function_with_global_decls(&hir, &options);

        assert!(rendered.starts_with("uint math_sink;\n\n"), "{rendered}");
        assert!(rendered.contains("math_sink = param_1;"), "{rendered}");
        assert!(!rendered.contains("*uVar1 = param_1;"), "{rendered}");
    }

    /// A function whose `uVar1` may point at the global at 0x2000, or at
    /// `param_2`, depending on the path that reached each statement.
    fn global_alias_function(body: Vec<HirStmt>) -> HirFunction {
        let uint = NirType::Int {
            bits: 32,
            signed: false,
        };
        let binding = |name: &str, ty: NirType, origin| NirBinding {
            name: name.to_string(),
            ty,
            surface_type_name: None,
            origin: Some(origin),
            initializer: None,
        };
        HirFunction {
            name: "store_through_label".to_string(),
            int_param_offsets: Vec::new(),
            params: vec![
                binding("param_1", uint.clone(), NirBindingOrigin::ParamIndex(0)),
                binding(
                    "param_2",
                    NirType::Ptr(Box::new(uint.clone())),
                    NirBindingOrigin::ParamIndex(1),
                ),
            ],
            locals: vec![binding(
                "uVar1",
                NirType::Ptr(Box::new(uint)),
                NirBindingOrigin::TempPreserved,
            )],
            return_type: NirType::Unknown,
            body,
            ..HirFunction::default()
        }
    }

    fn assign_var(name: &str, rhs: HirExpr) -> HirStmt {
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var(name.to_string()),
            rhs,
        }
    }

    fn point_at_global() -> HirStmt {
        assign_var(
            "uVar1",
            HirExpr::Const(
                0x2000,
                NirType::Ptr(Box::new(NirType::Int {
                    bits: 32,
                    signed: false,
                })),
            ),
        )
    }

    fn store_through_alias() -> HirStmt {
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Deref {
                ptr: Box::new(HirExpr::Var("uVar1".to_string())),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
            },
            rhs: HirExpr::Var("param_1".to_string()),
        }
    }

    fn goto_if_param_1(label: &str) -> HirStmt {
        HirStmt::If {
            cond: HirExpr::Var("param_1".to_string()),
            then_body: vec![HirStmt::Goto(label.to_string())],
            else_body: Vec::new(),
            origin: Default::default(),
        }
    }

    fn render_after_global_recovery(mut hir: HirFunction) -> String {
        let options = preview_options_with_global("math_sink");
        crate::render::recover_global_symbol_accesses(&mut hir, &options);
        render_hir_function_with_global_decls(&hir, &options)
    }

    /// A goto reaches `L` while `uVar1` still holds `param_2`, so the store
    /// after `L` cannot be renamed to the global that only the fall-through
    /// path assigned.
    #[test]
    fn recover_global_symbol_accesses_forgets_aliases_at_a_label() {
        let rendered = render_after_global_recovery(global_alias_function(vec![
            assign_var("uVar1", HirExpr::Var("param_2".to_string())),
            goto_if_param_1("L"),
            point_at_global(),
            HirStmt::Label("L".to_string()),
            store_through_alias(),
        ]));

        assert!(rendered.contains("*uVar1 = param_1;"), "{rendered}");
        assert!(!rendered.contains("math_sink = param_1;"), "{rendered}");
    }

    /// The goto after the loop enters its body at `L` with `uVar1` holding
    /// `param_2`, and the back edge carries that value to the store at the top
    /// of the body, although the body never assigns `uVar1`.
    #[test]
    fn recover_global_symbol_accesses_forgets_aliases_in_a_loop_entered_by_goto() {
        let rendered = render_after_global_recovery(global_alias_function(vec![
            point_at_global(),
            HirStmt::While {
                cond: HirExpr::Var("param_1".to_string()),
                body: vec![
                    store_through_alias(),
                    HirStmt::Label("L".to_string()),
                    assign_var(
                        "param_1",
                        HirExpr::Binary {
                            op: fission_midend_core::HirBinaryOp::Sub,
                            lhs: Box::new(HirExpr::Var("param_1".to_string())),
                            rhs: Box::new(HirExpr::Const(1, NirType::Unknown)),
                            ty: NirType::Unknown,
                        },
                    ),
                ],
                origin: Default::default(),
            },
            assign_var("uVar1", HirExpr::Var("param_2".to_string())),
            HirStmt::Goto("L".to_string()),
        ]));

        assert!(rendered.contains("*uVar1 = param_1;"), "{rendered}");
        assert!(!rendered.contains("math_sink = param_1;"), "{rendered}");
    }

    /// Control: an alias made after the label holds on every path to the
    /// store, so the store still names the global.
    #[test]
    fn recover_global_symbol_accesses_keeps_aliases_assigned_after_a_label() {
        let rendered = render_after_global_recovery(global_alias_function(vec![
            assign_var("uVar1", HirExpr::Var("param_2".to_string())),
            goto_if_param_1("L"),
            HirStmt::Label("L".to_string()),
            point_at_global(),
            store_through_alias(),
        ]));

        assert!(rendered.contains("math_sink = param_1;"), "{rendered}");
        assert!(!rendered.contains("*uVar1 = param_1;"), "{rendered}");
    }

    /// Two globals share a name: a 45-byte one at 0x2000 and an 8-byte one at
    /// 0x2800, and the function stores 8 bytes to the second. Which size the
    /// name stands for used to follow `HashMap` iteration order, so the store
    /// printed as `shared = param_1;` on some runs and through a cast on
    /// others. Every `HashMap` gets fresh random keys, so rebuilding the
    /// options many times exposes an order dependence within one process.
    #[test]
    fn recover_global_symbol_accesses_picks_one_global_per_shared_name() {
        let renders = (0..64)
            .map(|_| {
                let mut options = preview_options_with_global("shared");
                options.global_names.insert(0x2800, "shared".to_string());
                options.global_sizes.insert(0x2000, 45);
                options.global_sizes.insert(0x2800, 8);
                let mut hir = HirFunction {
                    name: "store_shared".to_string(),
                    params: vec![NirBinding {
                        name: "param_1".to_string(),
                        ty: NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                        surface_type_name: None,
                        origin: None,
                        initializer: None,
                    }],
                    return_type: NirType::Unknown,
                    body: vec![HirStmt::Assign {
                        origin: Default::default(),
                        lhs: HirLValue::Deref {
                            ptr: Box::new(HirExpr::Const(
                                0x2800,
                                NirType::Ptr(Box::new(NirType::Int {
                                    bits: 64,
                                    signed: false,
                                })),
                            )),
                            ty: NirType::Int {
                                bits: 64,
                                signed: false,
                            },
                        },
                        rhs: HirExpr::Var("param_1".to_string()),
                    }],
                    ..HirFunction::default()
                };
                crate::render::recover_global_symbol_accesses(&mut hir, &options);
                render_hir_function_with_global_decls(&hir, &options)
            })
            .collect::<BTreeSet<_>>();

        assert_eq!(renders.len(), 1, "{renders:#?}");
        let rendered = renders.first().unwrap();
        assert!(rendered.contains("shared = param_1;"), "{rendered}");
    }

    #[test]
    fn recover_global_symbol_accesses_does_not_rewrite_advancing_pointer_value() {
        let mut hir = HirFunction {
            name: "loop_global_alias".to_string(),
            int_param_offsets: Vec::new(),
            params: vec![],
            locals: vec![NirBinding {
                name: "ptr".to_string(),
                ty: NirType::Ptr(Box::new(NirType::Int {
                    bits: 32,
                    signed: false,
                })),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            }],
            return_type: NirType::Unknown,
            body: vec![
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("ptr".to_string()),
                    rhs: HirExpr::Const(
                        0x2000,
                        NirType::Ptr(Box::new(NirType::Int {
                            bits: 32,
                            signed: false,
                        })),
                    ),
                },
                HirStmt::While {
                    origin: Default::default(),
                    cond: HirExpr::Binary {
                        op: fission_midend_core::HirBinaryOp::Lt,
                        lhs: Box::new(HirExpr::Var("ptr".to_string())),
                        rhs: Box::new(HirExpr::Const(0x3000, NirType::Unknown)),
                        ty: NirType::Bool,
                    },
                    body: vec![
                        HirStmt::Expr(
                            HirExpr::Call {
                                origin: None,
                                target: "process".to_string(),
                                args: vec![HirExpr::Var("ptr".to_string())],
                                ty: NirType::Unknown,
                            },
                            Default::default(),
                        ),
                        HirStmt::Assign {
                            origin: Default::default(),
                            lhs: HirLValue::Var("ptr".to_string()),
                            rhs: HirExpr::Binary {
                                op: fission_midend_core::HirBinaryOp::Add,
                                lhs: Box::new(HirExpr::Var("ptr".to_string())),
                                rhs: Box::new(HirExpr::Const(4, NirType::Unknown)),
                                ty: NirType::Unknown,
                            },
                        },
                    ],
                },
            ],
            ..HirFunction::default()
        };
        let options = preview_options_with_global("math_sink");

        crate::render::recover_global_symbol_accesses(&mut hir, &options);
        let rendered = render_hir_function_with_global_decls(&hir, &options);

        assert!(rendered.contains("process(ptr);"), "{rendered}");
        assert!(!rendered.contains("process(&math_sink);"), "{rendered}");
    }

    #[test]
    fn render_hir_skips_non_identifier_global_names() {
        let hir = HirFunction {
            name: "string_user".to_string(),
            int_param_offsets: Vec::new(),
            return_type: NirType::Unknown,
            body: vec![HirStmt::Expr(
                HirExpr::Var("\"hello\"".to_string()),
                Default::default(),
            )],
            ..HirFunction::default()
        };
        let rendered =
            render_hir_function_with_global_decls(&hir, &preview_options_with_global("\"hello\""));

        assert!(!rendered.starts_with("undefined \"hello\";"), "{rendered}");
    }

    #[test]
    fn render_hir_declares_referenced_aggregate_placeholder_types() {
        let hir = HirFunction {
            name: "aggregate_user".to_string(),
            int_param_offsets: Vec::new(),
            params: vec![NirBinding {
                name: "param_1".to_string(),
                ty: NirType::Ptr(Box::new(NirType::Aggregate {
                    size: 16,
                    fields: Vec::new(),
                })),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            return_type: NirType::Unknown,
            body: vec![HirStmt::Return(None, Default::default())],
            ..HirFunction::default()
        };
        let rendered =
            render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));

        assert!(
            rendered.starts_with(
                "typedef unsigned __int128 undefined16 __attribute__((aligned(1), may_alias));\n\n"
            ),
            "{rendered}"
        );
        assert!(rendered.contains("undefined16 * param_1"), "{rendered}");
    }

    /// A field recovered below the aggregate's base carries a wrapped `u32`
    /// offset. Sizing it must not overflow, whatever the typedef then holds.
    #[test]
    fn aggregate_typedef_with_a_wrapped_field_offset_does_not_overflow() {
        let mut fields = BTreeMap::new();
        fields.insert(
            0u32,
            (
                "a".to_string(),
                NirType::Int {
                    bits: 32,
                    signed: true,
                },
            ),
        );
        fields.insert(
            0xffff_fff8u32,
            (
                "below_base".to_string(),
                NirType::Int {
                    bits: 64,
                    signed: true,
                },
            ),
        );
        let typedef = render_aggregate_typedef(16, &fields);
        assert!(typedef.contains("int a;"), "{typedef}");
        assert!(typedef.contains("below_base@0xfffffff8"), "{typedef}");
        assert!(!typedef.contains("_pad_429"), "{typedef}");
    }

    #[test]
    fn render_hir_emits_named_fields_for_recovered_aggregate() {
        use crate::midend::StructField;
        let hir = HirFunction {
            name: "pair_user".to_string(),
            int_param_offsets: Vec::new(),
            params: vec![NirBinding {
                name: "param_1".to_string(),
                ty: NirType::Ptr(Box::new(NirType::Int {
                    bits: 32,
                    signed: false,
                })),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            return_type: NirType::Int {
                bits: 32,
                signed: true,
            },
            body: vec![HirStmt::Return(
                Some(HirExpr::FieldAccess {
                    base: Box::new(HirExpr::Index {
                        base: Box::new(HirExpr::Var("param_1".to_string())),
                        index: Box::new(HirExpr::Const(
                            0,
                            NirType::Int {
                                bits: 64,
                                signed: false,
                            },
                        )),
                        elem_ty: NirType::Aggregate {
                            size: 8,
                            fields: vec![StructField {
                                offset: 0,
                                name: "field_0".to_string(),
                                ty: NirType::Int {
                                    bits: 32,
                                    signed: false,
                                },
                            }],
                        },
                    }),
                    field_name: "field_0".to_string(),
                    offset: 0,
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                }),
                Default::default(),
            )],
            ..HirFunction::default()
        };
        let rendered =
            render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));
        assert!(
            rendered.contains("uint field_0;"),
            "typedef must declare field_0:\n{rendered}"
        );
        assert!(rendered.contains("field_0"), "{rendered}");
        assert!(
            !rendered.contains("unsigned char bytes[8]"),
            "named-field aggregates should not use bytes-only placeholder:\n{rendered}"
        );
    }

    fn aggregate_test_binding(name: &str, ty: NirType, origin: NirBindingOrigin) -> NirBinding {
        NirBinding {
            name: name.to_string(),
            ty,
            surface_type_name: None,
            origin: Some(origin),
            initializer: None,
        }
    }

    fn fielded_aggregate(size: u32) -> NirType {
        use crate::midend::StructField;
        NirType::Aggregate {
            size,
            fields: vec![StructField {
                offset: 8,
                name: "field_8".to_string(),
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
            }],
        }
    }

    fn fieldless_aggregate(size: u32) -> NirType {
        NirType::Aggregate {
            size,
            fields: Vec::new(),
        }
    }

    /// Two references to one 24-byte object, one of which recovered no
    /// fields, are one type in the declarations; they must be one spelling in
    /// the code too, or `q = p` assigns between two pointer types.
    #[test]
    fn fieldless_reference_takes_the_recovered_struct_of_its_size() {
        let hir = HirFunction {
            name: "same_object".to_string(),
            params: vec![aggregate_test_binding(
                "p",
                NirType::Ptr(Box::new(fielded_aggregate(24))),
                NirBindingOrigin::ParamIndex(0),
            )],
            locals: vec![aggregate_test_binding(
                "q",
                NirType::Ptr(Box::new(fieldless_aggregate(24))),
                NirBindingOrigin::StackOffset(-8),
            )],
            return_type: NirType::Unknown,
            body: vec![
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("q".to_string()),
                    rhs: HirExpr::Var("p".to_string()),
                },
                HirStmt::Return(None, Default::default()),
            ],
            ..HirFunction::default()
        };
        let rendered =
            render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));

        assert!(
            rendered.starts_with(concat!(
                "struct s24 {\n",
                "    unsigned char _pad_0[8];\n",
                "    unsigned long long field_8;\n",
                "    unsigned char _pad_16[8];\n",
                "};\n"
            )),
            "{rendered}"
        );
        assert!(rendered.contains("struct s24 * p"), "{rendered}");
        assert!(rendered.contains("struct s24 * q"), "{rendered}");
        assert!(!rendered.contains("undefined24"), "{rendered}");
        assert!(!rendered.contains("fission_agg"), "{rendered}");
    }

    fn member(offset: u32, name: &str, bits: u32) -> crate::midend::StructField {
        crate::midend::StructField {
            offset,
            name: name.to_string(),
            ty: uint_ty(bits),
        }
    }

    /// Two 16-byte layouts of one function that disagree about offset 0:
    /// a header (`len`, 32 bits) and a descriptor (`cap`, 64 bits).
    fn conflicting_layout_function(descriptor_first: bool) -> HirFunction {
        let header = NirType::Aggregate {
            size: 16,
            fields: vec![member(0, "len", 32), member(8, "tag", 64)],
        };
        let descriptor = NirType::Aggregate {
            size: 16,
            fields: vec![member(0, "cap", 64), member(8, "tag", 64)],
        };
        let mut params = vec![
            ("header", header.clone(), "len", 32),
            ("descriptor", descriptor.clone(), "cap", 64),
        ];
        if descriptor_first {
            params.reverse();
        }
        let read = |param: &str, field: &str, bits: u32| HirExpr::Cast {
            ty: uint_ty(32),
            expr: Box::new(HirExpr::FieldAccess {
                base: Box::new(HirExpr::Var(param.to_string())),
                field_name: field.to_string(),
                offset: 0,
                ty: uint_ty(bits),
            }),
        };
        HirFunction {
            name: "sum_two_layouts".to_string(),
            params: params
                .iter()
                .enumerate()
                .map(|(index, (name, ty, _, _))| {
                    aggregate_test_binding(
                        name,
                        NirType::Ptr(Box::new(ty.clone())),
                        NirBindingOrigin::ParamIndex(index),
                    )
                })
                .collect(),
            return_type: uint_ty(32),
            body: vec![HirStmt::Return(
                Some(HirExpr::Binary {
                    op: super::super::HirBinaryOp::Add,
                    lhs: Box::new(read("header", "len", 32)),
                    rhs: Box::new(read("descriptor", "cap", 64)),
                    ty: uint_ty(32),
                }),
                Default::default(),
            )],
            ..HirFunction::default()
        }
    }

    /// #1502: aggregates are named by byte size, so two layouts of one size in
    /// one function were merged into a single typedef that kept whichever
    /// member the first parameter had at an offset and dropped the other, and
    /// the body then referenced a member the typedef did not declare. Each
    /// layout keeps its own definition, whatever order the parameters come in.
    #[test]
    fn conflicting_same_size_layouts_in_one_function_keep_their_members() {
        let mut typedefs = Vec::new();
        for descriptor_first in [false, true] {
            let rendered = render_hir_function_with_global_decls(
                &conflicting_layout_function(descriptor_first),
                &preview_options_with_global("unused"),
            );
            assert!(
                rendered.contains("uint field_0") || rendered.contains("uint len;"),
                "the header layout declares its 32-bit `len`: {rendered}"
            );
            assert!(
                rendered.contains("unsigned long long cap;"),
                "the descriptor layout declares its 64-bit `cap`: {rendered}"
            );
            assert_eq!(rendered.matches("uint len;").count(), 1, "{rendered}");
            assert_eq!(rendered.matches("long long cap;").count(), 1, "{rendered}");
            assert!(
                rendered.contains("struct s16_variant_2"),
                "the second layout is a type of its own: {rendered}"
            );
            // Each parameter has the type whose typedef declares the member
            // its body reads.
            let define = |tag: &str| {
                let start = rendered
                    .find(&format!("{tag} {{"))
                    .unwrap_or_else(|| panic!("no definition of {tag}: {rendered}"));
                rendered[start..].split("};").next().unwrap().to_string()
            };
            let header_type = if define("struct s16").contains("len;") {
                "struct s16"
            } else {
                "struct s16_variant_2"
            };
            let descriptor_type = if header_type == "struct s16" {
                "struct s16_variant_2"
            } else {
                "struct s16"
            };
            assert!(
                define(descriptor_type).contains("unsigned long long cap;"),
                "{rendered}"
            );
            assert!(
                rendered.contains(&format!("{header_type} * header")),
                "{rendered}"
            );
            assert!(
                rendered.contains(&format!("{descriptor_type} * descriptor")),
                "{rendered}"
            );
            assert!(rendered.contains("header->len"), "{rendered}");
            assert!(rendered.contains("descriptor->cap"), "{rendered}");
            if let Some(result) =
                c11_diagnostics("conflicting_layouts", &format!("{C_PRELUDE}{rendered}\n"))
            {
                assert!(result.is_ok(), "{}\n{rendered}", result.unwrap_err());
            }
            let end = rendered.find("sum_two_layouts").unwrap();
            typedefs.push(rendered[..end].to_string());
        }
        // The definitions do not depend on the order the parameters arrive in.
        assert_eq!(typedefs[0].lines().next(), typedefs[1].lines().next());
        assert_eq!(
            typedefs[0].lines().collect::<BTreeSet<_>>(),
            typedefs[1].lines().collect::<BTreeSet<_>>()
        );
    }

    /// Two pointers to a 16-byte object each recovered no members; the body
    /// reads `count` through one and `flags` through the other, both at
    /// offset 0. `params_swapped` reverses the parameter order and
    /// `reads_swapped` the order of the two reads.
    fn fieldless_conflicting_reads_function(
        params_swapped: bool,
        reads_swapped: bool,
    ) -> HirFunction {
        let mut names = vec!["p", "q"];
        if params_swapped {
            names.reverse();
        }
        let read = |param: &str| {
            let field = if param == "p" { "count" } else { "flags" };
            HirExpr::Cast {
                ty: uint_ty(32),
                expr: Box::new(HirExpr::FieldAccess {
                    base: Box::new(HirExpr::Var(param.to_string())),
                    field_name: field.to_string(),
                    offset: 0,
                    ty: uint_ty(32),
                }),
            }
        };
        let (first, second) = if reads_swapped {
            ("q", "p")
        } else {
            ("p", "q")
        };
        HirFunction {
            name: "read_two_fieldless".to_string(),
            params: names
                .iter()
                .enumerate()
                .map(|(index, name)| {
                    aggregate_test_binding(
                        name,
                        NirType::Ptr(Box::new(fieldless_aggregate(16))),
                        NirBindingOrigin::ParamIndex(index),
                    )
                })
                .collect(),
            return_type: uint_ty(32),
            body: vec![HirStmt::Return(
                Some(HirExpr::Binary {
                    op: super::super::HirBinaryOp::Add,
                    lhs: Box::new(read(first)),
                    rhs: Box::new(read(second)),
                    ty: uint_ty(32),
                }),
                Default::default(),
            )],
            ..HirFunction::default()
        }
    }

    /// #1502 (remaining item 1): references that recovered no members shared
    /// one shape per size, and a member read through one took the offset for
    /// the whole shape: the first read in statement order won and the other
    /// member was read but never declared. Each reference is the layout its
    /// own reads say; both members are declared, and the output does not
    /// depend on the order of the parameters or of the reads.
    #[test]
    fn fieldless_references_reading_different_members_keep_them_in_any_order() {
        let mut shapes = BTreeSet::new();
        let mut undeclared = Vec::new();
        for params_swapped in [false, true] {
            for reads_swapped in [false, true] {
                let rendered = render_hir_function_with_global_decls(
                    &fieldless_conflicting_reads_function(params_swapped, reads_swapped),
                    &preview_options_with_global("unused"),
                );
                let define = |tag: &str| {
                    let start = rendered
                        .find(&format!("{tag} {{"))
                        .unwrap_or_else(|| panic!("no definition of {tag}: {rendered}"));
                    rendered[start..].split("};").next().unwrap().to_string()
                };
                // The type each parameter is declared with declares the member
                // its body reads.
                let mut placed = Vec::new();
                for (param, member) in [("p", "count"), ("q", "flags")] {
                    let tag = ["struct s16_variant_2", "struct s16"]
                        .into_iter()
                        .find(|tag| rendered.contains(&format!("{tag} * {param}")))
                        .unwrap_or_else(|| panic!("no declaration of {param}: {rendered}"));
                    if !define(tag).contains(&format!("uint {member};")) {
                        undeclared.push(format!(
                            "params_swapped={params_swapped} reads_swapped={reads_swapped}: \
                             {param}->{member} is read but {tag} does not declare it\n{rendered}"
                        ));
                    }
                    placed.push(format!("{param}: {tag}"));
                }
                assert!(!rendered.contains("undefined16"), "{rendered}");
                if let Some(result) =
                    c11_diagnostics("fieldless_reads", &format!("{C_PRELUDE}{rendered}\n"))
                {
                    if let Err(error) = result {
                        undeclared.push(format!(
                            "params_swapped={params_swapped} reads_swapped={reads_swapped}: \
                             {error}\n{rendered}"
                        ));
                    }
                }
                // Which parameter gets which type is a function of the
                // members, not of the order.
                let end = rendered.find("read_two_fieldless").unwrap();
                let mut lines: Vec<String> = rendered[..end].lines().map(str::to_string).collect();
                lines.sort();
                lines.extend(placed);
                shapes.insert(lines);
            }
        }
        assert!(undeclared.is_empty(), "{}", undeclared.join("\n"));
        assert_eq!(shapes.len(), 1, "{shapes:#?}");
    }

    /// Field-less references that read different offsets do not disagree:
    /// they stay one `struct s16` declaring both members, as before.
    #[test]
    fn fieldless_references_reading_different_offsets_stay_one_struct() {
        let mut hir = fieldless_conflicting_reads_function(false, false);
        // `q->flags` is read at offset 8 instead of 0.
        let HirStmt::Return(Some(HirExpr::Binary { rhs, .. }), _) = &mut hir.body[0] else {
            panic!("shape of the test function changed");
        };
        let HirExpr::Cast { expr, .. } = rhs.as_mut() else {
            panic!("shape of the test function changed");
        };
        let HirExpr::FieldAccess { offset, .. } = expr.as_mut() else {
            panic!("shape of the test function changed");
        };
        *offset = 8;
        let rendered =
            render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));
        assert!(!rendered.contains("_variant_"), "{rendered}");
        assert!(rendered.contains("uint count;"), "{rendered}");
        assert!(rendered.contains("uint flags;"), "{rendered}");
        assert!(rendered.contains("struct s16 * p"), "{rendered}");
        assert!(rendered.contains("struct s16 * q"), "{rendered}");
    }

    /// Layouts that never disagree stay one definition, spelled as before.
    #[test]
    fn compatible_same_size_layouts_still_merge_into_one_struct() {
        let a = NirType::Aggregate {
            size: 16,
            fields: vec![member(0, "len", 32)],
        };
        let b = NirType::Aggregate {
            size: 16,
            fields: vec![member(8, "tag", 64)],
        };
        let hir = HirFunction {
            name: "merge".to_string(),
            params: vec![
                aggregate_test_binding(
                    "a",
                    NirType::Ptr(Box::new(a)),
                    NirBindingOrigin::ParamIndex(0),
                ),
                aggregate_test_binding(
                    "b",
                    NirType::Ptr(Box::new(b)),
                    NirBindingOrigin::ParamIndex(1),
                ),
            ],
            return_type: NirType::Unknown,
            body: vec![HirStmt::Return(None, Default::default())],
            ..HirFunction::default()
        };
        let rendered =
            render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));
        assert!(!rendered.contains("_variant_"), "{rendered}");
        assert!(rendered.contains("uint len;"), "{rendered}");
        assert!(rendered.contains("unsigned long long tag;"), "{rendered}");
        assert_eq!(rendered.matches("struct s16 {").count(), 1, "{rendered}");
    }

    fn render_two_params(a: NirType, b: NirType) -> String {
        let hir = HirFunction {
            name: "two".to_string(),
            params: vec![
                aggregate_test_binding(
                    "a",
                    NirType::Ptr(Box::new(a)),
                    NirBindingOrigin::ParamIndex(0),
                ),
                aggregate_test_binding(
                    "b",
                    NirType::Ptr(Box::new(b)),
                    NirBindingOrigin::ParamIndex(1),
                ),
            ],
            return_type: NirType::Unknown,
            body: vec![HirStmt::Return(None, Default::default())],
            ..HirFunction::default()
        };
        render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"))
    }

    /// A member whose type was not recovered is the same member as one that
    /// was: it refines the layout instead of splitting it, in either order.
    #[test]
    fn untyped_member_agrees_with_a_typed_one() {
        let typed = NirType::Aggregate {
            size: 16,
            fields: vec![member(0, "field_0", 32)],
        };
        let untyped = NirType::Aggregate {
            size: 16,
            fields: vec![crate::midend::StructField {
                offset: 0,
                name: "field_0".to_string(),
                ty: NirType::Unknown,
            }],
        };
        for (a, b) in [
            (typed.clone(), untyped.clone()),
            (untyped.clone(), typed.clone()),
        ] {
            let rendered = render_two_params(a, b);
            assert!(!rendered.contains("_variant_"), "{rendered}");
            assert!(rendered.contains("uint field_0;"), "{rendered}");
        }
    }

    /// A member that would contain its own struct is never emitted, so it
    /// cannot make a layout conflict with another one.
    #[test]
    fn self_referential_member_does_not_split_a_layout() {
        let plain = NirType::Aggregate {
            size: 16,
            fields: vec![member(0, "field_0", 8)],
        };
        let selfish = NirType::Aggregate {
            size: 16,
            fields: vec![crate::midend::StructField {
                offset: 0,
                name: "field_0".to_string(),
                ty: fieldless_aggregate(16),
            }],
        };
        for (a, b) in [(plain.clone(), selfish.clone()), (selfish, plain)] {
            let rendered = render_two_params(a, b);
            assert!(!rendered.contains("_variant_"), "{rendered}");
            assert!(rendered.contains("uchar field_0;"), "{rendered}");
        }
    }

    fn agg(size: u32, fields: Vec<crate::midend::StructField>) -> NirType {
        NirType::Aggregate { size, fields }
    }

    fn field(offset: u32, name: &str, ty: NirType) -> crate::midend::StructField {
        crate::midend::StructField {
            offset,
            name: name.to_string(),
            ty,
        }
    }

    fn int_ty(bits: u32) -> NirType {
        NirType::Int { bits, signed: true }
    }

    /// `a` and `b` as parameters; the body reads `read_field` of `a`.
    fn render_reading(a: NirType, b: NirType, read_field: Option<(&str, u32)>) -> String {
        let hir = HirFunction {
            name: "two".to_string(),
            params: vec![
                aggregate_test_binding(
                    "a",
                    NirType::Ptr(Box::new(a)),
                    NirBindingOrigin::ParamIndex(0),
                ),
                aggregate_test_binding(
                    "b",
                    NirType::Ptr(Box::new(b)),
                    NirBindingOrigin::ParamIndex(1),
                ),
            ],
            return_type: NirType::Unknown,
            body: vec![match read_field {
                Some((name, offset)) => HirStmt::Expr(
                    HirExpr::FieldAccess {
                        base: Box::new(HirExpr::Var("a".to_string())),
                        field_name: name.to_string(),
                        offset,
                        ty: uint_ty(32),
                    },
                    Default::default(),
                ),
                None => HirStmt::Return(None, Default::default()),
            }],
            ..HirFunction::default()
        };
        render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"))
    }

    /// The text of the definition of `tag` (`struct s16`, ...).
    fn definition_of(rendered: &str, tag: &str) -> String {
        let start = rendered
            .find(&format!("{tag} {{"))
            .unwrap_or_else(|| panic!("no definition of {tag}: {rendered}"));
        rendered[start..].split("\n};").next().unwrap().to_string()
    }

    /// The type of the parameter `name` in the printed signature.
    fn param_type(rendered: &str, name: &str) -> String {
        let signature = rendered.lines().find(|l| l.contains(" two(")).unwrap();
        let before = signature.split(&format!(" * {name}")).next().unwrap();
        before.rsplit(['(', ',']).next().unwrap().trim().to_string()
    }

    /// The members a reference reads are the members its typedef declares:
    /// a different name at one offset is two layouts, in either order.
    #[test]
    fn self_referential_member_does_not_hide_a_differently_named_member() {
        // Base: `abc` is a 16-byte member of the 16-byte struct (never
        // emitted: it would contain itself); the other layout has `bar`.
        let selfish = agg(16, vec![field(0, "abc", fieldless_aggregate(16))]);
        let bar = agg(16, vec![field(0, "bar", uint_ty(8))]);
        for (a, b) in [
            (selfish.clone(), bar.clone()),
            (bar.clone(), selfish.clone()),
        ] {
            let rendered = render_reading(a.clone(), b.clone(), None);
            let bar_param = if a == bar { "a" } else { "b" };
            let ty = param_type(&rendered, bar_param);
            assert!(
                definition_of(&rendered, &ty).contains("uchar bar;"),
                "the parameter reading `bar` has a type declaring it: {rendered}"
            );
        }
    }

    /// The same name with a member that cannot be emitted still agrees; this
    /// only holds because of the self-referential rule (the sizes differ).
    #[test]
    fn self_referential_member_with_the_same_name_agrees() {
        let selfish = agg(16, vec![field(0, "head", fieldless_aggregate(16))]);
        let head = agg(16, vec![field(0, "head", uint_ty(8))]);
        for (a, b) in [(selfish.clone(), head.clone()), (head, selfish)] {
            let rendered = render_reading(a, b, None);
            assert!(!rendered.contains("_variant_"), "{rendered}");
            assert!(rendered.contains("uchar head;"), "{rendered}");
        }
    }

    /// What a read means in C depends on the declared type, so layouts that
    /// differ in signedness or in float vs integer are different layouts.
    #[test]
    fn same_sized_members_of_different_meaning_are_different_layouts() {
        let signed = agg(8, vec![field(0, "x", int_ty(32))]);
        let unsigned = agg(8, vec![field(0, "x", uint_ty(32))]);
        let float = agg(8, vec![field(0, "x", NirType::Float { bits: 32 })]);
        for (a, b, signed_member, other_member) in [
            (
                signed.clone(),
                unsigned.clone(),
                "    int x;",
                "    uint x;",
            ),
            (
                unsigned.clone(),
                signed.clone(),
                "    int x;",
                "    uint x;",
            ),
            (
                float.clone(),
                unsigned.clone(),
                "    float x;",
                "    uint x;",
            ),
            (unsigned, float, "    float x;", "    uint x;"),
        ] {
            let rendered = render_reading(a, b, None);
            assert!(rendered.contains("_variant_2"), "{rendered}");
            assert_eq!(rendered.matches(signed_member).count(), 1, "{rendered}");
            assert_eq!(rendered.matches(other_member).count(), 1, "{rendered}");
        }
    }

    /// A nested aggregate is part of the member's meaning: two outer layouts
    /// whose inner members differ are two layouts, each naming its own inner
    /// type, and the output compiles.
    #[test]
    fn nested_aggregates_that_differ_split_the_outer_layout() {
        let inner_x = agg(8, vec![field(0, "x", uint_ty(32))]);
        let inner_y = agg(8, vec![field(0, "y", uint_ty(32))]);
        let outer_x = agg(16, vec![field(0, "inner", inner_x)]);
        let outer_y = agg(16, vec![field(0, "inner", inner_y)]);
        for (a, b) in [
            (outer_x.clone(), outer_y.clone()),
            (outer_y.clone(), outer_x.clone()),
        ] {
            let rendered = render_reading(a, b, None);
            let first = definition_of(&rendered, "struct s16");
            let second = definition_of(&rendered, "struct s16_variant_2");
            assert!(first.contains("struct s8 inner;"), "{rendered}");
            assert!(second.contains("struct s8_variant_2 inner;"), "{rendered}");
            // Each outer layout reaches its own inner members.
            let (x_outer, y_outer) = if first.contains("struct s8 inner;") {
                ("struct s16", "struct s16_variant_2")
            } else {
                ("struct s16_variant_2", "struct s16")
            };
            let types_end = rendered
                .find("unsigned long long two(")
                .unwrap_or(rendered.len());
            let probe = format!(
                "{C_PRELUDE}{}\nuint read_both({x_outer} *a, {y_outer} *b) {{ return a->inner.x + b->inner.y; }}\n",
                &rendered[..types_end]
            );
            if let Some(result) = c11_diagnostics("nested_layouts", &probe) {
                assert!(result.is_ok(), "{}\n{probe}", result.unwrap_err());
            }
        }
    }

    /// A size-only member is what a store wider than its members leaves
    /// behind (a 16-byte zeroing over `uchar field_0` and what follows): it is
    /// not evidence of a member of that extent, so it agrees with a typed
    /// member of any extent, in either order, and the typed member is kept.
    #[test]
    fn size_only_member_is_not_evidence_of_an_extent() {
        let size_only = |bytes: u32| agg(32, vec![field(0, "field_0", fieldless_aggregate(bytes))]);
        let word = agg(32, vec![field(0, "field_0", uint_ty(32))]);
        for bytes in [4, 16] {
            for (a, b) in [
                (size_only(bytes), word.clone()),
                (word.clone(), size_only(bytes)),
            ] {
                let rendered = render_reading(a, b, None);
                assert!(!rendered.contains("_variant_"), "{rendered}");
                assert!(rendered.contains("uint field_0;"), "{rendered}");
                assert!(!rendered.contains("undefined16 field_0"), "{rendered}");
            }
        }
    }

    /// A placeholder name is the same member as a real one only while nothing
    /// reads it by the placeholder.
    #[test]
    fn placeholder_name_that_is_read_stays_declared() {
        let placeholder = agg(8, vec![field(0, "field_0", uint_ty(32))]);
        let named = agg(8, vec![field(0, "len", uint_ty(32))]);
        for (a, b) in [
            (placeholder.clone(), named.clone()),
            (named.clone(), placeholder.clone()),
        ] {
            let unread = render_reading(a.clone(), b.clone(), None);
            assert!(!unread.contains("_variant_"), "{unread}");
            assert!(unread.contains("uint len;"), "{unread}");
        }
        // Read by its placeholder name through the placeholder layout, the
        // member has to stay declared: two layouts.
        let read = render_reading(placeholder.clone(), named.clone(), Some(("field_0", 0)));
        assert!(read.contains("_variant_2"), "{read}");
        assert!(read.contains("uint field_0;"), "{read}");
        assert!(read.contains("uint len;"), "{read}");
        // Read by the real name through the placeholder layout, that name is
        // the member's: one layout declaring it.
        let renamed = render_reading(placeholder, named, Some(("len", 0)));
        assert!(!renamed.contains("_variant_"), "{renamed}");
        assert!(renamed.contains("uint len;"), "{renamed}");
        assert!(!renamed.contains("field_0"), "{renamed}");
    }

    /// The variables and globals reported beside the code spell the types the
    /// way the code does.
    #[test]
    fn reported_types_use_the_printed_variant_names() {
        let hir = conflicting_layout_function(false);
        let options = preview_options_with_global("unused");
        let code = render_hir_function_with_global_decls(&hir, &options);
        let variables = with_printed_aggregate_names(&hir, &options, |names| {
            crate::render::recovered_variables_with_instruction_addresses(
                &hir,
                &HashMap::default(),
                names,
            )
        });
        for variable in &variables {
            assert!(
                code.contains(&format!("{} {}", variable.type_name, variable.name)),
                "{} {} is not declared in\n{code}",
                variable.type_name,
                variable.name
            );
        }
        assert!(
            variables.iter().any(|v| v.type_name.contains("_variant_2")),
            "{variables:?}"
        );
    }

    /// `params` as parameters of `two`, `locals` as locals; the body is the
    /// statements.
    fn render_function(
        params: Vec<(&str, NirType)>,
        locals: Vec<(&str, NirType)>,
        body: Vec<HirStmt>,
    ) -> String {
        render_function_returning(NirType::Unknown, params, locals, body)
    }

    fn render_function_returning(
        return_type: NirType,
        params: Vec<(&str, NirType)>,
        locals: Vec<(&str, NirType)>,
        body: Vec<HirStmt>,
    ) -> String {
        let binding = |(name, ty): (&str, NirType), origin| {
            aggregate_test_binding(name, NirType::Ptr(Box::new(ty)), origin)
        };
        let hir = HirFunction {
            name: "two".to_string(),
            params: params
                .into_iter()
                .enumerate()
                .map(|(i, p)| binding(p, NirBindingOrigin::ParamIndex(i)))
                .collect(),
            locals: locals
                .into_iter()
                .enumerate()
                .map(|(i, l)| binding(l, NirBindingOrigin::StackOffset(-8 * (i as i64 + 1))))
                .collect(),
            return_type,
            body,
            ..HirFunction::default()
        };
        render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"))
    }

    fn assign(lhs: &str, rhs: &str) -> HirStmt {
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var(lhs.to_string()),
            rhs: HirExpr::Var(rhs.to_string()),
        }
    }

    /// Two layouts of one size that really disagree (`len`/`cap` at 0) and a
    /// third that only one of them declares `extra` for.
    fn len_layout() -> NirType {
        agg(
            32,
            vec![
                field(0, "len", uint_ty(32)),
                field(8, "tag", uint_ty(64)),
                field(16, "z", uint_ty(64)),
            ],
        )
    }

    fn cap_layout() -> NirType {
        agg(
            32,
            vec![
                field(0, "cap", uint_ty(64)),
                field(8, "tag", uint_ty(64)),
                field(16, "extra", uint_ty(64)),
            ],
        )
    }

    /// Declares `extra`, and sorts after `len_layout` so that it is not the
    /// layout a field-less reference would land on by default.
    fn late_extra_layout() -> NirType {
        agg(
            32,
            vec![
                field(0, "zzz", uint_ty(64)),
                field(8, "tag", uint_ty(64)),
                field(16, "extra", uint_ty(64)),
            ],
        )
    }

    /// The type of `name` in the printed declarations (parameter or local).
    fn declared_type(rendered: &str, name: &str) -> String {
        let needle = format!(" * {name}");
        let line = rendered
            .lines()
            .find(|l| l.contains(&needle))
            .unwrap_or_else(|| panic!("no declaration of {name}: {rendered}"));
        let before = line.split(&needle).next().unwrap();
        before
            .rsplit(['(', ',', ' '])
            .next()
            .map(|_| {
                let start = before.rfind("struct ").unwrap();
                before[start..].trim().to_string()
            })
            .unwrap()
    }

    /// References connected by value flow are one value, so one layout: a
    /// local assigned from a parameter has the parameter's type even when the
    /// layouts around them split.
    #[test]
    fn a_fieldless_local_takes_the_layout_of_the_value_it_flows_from() {
        let rendered = render_function(
            vec![("q", cap_layout()), ("r", len_layout())],
            vec![("p", fieldless_aggregate(32))],
            vec![assign("p", "r"), HirStmt::Return(None, Default::default())],
        );
        assert!(rendered.contains("_variant_2"), "{rendered}");
        assert_eq!(
            declared_type(&rendered, "p"),
            declared_type(&rendered, "r"),
            "{rendered}"
        );
        assert_ne!(
            declared_type(&rendered, "q"),
            declared_type(&rendered, "r"),
            "{rendered}"
        );
    }

    /// Two references that conflict as layouts but flow into one value (an
    /// assignment, in either direction) are one layout: the split would make C
    /// reject the assignment.
    #[test]
    fn layouts_joined_by_assignment_stay_one_layout() {
        for (lhs, rhs) in [("a", "b"), ("b", "a")] {
            let rendered = render_function(
                vec![("a", len_layout()), ("b", cap_layout())],
                vec![],
                vec![assign(lhs, rhs), HirStmt::Return(None, Default::default())],
            );
            assert!(!rendered.contains("_variant_"), "{rendered}");
            assert_eq!(
                declared_type(&rendered, "a"),
                declared_type(&rendered, "b"),
                "{rendered}"
            );
        }
    }

    /// A field-less reference's own member reads say which layout it is: the
    /// member has to be declared by the type it ends up with.
    #[test]
    fn a_fieldless_reference_reading_a_member_gets_a_layout_declaring_it() {
        let read_extra = HirStmt::Expr(
            HirExpr::FieldAccess {
                base: Box::new(HirExpr::Var("p".to_string())),
                field_name: "extra".to_string(),
                offset: 16,
                ty: uint_ty(64),
            },
            Default::default(),
        );
        for params in [
            vec![
                ("p", fieldless_aggregate(32)),
                ("q", len_layout()),
                ("r", late_extra_layout()),
            ],
            vec![
                ("r", late_extra_layout()),
                ("q", len_layout()),
                ("p", fieldless_aggregate(32)),
            ],
        ] {
            let rendered = render_function(params, vec![], vec![read_extra.clone()]);
            let ty = declared_type(&rendered, "p");
            assert!(
                definition_of(&rendered, &ty).contains("extra;"),
                "p's type {ty} must declare `extra`: {rendered}"
            );
        }
    }

    /// A store wider than the members it overlaps (a 16-byte zeroing) is not a
    /// layout of its own, so it agrees with the typed member at its offset and
    /// the typed member is kept: bytes `4..16` of a 16-byte store over a `uint`
    /// become padding. That is sound only while nothing is declared inside the
    /// extent, which the next test pins from the other side.
    #[test]
    fn wide_store_over_a_typed_member_is_one_layout_while_its_extent_is_clear() {
        let typed = agg(
            32,
            vec![
                field(0, "field_0", uint_ty(32)),
                field(16, "field_10", uint_ty(64)),
            ],
        );
        let stores = agg(
            32,
            vec![
                field(0, "field_0", fieldless_aggregate(16)),
                field(16, "field_10", fieldless_aggregate(16)),
            ],
        );
        for params in [
            vec![("a", typed.clone()), ("b", stores.clone())],
            vec![("b", stores.clone()), ("a", typed.clone())],
        ] {
            let rendered = render_function(params, vec![], vec![]);
            assert!(!rendered.contains("_variant_"), "{rendered}");
            assert_eq!(
                declared_type(&rendered, "a"),
                declared_type(&rendered, "b"),
                "{rendered}"
            );
            assert!(rendered.contains("uint field_0;"), "{rendered}");
            assert!(!rendered.contains("undefined16 field_0"), "{rendered}");
            // The extent the store covered is padding, not another member.
            assert!(rendered.contains("_pad_4[12]"), "{rendered}");
        }
    }

    /// A member of either layout inside a store's extent would overlap it or
    /// be typed away by it: unless value flow joins them, they are two layouts.
    /// With the flow (the go `rbx = local_58` shape) they are one value and
    /// stay one layout, so C accepts the assignment.
    #[test]
    fn wide_store_over_a_member_inside_its_extent_is_two_layouts_unless_assigned() {
        let typed = agg(
            48,
            vec![
                field(0, "field_0", uint_ty(8)),
                field(24, "field_18", uint_ty(64)),
            ],
        );
        let stores = agg(
            48,
            vec![
                field(0, "field_0", fieldless_aggregate(16)),
                field(16, "field_10", fieldless_aggregate(16)),
                field(32, "field_20", fieldless_aggregate(16)),
            ],
        );
        // `typed` declares offset 24, inside the store at 16..32.
        let split = render_function(
            vec![("local_58", typed.clone()), ("rbx", stores.clone())],
            vec![],
            vec![],
        );
        assert!(split.contains("_variant_"), "{split}");
        assert_ne!(
            declared_type(&split, "local_58"),
            declared_type(&split, "rbx"),
            "{split}"
        );
        let joined = render_function(
            vec![("local_58", typed), ("rbx", stores)],
            vec![],
            vec![assign("rbx", "local_58")],
        );
        assert!(!joined.contains("_variant_"), "{joined}");
        assert_eq!(
            declared_type(&joined, "local_58"),
            declared_type(&joined, "rbx"),
            "{joined}"
        );
        assert!(joined.contains("uchar field_0;"), "{joined}");
    }

    /// A pointer cast hands on the same value, so the layouts at its two ends
    /// are one layout: `((struct cap *)a)->extra` reads `a`.
    #[test]
    fn a_pointer_cast_does_not_split_the_layout_of_its_operand() {
        let read_through_cast = HirStmt::Expr(
            HirExpr::FieldAccess {
                base: Box::new(HirExpr::Cast {
                    ty: NirType::Ptr(Box::new(cap_layout())),
                    expr: Box::new(HirExpr::Var("a".to_string())),
                }),
                field_name: "extra".to_string(),
                offset: 16,
                ty: uint_ty(64),
            },
            Default::default(),
        );
        let rendered = render_function(vec![("a", len_layout())], vec![], vec![read_through_cast]);
        assert!(!rendered.contains("_variant_"), "{rendered}");
    }

    /// A value carried through a variable of another type (`i = (T)a;
    /// b = (U)i;`) is still one value: the layouts at its ends are one layout.
    #[test]
    fn a_carrier_variable_does_not_split_the_layouts_it_links() {
        let cast = |name: &str, ty: NirType| HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var(name.to_string()),
            rhs: HirExpr::Cast {
                ty,
                expr: Box::new(HirExpr::Var(
                    if name == "i" { "a" } else { "i" }.to_string(),
                )),
            },
        };
        let rendered = render_function(
            vec![("a", len_layout()), ("b", cap_layout())],
            vec![("i", uint_ty(64))],
            vec![
                cast("i", uint_ty(64)),
                cast("b", NirType::Ptr(Box::new(cap_layout()))),
            ],
        );
        assert!(!rendered.contains("_variant_"), "{rendered}");
    }

    fn read_member(base: &str, name: &str, offset: u32, ty: NirType) -> HirStmt {
        HirStmt::Expr(
            HirExpr::FieldAccess {
                base: Box::new(HirExpr::Var(base.to_string())),
                field_name: name.to_string(),
                offset,
                ty,
            },
            Default::default(),
        )
    }

    fn call_with(target: &str, arg: &str) -> HirStmt {
        HirStmt::Expr(
            HirExpr::Call {
                origin: None,
                target: target.into(),
                args: vec![HirExpr::Var(arg.to_string())],
                ty: uint_ty(32),
            },
            Default::default(),
        )
    }

    fn write_member(base: &str, name: &str, offset: u32, ty: NirType) -> HirStmt {
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::FieldAccess {
                base: Box::new(HirExpr::Var(base.to_string())),
                field_name: name.to_string(),
                offset,
                ty,
            },
            rhs: HirExpr::Var("x".to_string()),
        }
    }

    /// A size-only member stored by name is a bit copy of its extent: it must
    /// not take the type of a `double` member of the same extent, or the store
    /// would print as an integer-to-double conversion (all four orders).
    #[test]
    fn a_named_size_only_store_does_not_become_a_float_conversion() {
        let stores = agg(16, vec![field(0, "field_0", fieldless_aggregate(8))]);
        let double = agg(
            16,
            vec![
                field(0, "field_0", NirType::Float { bits: 64 }),
                field(8, "m", uint_ty(32)),
            ],
        );
        for with_flow in [false, true] {
            for swap in [false, true] {
                let mut params = vec![("a", stores.clone()), ("c", double.clone())];
                if swap {
                    params.reverse();
                }
                let mut body = vec![
                    write_member("a", "field_0", 0, fieldless_aggregate(8)),
                    read_member("c", "field_0", 0, NirType::Float { bits: 64 }),
                ];
                if with_flow {
                    body.push(assign("c", "a"));
                }
                let rendered = render_function(params, vec![], body);
                let a = declared_type(&rendered, "a");
                let c = declared_type(&rendered, "c");
                assert_ne!(a, c, "flow={with_flow} swap={swap}\n{rendered}");
                assert!(
                    !definition_of(&rendered, &a).contains("double"),
                    "flow={with_flow} swap={swap}\n{rendered}"
                );
            }
        }
    }

    /// Where a value flows between layouts that stayed split, the two sides
    /// are different struct pointer types: the assignment, the return and the
    /// select arm each spell the conversion as a pointer cast to the
    /// destination type.
    #[test]
    fn a_flow_between_split_layouts_is_cast_to_the_destination_type() {
        let reads = || {
            vec![
                read_member("a", "len", 0, uint_ty(32)),
                read_member("b", "cap", 0, uint_ty(64)),
            ]
        };
        let params = || vec![("a", len_layout()), ("b", cap_layout())];

        let mut body = reads();
        body.push(assign("b", "a"));
        let rendered = render_function(params(), vec![], body);
        let b = declared_type(&rendered, "b");
        assert_ne!(declared_type(&rendered, "a"), b, "{rendered}");
        assert!(rendered.contains(&format!("b = ({b} *)a;")), "{rendered}");

        let mut body = reads();
        body.push(HirStmt::Return(
            Some(HirExpr::Var("a".into())),
            Default::default(),
        ));
        let rendered =
            render_function_returning(NirType::Ptr(Box::new(cap_layout())), params(), vec![], body);
        let b = declared_type(&rendered, "b");
        assert!(
            rendered.contains(&format!("return ({b} *)a;")),
            "{rendered}"
        );

        let mut body = reads();
        body.push(assign_var(
            "b",
            HirExpr::Select {
                cond: Box::new(HirExpr::Var("x".into())),
                then_expr: Box::new(HirExpr::Var("b".into())),
                else_expr: Box::new(HirExpr::Var("a".into())),
                ty: NirType::Ptr(Box::new(cap_layout())),
            },
        ));
        let rendered = render_function(params(), vec![], body);
        let b = declared_type(&rendered, "b");
        assert!(rendered.contains(&format!("({b} *)a")), "{rendered}");
        assert!(!rendered.contains(&format!("({b} *)b")), "{rendered}");
    }

    /// The layouts are a function of the set of flows, not of the order the
    /// statements come in (a three-way chain, both statement orders).
    #[test]
    fn layouts_do_not_depend_on_statement_order() {
        let neutral = agg(
            32,
            vec![
                field(0, "field_0", uint_ty(16)),
                field(8, "tag", uint_ty(64)),
            ],
        );
        for swap_params in [false, true] {
            let mut seen = Vec::new();
            for swap_stmts in [false, true] {
                let mut params = vec![
                    ("a", len_layout()),
                    ("b", neutral.clone()),
                    ("c", cap_layout()),
                ];
                if swap_params {
                    params.reverse();
                }
                let mut flows = vec![assign("b", "a"), assign("c", "b")];
                if swap_stmts {
                    flows.reverse();
                }
                let mut body = vec![
                    read_member("a", "len", 0, uint_ty(32)),
                    read_member("c", "cap", 0, uint_ty(64)),
                ];
                body.extend(flows);
                let rendered = render_function(params, vec![], body);
                seen.push((
                    declared_type(&rendered, "a"),
                    declared_type(&rendered, "b"),
                    declared_type(&rendered, "c"),
                ));
            }
            assert_eq!(seen[0], seen[1], "swap_params={swap_params}");
        }
    }

    /// The typedefs and the signature: everything before the body.
    fn declarations(rendered: &str) -> &str {
        rendered.split("\n{\n").next().unwrap()
    }

    fn consume(arg: &str) -> HirStmt {
        HirStmt::Expr(
            HirExpr::Call {
                origin: None,
                target: "consume".into(),
                args: vec![HirExpr::Var(arg.to_string())],
                ty: uint_ty(32),
            },
            Default::default(),
        )
    }

    /// The edges built around a first node (the arguments of one callee, a
    /// class of variables linked through an integer carrier) are a set too:
    /// reversing the statements gives the same layouts.
    #[test]
    fn star_shaped_flows_do_not_depend_on_statement_order() {
        let neutral = agg(32, vec![field(8, "tag", uint_ty(64))]);
        let long = NirType::Int {
            bits: 64,
            signed: true,
        };
        let mut seen = Vec::new();
        for rev in [false, true] {
            let mut calls = vec![consume("a"), consume("b"), consume("c")];
            if rev {
                calls.reverse();
            }
            let mut body = vec![
                read_member("a", "len", 0, uint_ty(32)),
                read_member("c", "cap", 0, uint_ty(64)),
            ];
            body.extend(calls);
            let rendered = render_function(
                vec![
                    ("a", len_layout()),
                    ("b", neutral.clone()),
                    ("c", cap_layout()),
                ],
                vec![],
                body,
            );
            seen.push(("calls", rendered));
        }
        assert_eq!(declarations(&seen[0].1), declarations(&seen[1].1));

        let carry = |lhs: &str, rhs: &str, ty: NirType| HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var(lhs.to_string()),
            rhs: HirExpr::Cast {
                ty,
                expr: Box::new(HirExpr::Var(rhs.to_string())),
            },
        };
        let mut outs = Vec::new();
        for rev in [false, true] {
            let mut stmts = vec![
                carry("p", "a", long.clone()),
                carry("p", "c", long.clone()),
                carry("b", "p", NirType::Ptr(Box::new(neutral.clone()))),
            ];
            if rev {
                stmts.reverse();
            }
            let mut body = vec![
                read_member("a", "len", 0, uint_ty(32)),
                read_member("c", "cap", 0, uint_ty(64)),
            ];
            body.extend(stmts);
            let param = |name: &str, ty: NirType, i| {
                aggregate_test_binding(
                    name,
                    NirType::Ptr(Box::new(ty)),
                    NirBindingOrigin::ParamIndex(i),
                )
            };
            let hir = HirFunction {
                name: "two".to_string(),
                params: vec![
                    param("a", len_layout(), 0),
                    param("b", neutral.clone(), 1),
                    param("c", cap_layout(), 2),
                ],
                locals: vec![aggregate_test_binding(
                    "p",
                    long.clone(),
                    NirBindingOrigin::StackOffset(-8),
                )],
                return_type: NirType::Unknown,
                body,
                ..HirFunction::default()
            };
            outs.push(render_hir_function_with_global_decls(
                &hir,
                &preview_options_with_global("unused"),
            ));
        }
        assert_eq!(declarations(&outs[0]), declarations(&outs[1]));
    }

    /// Two split layouts also meet in a comparison, in a select whose own
    /// type names no layout, and in a call of the function to itself: each is
    /// cast to the type expected there (one cast, not a chain of them).
    #[test]
    fn split_layouts_meeting_anywhere_with_an_expected_type_are_cast() {
        let compare = HirStmt::Expr(
            HirExpr::Binary {
                op: fission_midend_core::HirBinaryOp::Eq,
                lhs: Box::new(HirExpr::Var("a".into())),
                rhs: Box::new(HirExpr::Var("c".into())),
                ty: NirType::Bool,
            },
            Default::default(),
        );
        let select = assign_var(
            "c",
            HirExpr::Select {
                cond: Box::new(HirExpr::Var("x".into())),
                then_expr: Box::new(HirExpr::Var("c".into())),
                else_expr: Box::new(HirExpr::Var("a".into())),
                ty: NirType::Unknown,
            },
        );
        let self_call = HirStmt::Expr(
            HirExpr::Call {
                origin: None,
                target: "two".into(),
                args: vec![HirExpr::Var("c".into()), HirExpr::Var("a".into())],
                ty: uint_ty(32),
            },
            Default::default(),
        );
        let rendered = render_function(
            vec![("a", len_layout()), ("c", cap_layout())],
            vec![],
            vec![
                read_member("a", "len", 0, uint_ty(32)),
                read_member("c", "cap", 0, uint_ty(64)),
                compare,
                select,
                self_call,
            ],
        );
        let (a, c) = (declared_type(&rendered, "a"), declared_type(&rendered, "c"));
        assert_ne!(a, c, "{rendered}");
        assert!(rendered.contains(&format!("a == ({a} *)c")), "{rendered}");
        assert!(rendered.contains(&format!("? c : ({c} *)a")), "{rendered}");
        assert!(
            rendered.contains(&format!("two(({a} *)c, ({c} *)a)")),
            "{rendered}"
        );
    }

    /// A cast already there is replaced, not wrapped.
    #[test]
    fn a_cast_to_a_third_layout_is_one_cast_to_the_destination() {
        let rendered = render_function(
            vec![
                ("a", len_layout()),
                ("c", cap_layout()),
                ("d", late_extra_layout()),
            ],
            vec![],
            vec![
                read_member("a", "len", 0, uint_ty(32)),
                read_member("c", "cap", 0, uint_ty(64)),
                read_member("d", "zzz", 0, uint_ty(64)),
                assign_var(
                    "c",
                    HirExpr::Cast {
                        ty: NirType::Ptr(Box::new(late_extra_layout())),
                        expr: Box::new(HirExpr::Var("a".into())),
                    },
                ),
            ],
        );
        let c = declared_type(&rendered, "c");
        assert!(rendered.contains(&format!("c = ({c} *)a;")), "{rendered}");
    }

    /// A size-only member the body writes by name is a member of that extent:
    /// it must not agree with a narrower typed member, or the 16-byte store
    /// would print as a 4-byte one (in either parameter order).
    #[test]
    fn a_size_only_member_written_by_name_keeps_its_extent() {
        let typed = agg(32, vec![field(0, "field_0", uint_ty(32))]);
        let stores = agg(32, vec![field(0, "field_0", fieldless_aggregate(16))]);
        let store = HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::FieldAccess {
                base: Box::new(HirExpr::Var("b".to_string())),
                field_name: "field_0".to_string(),
                offset: 0,
                ty: fieldless_aggregate(16),
            },
            rhs: HirExpr::Var("x".to_string()),
        };
        for params in [
            vec![("a", typed.clone()), ("b", stores.clone())],
            vec![("b", stores.clone()), ("a", typed.clone())],
        ] {
            let rendered = render_function(params, vec![], vec![store.clone()]);
            let b_type = declared_type(&rendered, "b");
            assert!(
                definition_of(&rendered, &b_type).contains("undefined16 field_0"),
                "b's {b_type} must keep the 16-byte member: {rendered}"
            );
        }
    }

    /// Two layouts that really disagree about members the body reads stay two
    /// layouts even when a call argument (`free(a); free(b)`) or a cast joins
    /// them: merging would leave one of the members undeclared.
    #[test]
    fn conflicting_layouts_joined_by_a_call_or_cast_stay_split() {
        let rendered = render_function(
            vec![("a", len_layout()), ("b", cap_layout())],
            vec![],
            vec![
                read_member("a", "len", 0, uint_ty(32)),
                read_member("b", "cap", 0, uint_ty(64)),
                call_with("free", "a"),
                call_with("free", "b"),
            ],
        );
        assert!(rendered.contains("_variant_"), "{rendered}");
        assert!(rendered.contains("uint len;"), "{rendered}");
        assert!(rendered.contains("cap;"), "{rendered}");

        let through_cast = HirStmt::Expr(
            HirExpr::FieldAccess {
                base: Box::new(HirExpr::Cast {
                    ty: NirType::Ptr(Box::new(cap_layout())),
                    expr: Box::new(HirExpr::Var("a".to_string())),
                }),
                field_name: "cap".to_string(),
                offset: 0,
                ty: uint_ty(64),
            },
            Default::default(),
        );
        let rendered = render_function(
            vec![("a", len_layout())],
            vec![],
            vec![read_member("a", "len", 0, uint_ty(32)), through_cast],
        );
        assert!(rendered.contains("uint len;"), "{rendered}");
        assert!(rendered.contains("cap;"), "{rendered}");
    }

    /// When a flow joins two layouts that name one offset differently, the
    /// member the body uses is the one declared, whichever layout was first.
    #[test]
    fn a_joined_layout_declares_the_member_the_body_uses() {
        for params in [
            vec![("a", len_layout()), ("b", cap_layout())],
            vec![("b", cap_layout()), ("a", len_layout())],
        ] {
            let rendered = render_function(
                params,
                vec![],
                vec![read_member("a", "len", 0, uint_ty(32)), assign("b", "a")],
            );
            assert!(!rendered.contains("_variant_"), "{rendered}");
            let ty = declared_type(&rendered, "a");
            assert!(
                definition_of(&rendered, &ty).contains("uint len;"),
                "{rendered}"
            );
        }
    }

    /// A placeholder read through a nested member (`a->inner.field_0`) is a
    /// read of the inner layout's placeholder.
    #[test]
    fn placeholder_read_through_a_nested_member_stays_declared() {
        let inner_placeholder = agg(8, vec![field(0, "field_0", uint_ty(32))]);
        let inner_named = agg(8, vec![field(0, "len", uint_ty(32))]);
        let outer = |inner: NirType| agg(16, vec![field(0, "inner", inner)]);
        let read = HirStmt::Expr(
            HirExpr::FieldAccess {
                base: Box::new(HirExpr::FieldAccess {
                    base: Box::new(HirExpr::Var("a".to_string())),
                    field_name: "inner".to_string(),
                    offset: 0,
                    ty: inner_placeholder.clone(),
                }),
                field_name: "field_0".to_string(),
                offset: 0,
                ty: uint_ty(32),
            },
            Default::default(),
        );
        let rendered = render_function(
            vec![("a", outer(inner_placeholder)), ("b", outer(inner_named))],
            vec![],
            vec![read],
        );
        assert!(rendered.contains("uint field_0;"), "{rendered}");
        assert!(rendered.contains("uint len;"), "{rendered}");
        assert!(rendered.contains("struct s8_variant_2"), "{rendered}");
    }

    /// A table installed by an enclosing print never applies to a print that
    /// has no conflict of its own.
    #[test]
    fn an_enclosing_variant_table_does_not_leak_into_another_print() {
        let layout = agg(8, vec![field(0, "len", uint_ty(32))]);
        let fields = match &layout {
            NirType::Aggregate { fields, .. } => fields.clone(),
            _ => unreachable!(),
        };
        let mut table = AggregateVariantTable::new();
        table.insert((8, aggregate_shape_key(&fields)), 1);
        let _outer = AggregateVariantScope::enter(table);
        let rendered = render_function(
            vec![("a", layout)],
            vec![],
            vec![HirStmt::Return(None, Default::default())],
        );
        assert!(!rendered.contains("_variant_"), "{rendered}");
        assert!(rendered.contains("struct s8 {"), "{rendered}");
    }

    /// A global typed by a layout that has a variant in its function prints,
    /// and reports, the variant's name.
    #[test]
    fn printed_global_type_name_is_the_printed_variant() {
        let mut options = preview_options_with_global("g_desc");
        options.global_sizes.insert(0x2000, 32);
        let hir = HirFunction {
            name: "two".to_string(),
            params: vec![aggregate_test_binding(
                "a",
                NirType::Ptr(Box::new(len_layout())),
                NirBindingOrigin::ParamIndex(0),
            )],
            return_type: NirType::Unknown,
            body: vec![HirStmt::Expr(
                HirExpr::Load {
                    ptr: Box::new(HirExpr::AddressOfGlobal("g_desc".to_string())),
                    ty: cap_layout(),
                },
                Default::default(),
            )],
            ..HirFunction::default()
        };
        let code = render_hir_function_with_global_decls(&hir, &options);
        let globals = with_printed_aggregate_names(&hir, &options, |names| {
            printed_globals(&hir, &options, names)
        });
        let global = globals
            .iter()
            .find(|g| g.name == "g_desc")
            .unwrap_or_else(|| panic!("no g_desc in {globals:?}\n{code}"));
        assert!(
            code.contains(&format!("{} g_desc;", global.type_name())),
            "{} g_desc is not declared in\n{code}",
            global.type_name()
        );
        // The field-less global joins the fullest layout, the plain name; the
        // layout the parameter took is the variant.
        assert_eq!(global.type_name(), "struct s32", "{code}");
        assert!(code.contains("struct s32_variant_2 * a"), "{code}");
    }

    /// A whole-object copy carries only its size. When that size is a struct
    /// the function recovered, the copy's spelling is made the same type.
    #[test]
    fn copy_of_a_recovered_struct_size_aliases_the_struct() {
        let hir = HirFunction {
            name: "copies".to_string(),
            params: vec![
                aggregate_test_binding(
                    "dst",
                    NirType::Ptr(Box::new(fielded_aggregate(24))),
                    NirBindingOrigin::ParamIndex(0),
                ),
                aggregate_test_binding(
                    "src",
                    NirType::Ptr(Box::new(fielded_aggregate(24))),
                    NirBindingOrigin::ParamIndex(1),
                ),
            ],
            return_type: NirType::Unknown,
            body: vec![
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Deref {
                        ptr: Box::new(HirExpr::Var("dst".to_string())),
                        ty: fieldless_aggregate(24),
                    },
                    rhs: HirExpr::AggregateCopy {
                        src: Box::new(HirExpr::Var("src".to_string())),
                        size: 24,
                    },
                },
                HirStmt::Return(None, Default::default()),
            ],
            ..HirFunction::default()
        };
        let rendered =
            render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));

        let definition = rendered.find("struct s24 {").expect("struct definition");
        let alias = rendered
            .find("typedef struct s24 undefined24;\n")
            .expect("copy alias");
        assert!(definition < alias, "{rendered}");
        assert!(rendered.contains("*(undefined24 *)(src)"), "{rendered}");
        assert!(
            !rendered.contains("unsigned char bytes[24]"),
            "the copy is the recovered struct, not a second byte buffer:\n{rendered}"
        );
    }

    /// Only the size is known: the declaration says so and nothing more.
    #[test]
    fn size_only_aggregates_are_declared_as_undefined_bytes() {
        let hir = HirFunction {
            name: "frame_user".to_string(),
            locals: vec![
                aggregate_test_binding(
                    "stack_frame",
                    fieldless_aggregate(232),
                    NirBindingOrigin::StackOffset(-232),
                ),
                aggregate_test_binding(
                    "word",
                    fieldless_aggregate(4),
                    NirBindingOrigin::StackOffset(-240),
                ),
            ],
            return_type: NirType::Unknown,
            body: vec![HirStmt::Return(None, Default::default())],
            ..HirFunction::default()
        };
        let rendered =
            render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));

        assert!(
            rendered.contains(
                "typedef struct undefined232 { unsigned char bytes[232]; } undefined232;\n"
            ),
            "{rendered}"
        );
        assert!(rendered.contains("undefined232 stack_frame;"), "{rendered}");
        // Four bytes is the prelude's `undefined4`: no second definition.
        assert!(
            !rendered.contains("typedef struct undefined4"),
            "{rendered}"
        );
        assert!(rendered.contains("undefined4 word;"), "{rendered}");
        assert!(!rendered.contains("struct s232"), "{rendered}");
    }

    #[test]
    fn nested_fieldless_aggregate_uses_the_recovered_layout_for_its_size() {
        let nested = NirType::Aggregate {
            size: 4,
            fields: Vec::new(),
        };
        let recovered = NirType::Aggregate {
            size: 4,
            fields: vec![StructField {
                offset: 0,
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                name: "value".into(),
            }],
        };
        let outer = NirType::Aggregate {
            size: 8,
            fields: vec![StructField {
                offset: 0,
                ty: nested,
                name: "inner".into(),
            }],
        };
        let hir = HirFunction {
            name: "nested_aggregate".into(),
            params: vec![aggregate_test_binding(
                "p",
                NirType::Ptr(Box::new(outer)),
                NirBindingOrigin::ParamIndex(0),
            )],
            locals: vec![aggregate_test_binding(
                "recovered",
                recovered,
                NirBindingOrigin::StackOffset(-4),
            )],
            return_type: NirType::Unknown,
            body: vec![HirStmt::Return(None, Default::default())],
            ..HirFunction::default()
        };

        let rendered =
            render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));
        assert!(
            rendered.contains("struct s4 {\n    uint value;\n};"),
            "{rendered}"
        );
        assert!(rendered.contains("struct s4 inner;"), "{rendered}");
        assert!(!rendered.contains("undefined4 inner;"), "{rendered}");
    }

    fn field_read_through_cast(param_ty: NirType) -> String {
        let hir = HirFunction {
            name: "reads_field".to_string(),
            params: vec![aggregate_test_binding(
                "p",
                param_ty,
                NirBindingOrigin::ParamIndex(0),
            )],
            return_type: NirType::Int {
                bits: 64,
                signed: false,
            },
            body: vec![HirStmt::Return(
                Some(HirExpr::FieldAccess {
                    base: Box::new(HirExpr::Cast {
                        ty: NirType::Ptr(Box::new(fielded_aggregate(24))),
                        expr: Box::new(HirExpr::Var("p".to_string())),
                    }),
                    field_name: "field_8".to_string(),
                    offset: 8,
                    ty: NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                }),
                Default::default(),
            )],
            ..HirFunction::default()
        };
        // The shipped surface: the HIR profile, which elides identity casts.
        render_hir_function_with_profile(
            &hir,
            &preview_options_with_global("unused"),
            PrintProfile::Hir,
        )
    }

    /// A field-less reference adopts the struct of its size, so the cast to
    /// that struct becomes redundant and is elided; the bare name it leaves
    /// needs no parentheses.
    #[test]
    fn elided_cast_to_the_declared_struct_leaves_a_bare_member_access() {
        let rendered = field_read_through_cast(NirType::Ptr(Box::new(fieldless_aggregate(24))));
        assert!(rendered.contains("struct s24 * p"), "{rendered}");
        assert!(rendered.contains("return p->field_8;"), "{rendered}");
        assert!(!rendered.contains("(p)->"), "{rendered}");
    }

    #[test]
    fn cast_from_a_scalar_pointer_to_a_struct_keeps_its_parentheses() {
        let rendered = field_read_through_cast(NirType::Ptr(Box::new(NirType::Int {
            bits: 32,
            signed: false,
        })));
        assert!(rendered.contains("uint * p"), "{rendered}");
        assert!(
            rendered.contains("((struct s24 *)p)->field_8"),
            "{rendered}"
        );
    }

    #[test]
    fn aggregate_type_names_say_what_was_recovered() {
        assert_eq!(aggregate_type_name(84, true), "struct s84");
        assert_eq!(aggregate_type_name(84, false), "undefined84");
        for name in ["struct s84", "s84", "undefined84", "struct  s8"] {
            assert!(is_aggregate_type_name(name), "{name}");
        }
        for name in [
            "s",
            "struct sx",
            "undefined",
            "Node",
            "size_t",
            "s16_variant_2",
        ] {
            assert!(!is_aggregate_type_name(name), "{name}");
        }
    }

    #[test]
    fn render_hir_declares_opaque_pcodeop_stub_for_aggregate_return() {
        let hir = HirFunction {
            name: "userop_aggregate".to_string(),
            int_param_offsets: Vec::new(),
            locals: vec![NirBinding {
                name: "xVar30".to_string(),
                ty: NirType::Aggregate {
                    size: 16,
                    fields: Vec::new(),
                },
                surface_type_name: None,
                origin: Some(NirBindingOrigin::TempPreserved),
                initializer: None,
            }],
            return_type: NirType::Unknown,
            body: vec![HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("xVar30".to_string()),
                rhs: HirExpr::Call {
                    origin: None,
                    target: "__pcodeop_294".to_string(),
                    args: Vec::new(),
                    ty: NirType::Aggregate {
                        size: 16,
                        fields: Vec::new(),
                    },
                },
            }],
            ..HirFunction::default()
        };
        let rendered =
            render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));

        assert!(
            rendered.starts_with(
                "typedef unsigned __int128 undefined16 __attribute__((aligned(1), may_alias));\n"
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains("extern undefined16 __pcodeop_294(void);"),
            "{rendered}"
        );
        assert!(rendered.contains("xVar30 = __pcodeop_294();"), "{rendered}");
    }

    #[test]
    fn global_symbol_recovery_handles_blocks_loops_and_switch_invalidation() {
        use crate::midend::HirSwitchCase;
        use crate::render::recover_global_symbol_accesses;

        let mut options = preview_options_with_global("g_val");
        options.global_sizes.insert(0x2000, 4);
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let ptr_u32 = NirType::Ptr(Box::new(u32_ty.clone()));
        let assign_global = |name: &str| HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var(name.into()),
            rhs: HirExpr::Const(0x2000, u64_ty.clone()),
        };
        let deref_store = |name: &str, val: i64| HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Deref {
                ptr: Box::new(HirExpr::Var(name.into())),
                ty: u32_ty.clone(),
            },
            rhs: HirExpr::Const(val, u32_ty.clone()),
        };
        let mut hir = HirFunction {
            name: "f".into(),
            params: vec![NirBinding {
                name: "cond".into(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: vec![
                NirBinding {
                    name: "p_block".into(),
                    ty: ptr_u32.clone(),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::Temp),
                    initializer: None,
                },
                NirBinding {
                    name: "p_loop".into(),
                    ty: ptr_u32.clone(),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::Temp),
                    initializer: None,
                },
                NirBinding {
                    name: "p_sw".into(),
                    ty: ptr_u32,
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::Temp),
                    initializer: None,
                },
            ],
            body: vec![
                // Block alias propagates out to subsequent deref.
                HirStmt::Block(vec![assign_global("p_block")]),
                deref_store("p_block", 1),
                // Pre-loop alias invalidated because loop body reassigns p_loop.
                assign_global("p_loop"),
                HirStmt::While {
                    origin: Default::default(),
                    cond: HirExpr::Var("cond".into()),
                    body: vec![
                        deref_store("p_loop", 2),
                        HirStmt::Assign {
                            origin: Default::default(),
                            lhs: HirLValue::Var("p_loop".into()),
                            rhs: HirExpr::Const(0x3000, u64_ty.clone()),
                        },
                    ],
                },
                deref_store("p_loop", 3),
                // Pre-switch alias invalidated when a case reassigns p_sw.
                assign_global("p_sw"),
                HirStmt::Switch {
                    origin: Default::default(),
                    expr: HirExpr::Var("cond".into()),
                    cases: vec![HirSwitchCase {
                        values: vec![0],
                        body: vec![
                            HirStmt::Assign {
                                origin: Default::default(),
                                lhs: HirLValue::Var("p_sw".into()),
                                rhs: HirExpr::Const(0x4000, u64_ty),
                            },
                            HirStmt::Break,
                        ],
                    }],
                    default: vec![],
                },
                deref_store("p_sw", 4),
            ],
            ..HirFunction::default()
        };
        recover_global_symbol_accesses(&mut hir, &options);
        assert!(matches!(
            &hir.body[1],
            HirStmt::Assign { lhs: HirLValue::Var(name), .. } if name == "g_val"
        ));
        if let HirStmt::While { body, .. } = &hir.body[3] {
            assert!(
                matches!(
                    &body[0],
                    HirStmt::Assign {
                        lhs: HirLValue::Deref { .. },
                        ..
                    }
                ),
                "loop body deref must not use invalidated alias: {:?}",
                body[0]
            );
        } else {
            panic!("expected While");
        }
        assert!(matches!(
            &hir.body[4],
            HirStmt::Assign {
                lhs: HirLValue::Deref { .. },
                ..
            }
        ));
        assert!(matches!(
            &hir.body[7],
            HirStmt::Assign {
                lhs: HirLValue::Deref { .. },
                ..
            }
        ));
    }

    #[test]
    fn aggregate_typedef_respects_natural_alignment_packing_and_tail_padding() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let void_ptr = NirType::Ptr(Box::new(NirType::Unknown));

        // Naturally aligned structs remain unpacked.
        let mut aligned = BTreeMap::new();
        aligned.insert(0, ("tag".to_string(), u8_ty.clone()));
        aligned.insert(4, ("val".to_string(), u32_ty.clone()));
        let (aligned_c, aligned_layout) = render_aggregate_typedef_with_layout(
            8,
            &aligned,
            TargetCLayout::for_pointer_size(8),
            &HashMap::new(),
            &mut HashSet::new(),
        );
        assert!(!aligned_c.contains("packed"), "{aligned_c}");
        assert!(aligned_c.contains("_pad_1[3]"), "{aligned_c}");
        assert_eq!(aligned_layout.layout, CTypeLayout { size: 8, align: 4 });

        let mut ptr_struct = BTreeMap::new();
        ptr_struct.insert(0, ("ptr".to_string(), void_ptr));
        ptr_struct.insert(8, ("len".to_string(), u32_ty.clone()));
        let (ptr_c, ptr_layout) = render_aggregate_typedef_with_layout(
            16,
            &ptr_struct,
            TargetCLayout::for_pointer_size(8),
            &HashMap::new(),
            &mut HashSet::new(),
        );
        assert!(!ptr_c.contains("packed"), "{ptr_c}");
        assert!(ptr_c.contains("_pad_12[4]"), "{ptr_c}");
        assert_eq!(ptr_layout.layout, CTypeLayout { size: 16, align: 8 });

        // Unaligned member (#1507 witness 1): packed so sizeof=5, offsetof(field_1)=1.
        let mut unaligned = BTreeMap::new();
        unaligned.insert(0, ("field_0".to_string(), u8_ty.clone()));
        unaligned.insert(1, ("field_1".to_string(), u32_ty.clone()));
        let (unaligned_c, unaligned_layout) = render_aggregate_typedef_with_layout(
            5,
            &unaligned,
            TargetCLayout::for_pointer_size(8),
            &HashMap::new(),
            &mut HashSet::new(),
        );
        assert!(
            unaligned_c.contains("struct __attribute__((packed)) s5"),
            "{unaligned_c}"
        );
        assert!(!unaligned_c.contains("_pad_"), "{unaligned_c}");
        assert_eq!(unaligned_layout.layout, CTypeLayout { size: 5, align: 1 });

        // Tail padding suppression: size=5 with uint@0, uchar@4 would be 8 if unpacked.
        let mut tail = BTreeMap::new();
        tail.insert(0, ("a".to_string(), u32_ty));
        tail.insert(4, ("b".to_string(), u8_ty));
        let (tail_c, tail_layout) = render_aggregate_typedef_with_layout(
            5,
            &tail,
            TargetCLayout::for_pointer_size(8),
            &HashMap::new(),
            &mut HashSet::new(),
        );
        assert!(tail_c.contains("__attribute__((packed))"), "{tail_c}");
        assert_eq!(tail_layout.layout, CTypeLayout { size: 5, align: 1 });
    }

    #[test]
    fn aggregate_typedef_models_overlapping_fields_with_union_views() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };

        // #1507 witness 2: uint@0 overlaps uint@2 inside size=8.
        let mut overlap = BTreeMap::new();
        overlap.insert(0, ("field_0".to_string(), u32_ty.clone()));
        overlap.insert(2, ("field_2".to_string(), u32_ty.clone()));
        let (overlap_c, overlap_layout) = render_aggregate_typedef_with_layout(
            8,
            &overlap,
            TargetCLayout::for_pointer_size(8),
            &HashMap::new(),
            &mut HashSet::new(),
        );
        assert!(overlap_c.contains("union {"), "{overlap_c}");
        assert!(
            overlap_c.contains("unsigned char _storage[8];"),
            "{overlap_c}"
        );
        assert!(
            overlap_c.contains("struct __attribute__((packed)) {"),
            "{overlap_c}"
        );
        assert_eq!(overlap_layout.layout, CTypeLayout { size: 8, align: 4 });

        // Odd-sized overlap (size=5): both views must stay packed so sizeof == 5.
        let mut odd_overlap = BTreeMap::new();
        odd_overlap.insert(0, ("a".to_string(), u32_ty.clone()));
        odd_overlap.insert(1, ("b".to_string(), u32_ty));
        let (odd_c, odd_layout) = render_aggregate_typedef_with_layout(
            5,
            &odd_overlap,
            TargetCLayout::for_pointer_size(8),
            &HashMap::new(),
            &mut HashSet::new(),
        );
        assert!(odd_c.contains("union {"), "{odd_c}");
        assert!(odd_c.contains("unsigned char _storage[5];"), "{odd_c}");
        assert_eq!(odd_layout.layout, CTypeLayout { size: 5, align: 1 });
    }

    #[test]
    fn aggregate_typedef_collects_nested_and_respects_pointer_width() {
        use crate::midend::StructField;
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let void_ptr = NirType::Ptr(Box::new(NirType::Unknown));

        let inner_packed = NirType::Aggregate {
            size: 5,
            fields: vec![
                StructField {
                    offset: 0,
                    name: "tag".into(),
                    ty: u8_ty.clone(),
                },
                StructField {
                    offset: 1,
                    name: "val".into(),
                    ty: u32_ty.clone(),
                },
            ],
        };
        let inner_aligned = NirType::Aggregate {
            size: 8,
            fields: vec![
                StructField {
                    offset: 0,
                    name: "lo".into(),
                    ty: u32_ty.clone(),
                },
                StructField {
                    offset: 4,
                    name: "hi".into(),
                    ty: u32_ty.clone(),
                },
            ],
        };
        let outer = NirType::Aggregate {
            size: 16,
            fields: vec![
                StructField {
                    offset: 1,
                    name: "nested_packed".into(),
                    ty: inner_packed,
                },
                StructField {
                    offset: 8,
                    name: "nested_aligned".into(),
                    ty: inner_aligned,
                },
            ],
        };

        let hir = HirFunction {
            name: "uses_nested".into(),
            params: vec![NirBinding {
                name: "p".into(),
                ty: NirType::Ptr(Box::new(outer)),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            return_type: NirType::Unknown,
            body: vec![HirStmt::Return(None, Default::default())],
            ..Default::default()
        };
        let rendered = render_hir_function_with_global_decls(&hir, &MlilPreviewOptions::default());
        let pos5 = rendered
            .find("struct __attribute__((packed)) s5")
            .expect("nested struct s5 emitted");
        let pos8 = rendered
            .find("struct s8 {")
            .expect("nested struct s8 emitted");
        let pos16 = rendered
            .find("struct s16 {")
            .expect("outer struct s16 emitted");
        assert!(pos5 < pos8 && pos8 < pos16, "{rendered}");
        assert!(rendered.contains("struct s5 nested_packed;"), "{rendered}");
        assert!(rendered.contains("struct s8 nested_aligned;"), "{rendered}");

        // 32-bit vs 64-bit pointer width changes layout & overlap detection.
        let mut ptr_and_int = BTreeMap::new();
        ptr_and_int.insert(0, ("ptr".to_string(), void_ptr));
        ptr_and_int.insert(4, ("count".to_string(), u32_ty));
        let (c_32, layout_32) = render_aggregate_typedef_with_layout(
            8,
            &ptr_and_int,
            TargetCLayout::for_pointer_size(4),
            &HashMap::new(),
            &mut HashSet::new(),
        );
        assert!(!c_32.contains("union {"), "{c_32}");
        assert!(!c_32.contains("packed"), "{c_32}");
        assert_eq!(layout_32.layout, CTypeLayout { size: 8, align: 4 });

        let (c_64, layout_64) = render_aggregate_typedef_with_layout(
            8,
            &ptr_and_int,
            TargetCLayout::for_pointer_size(8),
            &HashMap::new(),
            &mut HashSet::new(),
        );
        assert!(c_64.contains("union {"), "{c_64}");
        assert_eq!(layout_64.layout, CTypeLayout { size: 8, align: 8 });
    }

    /// The output names no internal sentinel: a transfer through a pointer
    /// prints as a call through it and declares nothing, a bare indirect
    /// jump says it jumps, and the unrecovered-argument marker prints as
    /// `UNRECOVERED_ARG`. The result is still valid C11.
    #[test]
    fn internal_sentinels_print_as_c_and_are_never_declared() {
        use fission_midend_core::labels::{
            INDIRECT_JUMP, OPAQUE_INDIRECT_CALL, UNRECOVERED_ARGUMENT,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let call = |target: &str, args: Vec<HirExpr>| HirExpr::Call {
            origin: None,
            target: target.to_string(),
            args,
            ty: NirType::Unknown,
        };
        let pointer = |name: &str| HirExpr::Var(name.to_string());
        let hir = HirFunction {
            name: "caller".to_string(),
            params: vec![
                NirBinding {
                    name: "fp".to_string(),
                    ty: u64_ty.clone(),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::ParamIndex(0)),
                    initializer: None,
                },
                NirBinding {
                    name: "target".to_string(),
                    ty: u64_ty.clone(),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::ParamIndex(1)),
                    initializer: None,
                },
            ],
            return_type: u64_ty.clone(),
            body: vec![
                HirStmt::Expr(
                    // No arguments: a call through a prototype-less pointer
                    // with arguments is a separate -Wdeprecated-non-prototype
                    // question, not this test's.
                    call(OPAQUE_INDIRECT_CALL, vec![pointer("fp")]),
                    Default::default(),
                ),
                HirStmt::Expr(
                    call(
                        "take",
                        vec![HirExpr::Call {
                            origin: None,
                            target: UNRECOVERED_ARGUMENT.to_string(),
                            args: Vec::new(),
                            ty: u64_ty.clone(),
                        }],
                    ),
                    Default::default(),
                ),
                HirStmt::If {
                    cond: pointer("fp"),
                    then_body: vec![HirStmt::Expr(
                        call(INDIRECT_JUMP, vec![pointer("target")]),
                        Default::default(),
                    )],
                    else_body: Vec::new(),
                    origin: Default::default(),
                },
                HirStmt::Return(
                    Some(call(INDIRECT_JUMP, vec![pointer("target")])),
                    Default::default(),
                ),
            ],
            ..HirFunction::default()
        };

        let rendered = render_hir_function_with_profile(
            &hir,
            &MlilPreviewOptions::default(),
            PrintProfile::Hir,
        );

        assert!(!rendered.contains("__fission_"), "{rendered}");
        assert!(
            rendered.contains("((unsigned long long (*)())(fp))();"),
            "{rendered}"
        );
        assert!(
            rendered.contains("((unsigned long long (*)())(target))(); /* indirect jump */"),
            "{rendered}"
        );
        assert!(
            rendered.contains("return ((unsigned long long (*)())(target))();"),
            "{rendered}"
        );
        assert!(rendered.contains("take(UNRECOVERED_ARG())"), "{rendered}");
        assert!(rendered.contains("UNRECOVERED_ARG(void);"), "{rendered}");
        if let Some(result) = c11_diagnostics("sentinels", &format!("{C_PRELUDE}{rendered}")) {
            result.unwrap_or_else(|err| panic!("{err}\n{rendered}"));
        }
    }

    /// Compile `source` as C11 with the compiler the oracle test above uses.
    /// `None` when no C compiler is installed.
    fn c11_diagnostics(tag: &str, source: &str) -> Option<Result<(), String>> {
        std::process::Command::new("cc")
            .arg("--version")
            .output()
            .ok()
            .filter(|out| out.status.success())?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "fission_agg_{tag}_{}_{stamp}.c",
            std::process::id()
        ));
        std::fs::write(&path, source).expect("write C probe");
        let out = std::process::Command::new("cc")
            .args(["-std=c11", "-fsyntax-only", "-Wall", "-Wextra", "-Werror"])
            .arg(&path)
            .output()
            .expect("invoke cc");
        let _ = std::fs::remove_file(&path);
        Some(if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        })
    }

    const C_PRELUDE: &str = "typedef unsigned char uchar;\ntypedef unsigned short ushort;\ntypedef unsigned int uint;\n";

    fn render_for_test(size: u32, fields: Vec<(u32, &str, NirType)>, abi: TargetCLayout) -> String {
        let map: BTreeMap<u32, (String, NirType)> = fields
            .into_iter()
            .map(|(offset, name, ty)| (offset, (name.to_string(), ty)))
            .collect();
        render_aggregate_typedef_with_layout(size, &map, abi, &HashMap::new(), &mut HashSet::new())
            .0
    }

    fn uint_ty(bits: u32) -> NirType {
        NirType::Int {
            bits,
            signed: false,
        }
    }

    #[test]
    fn overlap_union_views_do_not_redeclare_pad_members() {
        let abi = TargetCLayout::for_pointer_size(8);
        let cases = [
            // A uint at 2 and a uint at 4: both views start with a gap.
            render_for_test(8, vec![(2, "a", uint_ty(32)), (4, "b", uint_ty(32))], abi),
            // u64@0 + u32@4 + u16@6: the second and third views start with a gap.
            render_for_test(
                8,
                vec![
                    (0, "a", uint_ty(64)),
                    (4, "b", uint_ty(32)),
                    (6, "c", uint_ty(16)),
                ],
                abi,
            ),
        ];
        for typedef in &cases {
            let mut names: Vec<&str> = typedef
                .lines()
                .map(str::trim)
                .filter(|line| !line.starts_with('}'))
                .filter_map(|line| line.strip_suffix(';'))
                .filter_map(|decl| decl.rsplit(' ').next())
                .map(|name| name.split('[').next().unwrap_or(name))
                .collect();
            let total = names.len();
            names.sort_unstable();
            names.dedup();
            assert_eq!(names.len(), total, "duplicate member in:\n{typedef}");
            assert!(typedef.contains("_pad_1_0"), "{typedef}");
            if let Some(result) = c11_diagnostics(
                "pads",
                &format!("{C_PRELUDE}{typedef}\nint main(void) {{ return 0; }}\n"),
            ) {
                assert!(result.is_ok(), "{}\n{typedef}", result.unwrap_err());
            }
        }
    }

    #[test]
    fn x87_extended_field_is_a_long_double_when_the_abi_has_one() {
        let ext = NirType::Float { bits: 80 };
        let typedef = render_for_test(
            16,
            vec![(0, "value", ext.clone())],
            TargetCLayout::for_pointer_size(8),
        );
        assert!(typedef.contains("long double value;"), "{typedef}");
        assert!(!typedef.contains("unsigned char value["), "{typedef}");
        if let Some(result) = c11_diagnostics(
            "ldouble",
            &format!("{typedef}\nlong double get(struct s16 *s) {{ return s->value; }}\n"),
        ) {
            assert!(result.is_ok(), "{}\n{typedef}", result.unwrap_err());
        }
        // i386: `long double` is 12 bytes.
        let typedef32 = render_for_test(
            12,
            vec![(0, "value", ext.clone())],
            TargetCLayout::for_pointer_size(4),
        );
        assert!(typedef32.contains("long double value;"), "{typedef32}");
        // A recovered extent too small for the ABI's `long double` stays bytes.
        let tight = render_for_test(
            10,
            vec![(0, "value", ext)],
            TargetCLayout::for_pointer_size(8),
        );
        assert!(tight.contains("unsigned char value[10];"), "{tight}");
    }

    #[test]
    fn unknown_fields_of_any_width_keep_the_undefined_spelling() {
        let abi = TargetCLayout::for_pointer_size(8);
        for width in [3u32, 5, 6, 7, 12] {
            let typedef = render_for_test(width, vec![(0, "u", NirType::Unknown)], abi);
            assert!(
                typedef.contains(&format!("undefined{width} u;")),
                "{typedef}"
            );
            assert!(!typedef.contains("unsigned char u["), "{typedef}");
        }
    }

    /// Every `undefinedN` a member names has a definition in the output, and
    /// a width shared by several aggregates or by an aggregate of that size is
    /// defined once. Compiled with the CLI prelude's `undefined1..8`.
    #[test]
    fn undefined_members_of_odd_widths_are_defined_once_and_compile() {
        const PRELUDE: &str = "typedef unsigned char uchar;\ntypedef unsigned char undefined1;\ntypedef unsigned short undefined2;\ntypedef unsigned int undefined4;\ntypedef unsigned long long undefined8;\n";
        let abi = TargetCLayout::for_pointer_size(8);
        let unknown = |bytes: u32| -> BTreeMap<u32, (String, NirType)> {
            BTreeMap::from([
                (0, ("u".to_string(), NirType::Unknown)),
                (bytes, ("t".to_string(), uint_ty(8))),
            ])
        };
        let mut aggs = BTreeMap::new();
        // 3, 5, 6, 7 and >8 byte unknown members, each followed by a byte, so
        // the unknown member's width is its extent.
        for width in [3u32, 5, 6, 7, 12] {
            aggs.insert(
                width + 1,
                AggregateLayout {
                    fields: unknown(width),
                    copied: false,
                },
            );
        }
        // A size-only aggregate of a width a member also names.
        aggs.insert(
            12,
            AggregateLayout {
                fields: BTreeMap::new(),
                copied: false,
            },
        );
        let mut emitted = HashMap::new();
        let mut defined = HashSet::new();
        let mut out = String::new();
        for (size, layout) in &aggs {
            let (src, e) = render_aggregate_typedef_with_layout(
                *size,
                &layout.fields,
                abi,
                &emitted,
                &mut defined,
            );
            out.push_str(&src);
            emitted.insert((*size, 0), e);
        }
        for width in [3u32, 5, 6, 7, 12] {
            let def = format!("typedef struct undefined{width} {{");
            assert_eq!(out.matches(&def).count(), 1, "{out}");
            assert!(out.contains(&format!("undefined{width} u;")), "{out}");
        }
        if let Some(result) = c11_diagnostics(
            "undefined_widths",
            &format!("{PRELUDE}{out}\nint main(void) {{ return 0; }}\n"),
        ) {
            assert!(result.is_ok(), "{}\n{out}", result.unwrap_err());
        }
    }

    #[test]
    fn storage_named_member_is_only_renamed_on_a_real_collision() {
        let abi = TargetCLayout::for_pointer_size(8);
        // No overlap, so no `_storage` view exists and the member keeps its name.
        let plain = render_for_test(4, vec![(0, "_storage", uint_ty(32))], abi);
        assert!(plain.contains("uint _storage;"), "{plain}");
        assert!(!plain.contains("_storage_"), "{plain}");
        if let Some(result) = c11_diagnostics(
            "storage",
            &format!("{C_PRELUDE}{plain}\nuint get(struct s4 *s) {{ return s->_storage; }}\n"),
        ) {
            assert!(result.is_ok(), "{}\n{plain}", result.unwrap_err());
        }
        // With an overlap the recovered member still keeps its spelling; the
        // size-pinning view is the one that moves.
        let overlap = render_for_test(
            8,
            vec![(0, "_storage", uint_ty(32)), (2, "b", uint_ty(32))],
            abi,
        );
        assert!(overlap.contains("uint _storage;"), "{overlap}");
        assert!(
            overlap.contains("unsigned char _storage_2[8];"),
            "{overlap}"
        );
        if let Some(result) = c11_diagnostics(
            "storage2",
            &format!("{C_PRELUDE}{overlap}\nuint get(struct s8 *s) {{ return s->_storage; }}\n"),
        ) {
            assert!(result.is_ok(), "{}\n{overlap}", result.unwrap_err());
        }
    }

    #[test]
    fn emitted_aggregate_typedefs_pass_c11_compiler_sizeof_offsetof_and_stride_oracle() {
        let cc_ok = std::process::Command::new("cc")
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success());
        if !cc_ok {
            return;
        }

        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let void_ptr = NirType::Ptr(Box::new(NirType::Unknown));
        let host_ptr_bytes = u32::try_from(std::mem::size_of::<usize>()).unwrap();
        let host_abi = TargetCLayout::for_pointer_size(host_ptr_bytes);
        let mut known_layouts = HashMap::new();
        let mut defined = HashSet::new();

        // 1. Packed unaligned size=5 (#1507 witness 1)
        let mut f5 = BTreeMap::new();
        f5.insert(0, ("field_0".into(), u8_ty.clone()));
        f5.insert(1, ("field_1".into(), u32_ty.clone()));
        let (c_agg5, l5) =
            render_aggregate_typedef_with_layout(5, &f5, host_abi, &known_layouts, &mut defined);
        known_layouts.insert((5, 0), l5);

        // 2. Naturally aligned size=6
        let mut f6 = BTreeMap::new();
        f6.insert(0, ("a".into(), u8_ty.clone()));
        f6.insert(
            2,
            (
                "b".into(),
                NirType::Int {
                    bits: 16,
                    signed: false,
                },
            ),
        );
        f6.insert(5, ("c".into(), u8_ty.clone()));
        let (c_agg6, l6) =
            render_aggregate_typedef_with_layout(6, &f6, host_abi, &known_layouts, &mut defined);
        known_layouts.insert((6, 0), l6);

        // 3. Tail-padded size=9 (uint@0 + uchar@4 + size=9 -> packed)
        let mut f9 = BTreeMap::new();
        f9.insert(0, ("head".into(), u32_ty.clone()));
        f9.insert(4, ("flag".into(), u8_ty.clone()));
        let (c_agg9, l9) =
            render_aggregate_typedef_with_layout(9, &f9, host_abi, &known_layouts, &mut defined);
        known_layouts.insert((9, 0), l9);

        // 4. Overlapping size=8 (#1507 witness 2)
        let mut f8 = BTreeMap::new();
        f8.insert(0, ("field_0".into(), u32_ty.clone()));
        f8.insert(2, ("field_2".into(), u32_ty.clone()));
        let (c_agg8, l8) =
            render_aggregate_typedef_with_layout(8, &f8, host_abi, &known_layouts, &mut defined);
        known_layouts.insert((8, 0), l8);

        // 5. Odd-sized overlap size=7
        let mut f7 = BTreeMap::new();
        f7.insert(0, ("a".into(), u32_ty.clone()));
        f7.insert(1, ("b".into(), u32_ty.clone()));
        let (c_agg7, l7) =
            render_aggregate_typedef_with_layout(7, &f7, host_abi, &known_layouts, &mut defined);
        known_layouts.insert((7, 0), l7);

        // 6. Nested aggregate size=16 containing packed struct s5@1 + overlapping struct s8@8
        let mut f16 = BTreeMap::new();
        f16.insert(
            1,
            (
                "nested_5".into(),
                NirType::Aggregate {
                    size: 5,
                    fields: vec![
                        StructField {
                            offset: 0,
                            name: "field_0".into(),
                            ty: u8_ty.clone(),
                        },
                        StructField {
                            offset: 1,
                            name: "field_1".into(),
                            ty: u32_ty.clone(),
                        },
                    ],
                },
            ),
        );
        f16.insert(
            8,
            (
                "nested_8".into(),
                NirType::Aggregate {
                    size: 8,
                    fields: vec![
                        StructField {
                            offset: 0,
                            name: "field_0".into(),
                            ty: u32_ty.clone(),
                        },
                        StructField {
                            offset: 2,
                            name: "field_2".into(),
                            ty: u32_ty.clone(),
                        },
                    ],
                },
            ),
        );
        let (c_agg16, l16) =
            render_aggregate_typedef_with_layout(16, &f16, host_abi, &known_layouts, &mut defined);
        known_layouts.insert((16, 0), l16);

        // 7. Pointer-width layout matching host C ABI (size distinct from 5, 6, 7, 8, 9, 16)
        let ptr_agg_size = host_ptr_bytes + 16;
        let mut f_ptr = BTreeMap::new();
        f_ptr.insert(0, ("ptr".into(), void_ptr));
        f_ptr.insert(host_ptr_bytes, ("tag".into(), u32_ty));
        let (c_agg_ptr, _) = render_aggregate_typedef_with_layout(
            ptr_agg_size,
            &f_ptr,
            host_abi,
            &known_layouts,
            &mut defined,
        );

        let c_source = format!(
            "\
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef unsigned char uchar;
typedef unsigned short ushort;
typedef unsigned int uint;
{c_agg5}
{c_agg6}
{c_agg9}
{c_agg8}
{c_agg7}
{c_agg16}
{c_agg_ptr}
_Static_assert(sizeof(struct s5) == 5, \"agg5 size\");
_Static_assert(offsetof(struct s5, field_0) == 0, \"agg5 f0\");
_Static_assert(offsetof(struct s5, field_1) == 1, \"agg5 f1\");
_Static_assert(sizeof(struct s6) == 6, \"agg6 size\");
_Static_assert(offsetof(struct s6, b) == 2, \"agg6 b\");
_Static_assert(offsetof(struct s6, c) == 5, \"agg6 c\");
_Static_assert(sizeof(struct s9) == 9, \"agg9 size\");
_Static_assert(offsetof(struct s9, head) == 0, \"agg9 head\");
_Static_assert(offsetof(struct s9, flag) == 4, \"agg9 flag\");
_Static_assert(sizeof(struct s8) == 8, \"agg8 size\");
_Static_assert(offsetof(struct s8, field_0) == 0, \"agg8 f0\");
_Static_assert(offsetof(struct s8, field_2) == 2, \"agg8 f2\");
_Static_assert(sizeof(struct s7) == 7, \"agg7 size\");
_Static_assert(offsetof(struct s7, a) == 0, \"agg7 a\");
_Static_assert(offsetof(struct s7, b) == 1, \"agg7 b\");
_Static_assert(sizeof(struct s16) == 16, \"agg16 size\");
_Static_assert(offsetof(struct s16, nested_5) == 1, \"agg16 n5\");
_Static_assert(offsetof(struct s16, nested_8) == 8, \"agg16 n8\");
_Static_assert(sizeof(struct s{ptr_agg_size}) == {ptr_agg_size}, \"ptr size\");
_Static_assert(offsetof(struct s{ptr_agg_size}, tag) == {host_ptr_bytes}, \"ptr tag\");

int main(void) {{
    /* Array stride & sentinel-byte check on packed struct s5 */
    unsigned char buf[16];
    memset(buf, 0xAA, sizeof(buf));
    struct s5 arr[2];
    arr[0].field_0 = 0x11;
    arr[0].field_1 = 0x22334455u;
    arr[1].field_0 = 0x66;
    arr[1].field_1 = 0x778899AAu;
    memcpy(buf + 1, arr, sizeof(arr));
    if (buf[0] != 0xAA || buf[1 + sizeof(arr)] != 0xAA) return 1;
    if (buf[1] != 0x11 || buf[6] != 0x66) return 2;

    /* Overlapping view byte-level coherence in struct s8 */
    struct s8 ov;
    memset(&ov, 0, sizeof(ov));
    ov.field_0 = 0x44332211u;
    ov.field_2 = 0x88776655u;
    unsigned char raw[8];
    memcpy(raw, &ov, sizeof(raw));
    if (raw[0] != 0x11 || raw[1] != 0x22 || raw[2] != 0x55 || raw[3] != 0x66 || raw[4] != 0x77 || raw[5] != 0x88) {{
        return 3;
    }}
    return 0;
}}
"
        );

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let pid = std::process::id();
        let tmp_dir = std::env::temp_dir();
        let c_path = tmp_dir.join(format!("fission_agg_oracle_{pid}_{stamp}.c"));
        let bin_path = tmp_dir.join(format!("fission_agg_oracle_{pid}_{stamp}.out"));
        std::fs::write(&c_path, &c_source).expect("write C probe");

        let compile = std::process::Command::new("cc")
            .args(["-std=c11", "-Wall", "-Wextra", "-Werror"])
            .arg(&c_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .expect("invoke cc");
        let _ = std::fs::remove_file(&c_path);
        assert!(
            compile.status.success(),
            "C11 oracle failed to compile:\nstderr:\n{}\nsource:\n{}",
            String::from_utf8_lossy(&compile.stderr),
            c_source
        );

        let run = std::process::Command::new(&bin_path)
            .output()
            .expect("execute C probe");
        let _ = std::fs::remove_file(&bin_path);
        assert!(
            run.status.success(),
            "C11 oracle exited with {:?}: {}",
            run.status.code(),
            String::from_utf8_lossy(&run.stderr)
        );
    }

    #[test]
    fn on_demand_global_decls_selects_highest_addressed_type_and_ignores_shadowed() {
        let mut options = MlilPreviewOptions::default();
        options.global_names.insert(0x1000, "bitbuf".into());
        options.global_names.insert(0x2000, "bitbuf".into());
        options.global_names.insert(0x3000, "caller".into());
        options.global_names.insert(0x4000, "unused_global".into());
        options.global_sizes.insert(0x1000, 2);
        options.global_sizes.insert(0x2000, 8);
        options.global_sizes.insert(0x3000, 4);
        options.global_sizes.insert(0x4000, 4);

        let hir = HirFunction {
            name: "caller".into(),
            locals: vec![NirBinding {
                name: "slot".into(),
                ty: NirType::Unknown,
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: Some(HirExpr::AddressOfGlobal("bitbuf".into())),
            }],
            body: vec![HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("out".into()),
                rhs: HirExpr::Var("caller".into()),
            }],
            ..HirFunction::default()
        };

        let decls = collect_referenced_global_decls(&hir, &options);
        assert_eq!(decls.len(), 1);
        assert_eq!(
            decls.get("bitbuf"),
            Some(&NirType::Int {
                bits: 64,
                signed: false
            })
        );
    }
}
