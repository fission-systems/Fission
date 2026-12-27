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
        global_names: HashMap::from([(address as u64, "\"text\"".into())]).into(),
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
fn known_non_variadic_api_extern_emits_posix_prototype_and_stdio_header() {
    assert_eq!(
        render_called_extern(
            "close",
            &NirType::Int {
                bits: 32,
                signed: true,
            },
            None,
            None,
        ),
        "extern int close(int __fd);\n"
    );
    assert_eq!(
        render_called_extern("exit", &NirType::Unknown, None, None),
        "extern void exit(int __status);\n"
    );
    assert_eq!(
        render_called_extern("fclose", &NirType::Unknown, None, None),
        "extern int fclose(FILE* __stream);\n"
    );
    assert!(called_api_uses_file_surface("fclose"));
    assert!(called_api_uses_file_surface("fopen"));
}

#[test]
fn flag_intrinsics_emit_self_contained_c_definitions_at_operand_width() {
    let params = Some(vec!["int".to_string(), "int".to_string()]);
    let carry = render_called_extern("__carry", &NirType::Bool, None, params.clone());
    let scarry = render_called_extern("__scarry", &NirType::Bool, None, params.clone());
    let sborrow = render_called_extern("__sborrow", &NirType::Bool, None, params);
    assert!(
        carry.starts_with("static inline _Bool __carry(int a, int b)"),
        "{carry}"
    );
    assert!(carry.contains("(unsigned int)(ua + ub) < ua"), "{carry}");
    assert!(
        scarry.starts_with("static inline _Bool __scarry(int a, int b)"),
        "{scarry}"
    );
    assert!(scarry.contains(">> 31"), "{scarry}");
    assert!(
        sborrow.starts_with("static inline _Bool __sborrow(int a, int b)"),
        "{sborrow}"
    );
    assert!(sborrow.contains(">> 31"), "{sborrow}");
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

#[test]
fn typedef_aliases_emit_chained_targets_in_topological_order() {
    let func = HirFunction {
        name: "compress_like".into(),
        params: vec![
            NirBinding {
                name: "dest".into(),
                ty: NirType::Ptr(Box::new(NirType::Int {
                    bits: 64,
                    signed: false,
                })),
                surface_type_name: Some("Bytef*".into()),
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            },
            NirBinding {
                name: "len".into(),
                ty: NirType::Int {
                    bits: 64,
                    signed: true,
                },
                surface_type_name: Some("uLongf".into()),
                origin: Some(NirBindingOrigin::ParamIndex(1)),
                initializer: None,
            },
            NirBinding {
                name: "strm".into(),
                ty: NirType::Ptr(Box::new(NirType::Int {
                    bits: 64,
                    signed: true,
                })),
                surface_type_name: Some("z_streamp".into()),
                origin: Some(NirBindingOrigin::ParamIndex(2)),
                initializer: None,
            },
        ],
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
    let mut type_context = NirTypeContext::default();
    type_context
        .typedef_aliases
        .insert("Byte".into(), "unsigned char".into());
    type_context
        .typedef_aliases
        .insert("Bytef".into(), "Byte".into());
    type_context
        .typedef_aliases
        .insert("uLong".into(), "unsigned long".into());
    type_context
        .typedef_aliases
        .insert("uLongf".into(), "uLong".into());
    type_context
        .typedef_aliases
        .insert("z_stream".into(), "struct z_stream_s".into());
    type_context
        .typedef_aliases
        .insert("z_streamp".into(), "z_stream *".into());

    let (rendered, _) = render_hir_function_with_provenance(
        &func,
        &MlilPreviewOptions::default(),
        Some(&type_context),
        PrintProfile::Hir,
        &HashMap::new(),
    );

    let pos = |needle: &str| {
        rendered
            .find(needle)
            .unwrap_or_else(|| panic!("missing {needle:?} in:\n{rendered}"))
    };
    assert!(pos("typedef unsigned char Byte;") < pos("typedef Byte Bytef;"));
    assert!(pos("typedef unsigned long uLong;") < pos("typedef uLong uLongf;"));
    assert!(pos("typedef struct z_stream_s z_stream;") < pos("typedef z_stream * z_streamp;"));
    assert!(
        !rendered.contains("typedef unsigned long long Bytef;"),
        "{rendered}"
    );
    assert!(
        !rendered.contains("typedef long long uLongf;"),
        "{rendered}"
    );
    assert!(
        !rendered.contains("typedef long long * z_streamp;"),
        "{rendered}"
    );
}

#[test]
fn typedef_alias_with_missing_dependency_falls_back_instead_of_dangling() {
    let func = HirFunction {
        name: "gz_like".into(),
        params: vec![NirBinding {
            name: "s".into(),
            ty: NirType::Ptr(Box::new(NirType::Int {
                bits: 64,
                signed: false,
            })),
            surface_type_name: Some("gz_statep".into()),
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
    let mut type_context = NirTypeContext::default();
    type_context
        .typedef_aliases
        .insert("gz_statep".into(), "gz_state *".into());

    let (rendered, _) = render_hir_function_with_provenance(
        &func,
        &MlilPreviewOptions::default(),
        Some(&type_context),
        PrintProfile::Hir,
        &HashMap::new(),
    );
    assert!(
        !rendered.contains("typedef gz_state * gz_statep;"),
        "{rendered}"
    );
}

#[test]
fn context_function_pointer_typedef_emits_dependency_typedefs_first() {
    let func = HirFunction {
        name: "register_alloc".into(),
        params: vec![NirBinding {
            name: "cb".into(),
            ty: NirType::Ptr(Box::new(NirType::Unknown)),
            surface_type_name: Some("alloc_func".into()),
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
    let mut type_context = NirTypeContext::default();
    type_context
        .typedef_aliases
        .insert("voidpf".into(), "void *".into());
    type_context
        .typedef_aliases
        .insert("uInt".into(), "unsigned int".into());
    type_context.function_type_aliases.insert(
        "alloc_func".into(),
        NirFunctionType {
            return_type: "voidpf".into(),
            param_types: vec!["voidpf".into(), "uInt".into(), "uInt".into()],
            variadic: false,
        },
    );

    let (rendered, _) = render_hir_function_with_provenance(
        &func,
        &MlilPreviewOptions::default(),
        Some(&type_context),
        PrintProfile::Hir,
        &HashMap::new(),
    );
    let pos = |needle: &str| {
        rendered
            .find(needle)
            .unwrap_or_else(|| panic!("missing {needle:?} in:\n{rendered}"))
    };
    let alloc_pos = pos("typedef voidpf (*alloc_func)(voidpf, uInt, uInt);");
    assert!(pos("typedef unsigned int uInt;") < alloc_pos);
    assert!(pos("typedef void * voidpf;") < alloc_pos);
}

/// Render a function returning `value`, with one parameter per
/// `(name, surface spelling, recovered type)`, against `type_context`.
fn render_typed_params(
    params: &[(&str, &str, NirType)],
    value: HirExpr,
    type_context: &NirTypeContext,
) -> String {
    let func = HirFunction {
        name: "typed".into(),
        params: params
            .iter()
            .enumerate()
            .map(|(index, (name, surface, ty))| NirBinding {
                name: (*name).into(),
                ty: ty.clone(),
                surface_type_name: Some((*surface).into()),
                origin: Some(NirBindingOrigin::ParamIndex(index)),
                initializer: None,
            })
            .collect(),
        return_type: NirType::Int {
            bits: 32,
            signed: true,
        },
        body: vec![HirStmt::Return(Some(value), Default::default())],
        ..Default::default()
    };
    render_hir_function_with_provenance(
        &func,
        &MlilPreviewOptions::default(),
        Some(type_context),
        PrintProfile::Hir,
        &HashMap::new(),
    )
    .0
}

fn typedef_context(aliases: &[(&str, &str)]) -> NirTypeContext {
    let mut type_context = NirTypeContext::default();
    type_context.typedef_aliases = aliases
        .iter()
        .map(|(name, target)| ((*name).into(), (*target).into()))
        .collect();
    type_context
}

fn typed_int(bits: u32) -> NirType {
    NirType::Int { bits, signed: true }
}

fn typed_ptr(ty: NirType) -> NirType {
    NirType::Ptr(Box::new(ty))
}

#[test]
fn struct_typedef_is_defined_from_the_layout_its_fields_are_read_through() {
    // No struct tag is ever defined by the output, so `typedef struct node
    // node_t;` would leave `head->next` reading an incomplete type.
    let node = typed_ptr(NirType::Aggregate {
        size: 16,
        fields: vec![StructField {
            offset: 0,
            ty: NirType::Unknown,
            name: "next".into(),
        }],
    });
    let rendered = render_typed_params(
        &[
            ("head", "node_ptr", node.clone()),
            ("tail", "node_ref", node),
            ("opaque", "state_t *", typed_ptr(NirType::Unknown)),
        ],
        HirExpr::FieldAccess {
            base: Box::new(HirExpr::Var("head".into())),
            field_name: "next".into(),
            offset: 0,
            ty: NirType::Unknown,
        },
        &typedef_context(&[
            ("node_t", "struct node"),
            ("node_ptr", "node_t *"),
            ("node_ref", "const struct node *"),
            ("state_t", "struct internal_state"),
        ]),
    );
    for line in [
        "typedef struct s16 node_t;",
        "typedef node_t * node_ptr;",
        "typedef const struct s16 * node_ref;",
        // Nothing reads through this one, so it keeps its tag.
        "typedef struct internal_state state_t;",
    ] {
        assert!(rendered.contains(line), "missing {line:?} in:\n{rendered}");
    }
    assert!(!rendered.contains("struct node"), "{rendered}");
    assert!(rendered.contains("head->next"), "{rendered}");
}

#[test]
fn enum_typedef_of_a_value_is_defined_from_the_recovered_integer() {
    let rendered = render_typed_params(
        &[("color", "color_t", typed_int(32))],
        HirExpr::Var("color".into()),
        &typedef_context(&[("color_t", "enum color")]),
    );
    assert!(rendered.contains("typedef int color_t;"), "{rendered}");
    assert!(!rendered.contains("enum color"), "{rendered}");
}

#[test]
fn typedef_targets_that_are_not_prefix_declarators_fall_back() {
    // `typedef int[4] Values;` and `typedef int (*)(FILE *) visitor;` are not C.
    let rendered = render_typed_params(
        &[
            ("values", "Values", typed_int(64)),
            ("visit", "visitor", typed_ptr(NirType::Unknown)),
        ],
        HirExpr::Var("values".into()),
        &typedef_context(&[("Values", "int[4]"), ("visitor", "int (*)(FILE *)")]),
    );
    assert!(rendered.contains("typedef long long Values;"), "{rendered}");
    assert!(rendered.contains("typedef void * visitor;"), "{rendered}");
    assert!(!rendered.contains("int[4]"), "{rendered}");
    assert!(!rendered.contains("(*)"), "{rendered}");
}

#[test]
fn typedef_chain_through_an_implementation_name_does_not_define_it() {
    // The C library's headers define `__off_t`; a second definition conflicts.
    let type_context = typedef_context(&[("off_t", "__off_t"), ("__off_t", "long")]);
    let rendered = render_typed_params(
        &[("length", "off_t", typed_int(64))],
        HirExpr::Var("length".into()),
        &type_context,
    );
    assert!(rendered.contains("typedef long long off_t;"), "{rendered}");
    assert!(!rendered.contains("__off_t"), "{rendered}");

    // Nor when a callback signature is what refers to it.
    let mut type_context = type_context;
    type_context.function_type_aliases.insert(
        "seeker".into(),
        NirFunctionType {
            return_type: "void".into(),
            param_types: vec!["__off_t".into()],
            variadic: false,
        },
    );
    let rendered = render_typed_params(
        &[("seek", "seeker", typed_ptr(NirType::Unknown))],
        HirExpr::Const(0, typed_int(32)),
        &type_context,
    );
    assert!(!rendered.contains("typedef long __off_t;"), "{rendered}");
}

#[test]
fn undefined_typedef_dependencies_are_not_declared() {
    let mut type_context = typedef_context(&[
        ("Handle", "Missing *"),
        ("outer_t", "middle_t *"),
        ("middle_t", "Missing"),
    ]);
    type_context.function_type_aliases.insert(
        "Callback".into(),
        NirFunctionType {
            return_type: "void".into(),
            param_types: vec!["Handle".into()],
            variadic: false,
        },
    );
    let rendered = render_typed_params(
        &[
            ("callback", "Callback", typed_ptr(NirType::Unknown)),
            ("outer", "outer_t", typed_int(64)),
        ],
        HirExpr::Var("outer".into()),
        &type_context,
    );
    assert!(!rendered.contains("Missing"), "{rendered}");
}

#[test]
fn distinct_stack_slots_are_printed_with_distinct_names() {
    let slot_binding = |name: &str, offset: i64| NirBinding {
        name: name.into(),
        ty: NirType::Int {
            bits: 32,
            signed: true,
        },
        surface_type_name: None,
        origin: Some(NirBindingOrigin::StackOffset(offset)),
        initializer: None,
    };
    // The builder's slot and binding names can disagree: the binding spelled
    // like one slot records the offset of another. A binding whose name no
    // slot has (debug information renamed it) still stands for its slot.
    let hir = HirFunction {
        name: "f".into(),
        locals: vec![slot_binding("local_8", -8), slot_binding("count", -24)],
        ..HirFunction::default()
    };
    let slots = [
        ("local_8_2".to_string(), -8),
        ("local_8".to_string(), -16),
        ("local_18".to_string(), -24),
    ];
    let options = MlilPreviewOptions::default();
    let mut prepared = prepare_print(&hir, &options);
    let input = SurfaceInput {
        hir: &hir,
        printed: &hir,
        semantic: &[],
        slots: &slots,
        type_context: None,
    };
    let surface = positional_surface(&input, &mut prepared, &options);
    assert_ne!(surface.names["local_8_2"], surface.names["local_8"]);
    assert_eq!(surface.names["local_18"], surface.names["count"]);
}

/// A binary can name a function `r12` while the caller holds a value in the
/// register of that name. The callee is still called by its name.
#[test]
fn a_callee_spelled_like_a_local_is_still_called_by_name() {
    let int = NirType::Int {
        bits: 32,
        signed: true,
    };
    let local = |name: &str| NirBinding {
        name: name.into(),
        ty: int.clone(),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::Temp),
        initializer: None,
    };
    let assign = |lhs: &str, rhs: HirExpr| HirStmt::Assign {
        lhs: HirLValue::Var(lhs.into()),
        rhs,
        origin: Default::default(),
    };
    let call = HirExpr::Call {
        origin: None,
        target: "r12".into(),
        args: vec![HirExpr::Var("r12".into())],
        ty: int.clone(),
    };
    let hir = HirFunction {
        name: "caller".into(),
        return_type: int.clone(),
        locals: vec![local("r12"), local("rbx")],
        body: vec![
            assign("r12", HirExpr::Const(1, int.clone())),
            assign("rbx", call),
            HirStmt::Return(Some(HirExpr::Var("rbx".into())), Default::default()),
        ],
        ..HirFunction::default()
    };
    let mut options = MlilPreviewOptions::default();
    options.global_names.insert(0x1000, "r12".into());
    let mut prepared = prepare_print(&hir, &options);
    let input = SurfaceInput {
        hir: &hir,
        printed: &hir,
        semantic: &[],
        slots: &[],
        type_context: None,
    };
    let surface = positional_surface(&input, &mut prepared, &options);
    let (code, _) = crate::render::render_final_surface(
        prepared,
        &surface.tree,
        &options,
        None,
        &Default::default(),
    )
    .expect("print");
    assert!(code.contains("v1 = r12(r12);"), "{code}");
}

#[test]
fn surface_typedef_does_not_clash_with_called_function_or_own_name() {
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let agg = NirType::Aggregate {
        size: 8,
        fields: vec![StructField {
            offset: 0,
            ty: i32_ty.clone(),
            name: "st_mode".into(),
        }],
    };
    // Case 1: local has surface type `stat *` in a function that calls `stat(...)`.
    let caller = HirFunction {
        name: "check_file".into(),
        params: vec![NirBinding {
            name: "path".into(),
            ty: NirType::Ptr(Box::new(NirType::Int {
                bits: 8,
                signed: true,
            })),
            surface_type_name: Some("char *".into()),
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: vec![NirBinding {
            name: "st".into(),
            ty: NirType::Ptr(Box::new(agg.clone())),
            surface_type_name: Some("stat *".into()),
            origin: Some(NirBindingOrigin::StackOffset(-16)),
            initializer: None,
        }],
        return_type: i32_ty.clone(),
        body: vec![HirStmt::Return(
            Some(HirExpr::Call {
                origin: None,
                target: "stat".into(),
                args: vec![HirExpr::Var("path".into()), HirExpr::Var("st".into())],
                ty: i32_ty.clone(),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    let rendered = render_hir_function_with_global_decls(&caller, &MlilPreviewOptions::default());
    assert!(
        !rendered.contains("typedef ") || !rendered.contains(" stat;"),
        "typedef must not clash with callee `stat`:\n{rendered}"
    );
    assert!(
        !rendered.contains("stat * st") && !rendered.contains("stat* st"),
        "binding must not use omitted typedef name `stat`:\n{rendered}"
    );

    // Case 2: parameter has surface type matching the function's own name.
    let self_named = HirFunction {
        name: "mk_http_parser".into(),
        params: vec![NirBinding {
            name: "p".into(),
            ty: NirType::Ptr(Box::new(agg)),
            surface_type_name: Some("mk_http_parser *".into()),
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        return_type: i32_ty.clone(),
        body: vec![HirStmt::Return(
            Some(HirExpr::Const(0, i32_ty)),
            Default::default(),
        )],
        ..Default::default()
    };
    let rendered_self =
        render_hir_function_with_global_decls(&self_named, &MlilPreviewOptions::default());
    assert!(
        !rendered_self.contains(" mk_http_parser;"),
        "typedef must not clash with enclosing function name:\n{rendered_self}"
    );
    assert!(
        !rendered_self.contains("mk_http_parser * p")
            && !rendered_self.contains("mk_http_parser* p"),
        "binding must not use omitted typedef name `mk_http_parser`:\n{rendered_self}"
    );
}
