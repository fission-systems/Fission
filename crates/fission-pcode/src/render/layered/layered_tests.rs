use super::*;
use crate::midend::{
    HirExpr, HirStmt, NirBinding, NirBindingOrigin, NirFunctionType, NirType, StructField,
};
use fission_midend_core::ir::{CallEdgeKind, CallTargetProvenance, CallTargetRef};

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
fn imported_fixed_api_uses_its_real_prototype_and_types_pointer_globals() {
    let mut options = MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        ..MlilPreviewOptions::default()
    };
    options.global_names.insert(0x401000, "secret".into());
    options.global_sizes.insert(0x401000, 8);
    let mut type_context = NirTypeContext::default();
    type_context.call_target_refs.insert(
        0x402000,
        CallTargetRef {
            address: Some(0x402000),
            symbol: "strcmp".into(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );
    let hir = HirFunction {
        name: "check".into(),
        body: vec![HirStmt::Expr(
            HirExpr::Call {
                origin: None,
                target: "strcmp".into(),
                args: vec![HirExpr::Var("secret".into()), HirExpr::Var("secret".into())],
                ty: NirType::Int {
                    bits: 32,
                    signed: true,
                },
            },
            Default::default(),
        )],
        ..HirFunction::default()
    };

    let rendered = render_hir_function_with_provenance(
        &hir,
        &options,
        Some(&type_context),
        PrintProfile::Hir,
        &HashMap::new(),
    )
    .0;

    assert!(rendered.contains("char * secret;"), "{rendered}");
    assert!(
        rendered.contains("extern int strcmp(const char* __s1, const char* __s2);"),
        "{rendered}"
    );
    assert!(
        !rendered.contains("unsigned long long secret;"),
        "{rendered}"
    );
}

#[test]
fn imported_api_pointer_arguments_cast_mismatched_recovered_pointees() {
    let options = MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        ..MlilPreviewOptions::default()
    };
    let mut type_context = NirTypeContext::default();
    type_context.call_target_refs.insert(
        0x402000,
        CallTargetRef {
            address: Some(0x402000),
            symbol: "strcmp".into(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );
    let hir = HirFunction {
        name: "check".into(),
        body: vec![HirStmt::Expr(
            HirExpr::Call {
                origin: None,
                target: "strcmp".into(),
                args: vec![
                    HirExpr::Var("address".into()),
                    HirExpr::AddressOfLocal("buffer".into()),
                ],
                ty: NirType::Int {
                    bits: 32,
                    signed: true,
                },
            },
            Default::default(),
        )],
        locals: vec![
            NirBinding {
                name: "address".into(),
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            },
            NirBinding {
                name: "buffer".into(),
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            },
        ],
        ..HirFunction::default()
    };

    let rendered = render_hir_function_with_provenance(
        &hir,
        &options,
        Some(&type_context),
        PrintProfile::Hir,
        &HashMap::new(),
    )
    .0;

    assert!(
        rendered.contains("strcmp((char *)address, (char *)&buffer)"),
        "{rendered}"
    );
}

#[test]
fn imported_posix_apis_emit_complete_prototypes_and_required_type_headers() {
    let mut options = MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        format: "ELF64".into(),
        ..MlilPreviewOptions::default()
    };
    options.global_names.insert(0x401000, "secret".into());
    options.global_sizes.insert(0x401000, 8);
    let mut type_context = NirTypeContext::default();
    for (address, symbol) in [(0x402000, "open"), (0x403000, "read"), (0x404000, "close")] {
        type_context.call_target_refs.insert(
            address,
            CallTargetRef {
                address: Some(address),
                symbol: symbol.into(),
                provenance: CallTargetProvenance::Import,
                edge_kind: CallEdgeKind::Import,
                confidence: 255,
            },
        );
    }
    let call = |target: &str, args: Vec<HirExpr>| {
        HirStmt::Expr(
            HirExpr::Call {
                origin: None,
                target: target.into(),
                args,
                ty: NirType::Unknown,
            },
            Default::default(),
        )
    };
    let hir = HirFunction {
        name: "check".into(),
        body: vec![
            call(
                "open",
                vec![
                    HirExpr::Var("secret".into()),
                    HirExpr::Const(0, NirType::Unknown),
                ],
            ),
            call(
                "read",
                vec![
                    HirExpr::Const(0, NirType::Unknown),
                    HirExpr::Var("buffer".into()),
                    HirExpr::Const(8, NirType::Unknown),
                ],
            ),
            call("close", vec![HirExpr::Const(0, NirType::Unknown)]),
        ],
        locals: vec![NirBinding {
            name: "buffer".into(),
            ty: NirType::Ptr(Box::new(NirType::Int {
                bits: 8,
                signed: true,
            })),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }],
        ..HirFunction::default()
    };

    let rendered = render_hir_function_with_provenance(
        &hir,
        &options,
        Some(&type_context),
        PrintProfile::Hir,
        &HashMap::new(),
    )
    .0;

    assert!(rendered.contains("#include <stddef.h>"), "{rendered}");
    assert!(rendered.contains("#include <sys/types.h>"), "{rendered}");
    assert!(
        rendered.contains("extern int open(const char* __file, int __oflag, ...);"),
        "{rendered}"
    );
    assert!(
        rendered.contains("extern ssize_t read(int __fd, void* __buf, size_t __nbytes);"),
        "{rendered}"
    );
    assert!(
        rendered.contains("extern int close(int __fd);"),
        "{rendered}"
    );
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
