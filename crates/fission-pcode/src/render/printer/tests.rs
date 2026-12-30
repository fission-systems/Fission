#[test]
fn hir_print_keeps_the_widening_cast_that_sets_a_wide_multiply() {
    // `(unsigned __int128)(ulonglong)(n / 8) * k >> 64`: the inner cast
    // is width sugar over an unsigned 64-bit quotient, but the outer one
    // makes the multiply 128 bits wide. Eliding both printed
    // `n / 8 * k >> 64`, a 64-bit multiply shifted by its own width.
    use super::*;
    let int = |bits, signed| NirType::Int { bits, signed };
    let quotient = HirExpr::Binary {
        op: HirBinaryOp::Div,
        lhs: Box::new(HirExpr::Var("n".into())),
        rhs: Box::new(HirExpr::Const(8, int(64, false))),
        ty: int(64, false),
    };
    let product = HirExpr::Binary {
        op: HirBinaryOp::Mul,
        lhs: Box::new(HirExpr::Cast {
            ty: int(128, false),
            expr: Box::new(HirExpr::Cast {
                ty: int(64, false),
                expr: Box::new(quotient),
            }),
        }),
        rhs: Box::new(HirExpr::Const(0x20c4_9ba5_e353_f7cf, int(128, false))),
        ty: int(128, false),
    };
    let mut function = HirFunction {
        name: "wide_mul_high".into(),
        return_type: int(64, true),
        ..Default::default()
    };
    function.params.push(NirBinding {
        name: "n".into(),
        ty: int(64, false),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::ParamIndex(0)),
        initializer: None,
    });
    function.body = vec![HirStmt::Return(
        Some(HirExpr::Cast {
            ty: int(64, true),
            expr: Box::new(HirExpr::Binary {
                op: HirBinaryOp::Shr,
                lhs: Box::new(product),
                rhs: Box::new(HirExpr::Const(64, int(32, false))),
                ty: int(128, false),
            }),
        }),
        Default::default(),
    )];

    let printed = print_hir_function_with_profile(&function, None, PrintProfile::Hir);

    assert!(
        printed.contains("(unsigned __int128)"),
        "the multiply must stay 128 bits wide:\n{printed}"
    );
}

#[test]
fn nested_unary_minus_is_not_printed_as_a_decrement() {
    use super::*;
    let int = NirType::Int {
        bits: 32,
        signed: true,
    };
    let x = HirExpr::Var("x".into());
    let neg = |e: HirExpr| HirExpr::Unary {
        op: HirUnaryOp::Neg,
        expr: Box::new(e),
        ty: int.clone(),
    };
    // Positive control: a single negation is unchanged.
    assert_eq!(print_expr_prec(&neg(x.clone()), 0, 0), "-x");
    // Double negation, and negating a negative literal.
    assert_eq!(print_expr_prec(&neg(neg(x.clone())), 0, 0), "-(-x)");
    assert_eq!(
        print_expr_prec(&neg(HirExpr::Const(-5, int.clone())), 0, 0),
        "-(-5)"
    );
    // `!!x` and `~~x` are not decrements and keep their short form.
    let not = HirExpr::Unary {
        op: HirUnaryOp::Not,
        expr: Box::new(HirExpr::Unary {
            op: HirUnaryOp::Not,
            expr: Box::new(x),
            ty: int.clone(),
        }),
        ty: int,
    };
    assert_eq!(print_expr_prec(&not, 0, 0), "!!x");
}

#[test]
fn definition_lines_preserve_text_and_do_not_map_rhs_uses() {
    use super::*;
    let ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let mut function = HirFunction::default();
    function.locals.push(NirBinding {
        name: "value".into(),
        ty: ty.clone(),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::Temp),
        initializer: None,
    });
    function.body = vec![
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("value".into()),
            rhs: HirExpr::Const(3, ty),
        },
        HirStmt::Return(Some(HirExpr::Var("value".into())), Default::default()),
    ];
    let definitions = HashMap::from([("value".to_string(), 0x1000)]);
    let (code, mappings) =
        print_hir_function_with_provenance(&function, None, PrintProfile::Nir, &definitions);
    assert_eq!(
        code,
        print_hir_function_with_profile(&function, None, PrintProfile::Nir)
    );
    assert_eq!(mappings.len(), 1);
    assert!(
        code.lines()
            .nth(mappings[0].line_number - 1)
            .unwrap()
            .contains("value = 3;")
    );
    assert_eq!(mappings[0].defined_variables, vec!["value"]);
    assert_eq!(mappings[0].addresses, vec![0x1000]);
    function.body.insert(0, function.body[0].clone());
    assert!(
        print_hir_function_with_provenance(&function, None, PrintProfile::Nir, &definitions)
            .1
            .is_empty()
    );
}

#[test]
fn initialized_definition_is_mapped_but_later_redefinition_abstains() {
    use super::*;
    let ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let mut function = HirFunction::default();
    function.locals.push(NirBinding {
        name: "value".into(),
        ty: ty.clone(),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::Temp),
        initializer: Some(HirExpr::Const(3, ty.clone())),
    });
    let definitions = HashMap::from([("value".to_string(), 0x1000)]);
    let (code, mappings) =
        print_hir_function_with_provenance(&function, None, PrintProfile::Nir, &definitions);
    assert_eq!(mappings.len(), 1);
    assert!(
        code.lines()
            .nth(mappings[0].line_number - 1)
            .unwrap()
            .contains("value = 3;")
    );
    function.body.push(HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var("value".into()),
        rhs: HirExpr::Const(4, ty),
    });
    assert!(
        print_hir_function_with_provenance(&function, None, PrintProfile::Nir, &definitions)
            .1
            .is_empty()
    );
}
use super::*;
use crate::midend::StructField;

fn u8_ptr() -> NirType {
    NirType::Ptr(Box::new(NirType::Int {
        bits: 8,
        signed: false,
    }))
}

fn u64_ty() -> NirType {
    NirType::Int {
        bits: 64,
        signed: false,
    }
}

#[test]
fn known_variadic_runtime_definitions_print_fixed_prefix_and_ellipsis() {
    let file_ptr = NirType::Ptr(Box::new(NirType::Unknown));
    let char_ptr = NirType::Ptr(Box::new(NirType::Int {
        bits: 8,
        signed: true,
    }));
    let hir = HirFunction {
        name: "fprintf".to_string(),
        variadic_fixed_arity: Some(2),
        params: vec![
            NirBinding {
                name: "__stream".to_string(),
                ty: file_ptr.clone(),
                surface_type_name: Some("FILE*".to_string()),
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            },
            NirBinding {
                name: "__format".to_string(),
                ty: char_ptr.clone(),
                surface_type_name: Some("const char*".to_string()),
                origin: Some(NirBindingOrigin::ParamIndex(1)),
                initializer: None,
            },
        ],
        return_type: NirType::Int {
            bits: 32,
            signed: true,
        },
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&hir);
    assert!(
        rendered.starts_with("int fprintf(FILE* __stream, const char* __format, ...)\n"),
        "{rendered}"
    );

    let ordinary = HirFunction {
        name: "ordinary".to_string(),
        params: hir.params.clone(),
        return_type: hir.return_type.clone(),
        ..HirFunction::default()
    };
    let ordinary_rendered = print_hir_function(&ordinary);
    assert!(
        ordinary_rendered.starts_with("int ordinary(FILE* __stream, const char* __format)\n"),
        "{ordinary_rendered}"
    );
}

#[test]
fn explicit_defined_variadic_prototype_uses_fixed_prefix_metadata() {
    let hir = HirFunction {
        name: "defined_helper".to_string(),
        variadic_fixed_arity: Some(1),
        params: vec![NirBinding {
            name: "format".to_string(),
            ty: u8_ptr(),
            surface_type_name: Some("const char*".to_string()),
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&hir);
    assert!(
        rendered.starts_with("unsigned long long defined_helper(const char* format, ...)\n"),
        "{rendered}"
    );
}

#[test]
fn import_thunk_declares_unknown_arity_in_both_dialects() {
    let hir = HirFunction {
        name: "import_thunk".to_string(),
        return_type: u64_ty(),
        has_unknown_arity_prototype: true,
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

    let rendered = print_hir_function(&hir);

    assert!(
        rendered.contains("extern unsigned long long import_thunk();\n"),
        "{rendered}"
    );
    assert!(!rendered.contains("import_thunk()\n{"));
    assert!(rendered.contains("extern unsigned long long import_thunk(...);"));
}

#[test]
fn zero_fixed_variadic_definition_uses_unknown_arity_declaration() {
    let hir = HirFunction {
        name: "opaque_variadic".to_string(),
        return_type: u64_ty(),
        variadic_fixed_arity: Some(0),
        body: vec![HirStmt::Return(
            Some(HirExpr::Const(0, u64_ty())),
            Default::default(),
        )],
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&hir);

    assert_eq!(
        rendered,
        print_unknown_arity_extern("unsigned long long", "opaque_variadic")
    );
}

#[test]
fn nested_select_condition_preserves_c_associativity() {
    let select = |cond, then_expr, else_expr| HirExpr::Select {
        cond: Box::new(cond),
        then_expr: Box::new(then_expr),
        else_expr: Box::new(else_expr),
        ty: u64_ty(),
    };
    let var = |name: &str| HirExpr::Var(name.to_string());
    let inner = select(
        var("c"),
        HirExpr::Const(0, u64_ty()),
        HirExpr::Const(1, u64_ty()),
    );
    let expr = select(inner.clone(), var("x"), var("y"));
    let right = select(var("x"), var("y"), inner);
    let middle = select(var("x"), right.clone(), var("y"));
    let hir = HirFunction::default();
    let ctx = PrintCtx::build(&hir);
    for (expr, expected) in [
        (expr, "(c ? 0 : 1) ? x : y"),
        (right, "x ? y : c ? 0 : 1"),
        (middle, "x ? x ? y : c ? 0 : 1 : y"),
    ] {
        assert_eq!(print_expr_prec(&expr, 0, 0), expected);
        assert_eq!(print_expr_prec_ctx(&expr, 0, 0, &ctx), expected);
    }
}

#[test]
fn opaque_indirect_call_uses_c11_nonprototype_function_pointer() {
    let expr = HirExpr::Call {
        origin: None,
        target: "__fission_callind_opaque".to_string(),
        args: vec![
            HirExpr::Var("callee".to_string()),
            HirExpr::Const(7, u64_ty()),
        ],
        ty: u64_ty(),
    };
    let expected = "((unsigned long long (*)())(callee))(7)";

    assert_eq!(print_expr_prec(&expr, 0, 0), expected);

    let hir = HirFunction {
        body: vec![HirStmt::Expr(expr.clone(), Default::default())],
        ..HirFunction::default()
    };
    let ctx = PrintCtx::build(&hir);
    assert_eq!(print_expr_prec_ctx(&expr, 0, 0, &ctx), expected);
}

#[test]
fn standalone_c_function_definition_and_self_call_map_raw_symbols_once() {
    let symbol = sanitize_c_identifier("helper.part.0");
    let hir = HirFunction {
        name: "helper.part.0".to_string(),
        body: vec![HirStmt::Expr(
            HirExpr::Call {
                origin: None,
                target: "helper.part.0".to_string(),
                args: Vec::new(),
                ty: NirType::Unknown,
            },
            Default::default(),
        )],
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&hir);

    assert!(
        rendered.contains(&format!("unsigned long long {symbol}(void)")),
        "{rendered}"
    );
    assert!(rendered.contains(&format!("{symbol}();")), "{rendered}");
    assert!(!rendered.contains("helper.part.0"), "{rendered}");
}

#[test]
fn pipeline_printer_preserves_symbols_mapped_when_hir_was_built() {
    let symbol = sanitize_c_identifier("helper.part.0");
    let hir = HirFunction {
        name: symbol.clone(),
        body: vec![HirStmt::Expr(
            HirExpr::Call {
                origin: None,
                target: symbol.clone(),
                args: Vec::new(),
                ty: NirType::Unknown,
            },
            Default::default(),
        )],
        ..HirFunction::default()
    };

    let rendered = print_hir_function_with_profile(&hir, None, PrintProfile::Nir);

    assert!(
        rendered.contains(&format!("unsigned long long {symbol}(void)")),
        "{rendered}"
    );
    assert!(rendered.contains(&format!("{symbol}();")), "{rendered}");
    assert!(!rendered.contains("fission_symbol_fission"), "{rendered}");
}

#[test]
fn array_surface_declaration_and_overlapping_store_are_c_valid() {
    let byte = NirType::Int {
        bits: 8,
        signed: false,
    };
    let hir = HirFunction {
        name: "array_store".to_string(),
        locals: vec![NirBinding {
            name: "data".to_string(),
            ty: NirType::Aggregate {
                size: 5,
                fields: (0..5)
                    .map(|index| StructField {
                        offset: index,
                        ty: byte.clone(),
                        name: format!("element_{index}"),
                    })
                    .collect(),
            },
            surface_type_name: Some("unsigned char[5]".to_string()),
            origin: Some(NirBindingOrigin::StackOffset(-5)),
            initializer: None,
        }],
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::AddressOfLocal("data".to_string())),
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                },
                rhs: HirExpr::Const(
                    0x0403_0201,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                ),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Index {
                    base: Box::new(HirExpr::Var("data".to_string())),
                    index: Box::new(HirExpr::Const(
                        4,
                        NirType::Int {
                            bits: 64,
                            signed: true,
                        },
                    )),
                    elem_ty: byte,
                },
                rhs: HirExpr::Const(
                    5,
                    NirType::Int {
                        bits: 8,
                        signed: false,
                    },
                ),
            },
        ],
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&hir);

    assert!(rendered.contains("unsigned char data[5];"), "{rendered}");
    assert!(
        rendered.contains("*(uint *)(&data) = 67305985;"),
        "{rendered}"
    );
    assert!(rendered.contains("data[4] = 5;"), "{rendered}");
    assert!(!rendered.contains("unsigned char[5] data;"), "{rendered}");
}

#[test]
fn x87_extended_float_uses_a_valid_c_surface_type() {
    let extended = NirType::Float { bits: 80 };
    let hir = HirFunction {
        name: "x87_extended_value".to_string(),
        locals: vec![NirBinding {
            name: "st0".to_string(),
            ty: extended.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        }],
        body: vec![HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("st0".to_string()),
            rhs: HirExpr::Cast {
                ty: extended.clone(),
                expr: Box::new(HirExpr::Const(1, extended)),
            },
        }],
        ..HirFunction::default()
    };

    assert_eq!(print_type(&NirType::Float { bits: 80 }), "long double");
    let rendered = print_hir_function(&hir);
    assert!(rendered.contains("long double st0;"), "{rendered}");
    assert!(rendered.contains("(long double)1"), "{rendered}");
    assert!(!rendered.contains("float80"), "{rendered}");
}

#[test]
fn wide_128_bit_integer_uses_a_compilable_gnu_c_type() {
    let wide = NirType::Int {
        bits: 128,
        signed: false,
    };
    let hir = HirFunction {
        name: "wide_scalar".to_string(),
        locals: vec![NirBinding {
            name: "wide_value".to_string(),
            ty: wide.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        }],
        return_type: wide,
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("wide_value".to_string())),
            Default::default(),
        )],
        ..HirFunction::default()
    };

    assert_eq!(
        print_type(&NirType::Int {
            bits: 128,
            signed: true,
        }),
        "__int128"
    );
    let rendered = print_hir_function(&hir);
    assert!(
        rendered.contains("unsigned __int128 wide_scalar(void)"),
        "{rendered}"
    );
    assert!(
        rendered.contains("unsigned __int128 wide_value;"),
        "{rendered}"
    );
    assert!(!rendered.contains("\n    int128 wide_scalar"), "{rendered}");
}

#[test]
fn pointer_scalar_compound_assignment_renders_c_safe_cast_assignment() {
    let hir = HirFunction {
        name: "scale_ptr_like_value".to_string(),
        int_param_offsets: Vec::new(),
        locals: vec![NirBinding {
            name: "local_d".to_string(),
            ty: u8_ptr(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        }],
        return_type: NirType::Unknown,
        body: vec![HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("local_d".to_string()),
            rhs: HirExpr::Binary {
                op: HirBinaryOp::Mul,
                lhs: Box::new(HirExpr::Var("local_d".to_string())),
                rhs: Box::new(HirExpr::Const(2, u64_ty())),
                ty: u64_ty(),
            },
        }],
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&hir);

    assert!(
        rendered.contains("local_d = (uchar *)((unsigned long long)local_d * 2);"),
        "{rendered}"
    );
    assert!(!rendered.contains("local_d *= 2;"), "{rendered}");
}

#[test]
fn rotate_style_word_width_shift_is_guarded_at_zero_count() {
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let expression = HirExpr::Binary {
        op: HirBinaryOp::Shr,
        lhs: Box::new(HirExpr::Var("value".into())),
        rhs: Box::new(HirExpr::Binary {
            op: HirBinaryOp::Sub,
            lhs: Box::new(HirExpr::Const(32, u32_ty.clone())),
            rhs: Box::new(HirExpr::Var("count".into())),
            ty: u32_ty.clone(),
        }),
        ty: u32_ty.clone(),
    };

    let standalone = print_expr(&expression);
    assert_eq!(standalone, "count == 0 ? 0 : value >> 32 - count");

    let rendered = print_hir_function(&HirFunction {
        name: "rotate_part".into(),
        locals: vec![
            NirBinding {
                name: "value".into(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            },
            NirBinding {
                name: "count".into(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            },
        ],
        return_type: u32_ty,
        body: vec![HirStmt::Return(Some(expression), Default::default())],
        ..HirFunction::default()
    });
    assert!(
        rendered.contains("return count == 0 ? 0 : value >> 32 - count;"),
        "{rendered}"
    );
}

#[test]
fn pointer_assignment_from_scalar_rhs_renders_explicit_cast() {
    let hir = HirFunction {
        name: "load_byte_into_pointer_typed_slot".to_string(),
        int_param_offsets: Vec::new(),
        locals: vec![NirBinding {
            name: "local_10".to_string(),
            ty: u8_ptr(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        }],
        return_type: NirType::Unknown,
        body: vec![HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("local_10".to_string()),
            rhs: HirExpr::Cast {
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                expr: Box::new(HirExpr::Load {
                    ptr: Box::new(HirExpr::Var("local_10".to_string())),
                    ty: NirType::Int {
                        bits: 8,
                        signed: false,
                    },
                }),
            },
        }],
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&hir);

    assert!(
        rendered.contains("local_10 = (uchar *)((uint)*local_10);"),
        "{rendered}"
    );
}

#[test]
fn surface_pointer_keeps_observed_wide_load_and_store_width() {
    let hir = HirFunction {
        name: "packed_pair_cursor".to_string(),
        int_param_offsets: Vec::new(),
        locals: vec![
            NirBinding {
                name: "p".to_string(),
                ty: NirType::Ptr(Box::new(u64_ty())),
                surface_type_name: Some("int *".to_string()),
                origin: Some(NirBindingOrigin::TempPreserved),
                initializer: None,
            },
            NirBinding {
                name: "wide".to_string(),
                ty: u64_ty(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::TempPreserved),
                initializer: None,
            },
            NirBinding {
                name: "q".to_string(),
                ty: NirType::Ptr(Box::new(u64_ty())),
                surface_type_name: Some("int *".to_string()),
                origin: Some(NirBindingOrigin::TempPreserved),
                initializer: None,
            },
        ],
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("wide".to_string()),
                rhs: HirExpr::Load {
                    ptr: Box::new(HirExpr::Var("p".to_string())),
                    ty: u64_ty(),
                },
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::Var("p".to_string())),
                    ty: u64_ty(),
                },
                rhs: HirExpr::Const(7, u64_ty()),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("q".to_string()),
                rhs: HirExpr::Cast {
                    ty: NirType::Ptr(Box::new(u64_ty())),
                    expr: Box::new(HirExpr::Var("p".to_string())),
                },
            },
        ],
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&hir);

    assert!(
        rendered.contains("wide = *(unsigned long long *)(p);"),
        "{rendered}"
    );
    assert!(
        rendered.contains("*(unsigned long long *)(p) = 7;"),
        "{rendered}"
    );
    assert!(
        rendered.contains("q = (int *)((unsigned long long *)p);"),
        "{rendered}"
    );
}

#[test]
fn byte_pointer_subscripts_preserve_wide_access_width() {
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let hir = HirFunction {
        name: "read_and_write_pe_header_word".to_string(),
        params: vec![NirBinding {
            name: "pImageBase".to_string(),
            ty: NirType::Ptr(Box::new(u32_ty.clone())),
            surface_type_name: Some("unsigned char*".to_string()),
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: vec![NirBinding {
            name: "loaded".to_string(),
            ty: u32_ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        }],
        return_type: u32_ty.clone(),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("loaded".to_string()),
                rhs: HirExpr::Index {
                    base: Box::new(HirExpr::Var("pImageBase".to_string())),
                    index: Box::new(HirExpr::Const(15, u64_ty())),
                    elem_ty: u32_ty.clone(),
                },
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Index {
                    base: Box::new(HirExpr::Var("pImageBase".to_string())),
                    index: Box::new(HirExpr::Const(15, u64_ty())),
                    elem_ty: u32_ty,
                },
                rhs: HirExpr::Const(
                    7,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                ),
            },
            HirStmt::Return(Some(HirExpr::Var("loaded".to_string())), Default::default()),
        ],
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&hir);

    assert!(
        rendered.contains("loaded = ((uint *)(pImageBase))[15];"),
        "{rendered}"
    );
    assert!(
        rendered.contains("((uint *)(pImageBase))[15] = 7;"),
        "{rendered}"
    );
}

#[test]
fn integer_assignment_from_pointer_arithmetic_renders_explicit_cast() {
    let hir = HirFunction {
        name: "pointer_delta_into_integer".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![NirBinding {
            name: "param_10".to_string(),
            ty: u8_ptr(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: vec![NirBinding {
            name: "iVar10".to_string(),
            ty: NirType::Int {
                bits: 64,
                signed: true,
            },
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        }],
        return_type: NirType::Unknown,
        body: vec![HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("iVar10".to_string()),
            rhs: HirExpr::Binary {
                op: HirBinaryOp::Sub,
                lhs: Box::new(HirExpr::Var("param_10".to_string())),
                rhs: Box::new(HirExpr::Const(255, u64_ty())),
                ty: u8_ptr(),
            },
        }],
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&hir);

    assert!(
        rendered.contains("iVar10 = (long long)(unsigned long long)(param_10 - 255);"),
        "{rendered}"
    );
}

#[test]
fn integer_return_from_pointer_expr_renders_explicit_cast() {
    let hir = HirFunction {
        name: "return_pointer_as_int".to_string(),
        int_param_offsets: Vec::new(),
        locals: vec![NirBinding {
            name: "local_d".to_string(),
            ty: u8_ptr(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        }],
        return_type: NirType::Int {
            bits: 32,
            signed: true,
        },
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("local_d".to_string())),
            Default::default(),
        )],
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&hir);

    assert!(
        rendered.contains("return (int)(unsigned long long)(local_d);"),
        "{rendered}"
    );
}

#[test]
fn unresolved_pointer_constant_renders_as_hex_not_decimal() {
    // An address that failed to resolve to a named global (empty
    // global_names) must still read as an address to an agent parsing
    // this output, not as an ordinary decimal integer indistinguishable
    // from a loop bound or a size. 0x140001040 was picked because its
    // decimal form (5368713280) gives no visual hint it is hex at all.
    let hir = HirFunction {
        name: "return_unresolved_string_pointer".to_string(),
        int_param_offsets: Vec::new(),
        return_type: u8_ptr(),
        body: vec![HirStmt::Return(
            Some(HirExpr::Const(0x140001040, u8_ptr())),
            Default::default(),
        )],
        ..HirFunction::default()
    };

    let rendered = print_hir_function_with_global_names(&hir, &std::collections::HashMap::new());

    assert!(rendered.contains("0x140001040"), "{rendered}");
    assert!(
        rendered.contains("(uchar *)0x140001040"),
        "pointer-typed integer constants need a C pointer cast: {rendered}"
    );
    assert!(!rendered.contains("5368713280"), "{rendered}");
}

#[test]
fn unresolved_pointer_constant_renders_as_hex_in_context_free_path() {
    // Same defect, the other call site: print_hir_function (no
    // global_names at all) goes through the context-free HirExpr::Const
    // arm at line ~856, a separate match from the ctx-aware one above.
    let hir = HirFunction {
        name: "return_pointer_constant_no_ctx".to_string(),
        int_param_offsets: Vec::new(),
        return_type: u8_ptr(),
        body: vec![HirStmt::Return(
            Some(HirExpr::Const(0x140001040, u8_ptr())),
            Default::default(),
        )],
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&hir);

    assert!(rendered.contains("0x140001040"), "{rendered}");
    assert!(
        rendered.contains("(uchar *)0x140001040"),
        "pointer-typed integer constants need a C pointer cast: {rendered}"
    );
    assert!(!rendered.contains("5368713280"), "{rendered}");
}

#[test]
fn pointer_operand_in_integer_bitop_renders_explicit_cast() {
    let hir = HirFunction {
        name: "xor_pointer_like_value".to_string(),
        int_param_offsets: Vec::new(),
        locals: vec![NirBinding {
            name: "local_1c".to_string(),
            ty: u8_ptr(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        }],
        return_type: NirType::Unknown,
        body: vec![HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("local_1c".to_string()),
            rhs: HirExpr::Binary {
                op: HirBinaryOp::Xor,
                lhs: Box::new(HirExpr::Cast {
                    ty: u64_ty(),
                    expr: Box::new(HirExpr::Var("local_1c".to_string())),
                }),
                rhs: Box::new(HirExpr::Var("local_1c".to_string())),
                ty: u64_ty(),
            },
        }],
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&hir);

    assert!(
        rendered.contains(
            "local_1c = (uchar *)((unsigned long long)(unsigned long long)local_1c ^ (unsigned long long)local_1c);"
        ),
        "{rendered}"
    );
}

#[test]
fn pointer_casted_integer_bitop_renders_pointer_operands_as_scalars() {
    let hir = HirFunction {
        name: "xor_pointer_like_value_inside_cast".to_string(),
        int_param_offsets: Vec::new(),
        locals: vec![NirBinding {
            name: "local_10".to_string(),
            ty: u8_ptr(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        }],
        return_type: NirType::Unknown,
        body: vec![HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("local_10".to_string()),
            rhs: HirExpr::Cast {
                ty: u8_ptr(),
                expr: Box::new(HirExpr::Binary {
                    op: HirBinaryOp::Xor,
                    lhs: Box::new(HirExpr::Cast {
                        ty: u64_ty(),
                        expr: Box::new(HirExpr::Var("local_10".to_string())),
                    }),
                    rhs: Box::new(HirExpr::Var("local_10".to_string())),
                    ty: u64_ty(),
                }),
            },
        }],
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&hir);

    assert!(
        rendered.contains(
            "local_10 = (uchar *)((unsigned long long)(unsigned long long)local_10 ^ (unsigned long long)local_10);"
        ),
        "{rendered}"
    );
}

#[test]
fn pointer_operand_in_unary_integer_op_renders_explicit_scalar_cast() {
    let hir = HirFunction {
        name: "neg_pointer_like_value".to_string(),
        int_param_offsets: Vec::new(),
        locals: vec![NirBinding {
            name: "local_10".to_string(),
            ty: u8_ptr(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        }],
        return_type: NirType::Unknown,
        body: vec![HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("local_10".to_string()),
            rhs: HirExpr::Cast {
                ty: u8_ptr(),
                expr: Box::new(HirExpr::Unary {
                    op: HirUnaryOp::Neg,
                    expr: Box::new(HirExpr::Var("local_10".to_string())),
                    ty: u64_ty(),
                }),
            },
        }],
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&hir);

    assert!(
        rendered.contains("local_10 = (uchar *)-(unsigned long long)local_10;"),
        "{rendered}"
    );
}

#[test]
fn c_string_literal_escapes_match_the_decoded_bytes() {
    use fission_midend_core::ir::{
        Utf16LiteralPrefix, narrow_string_literal, utf16_string_literal,
    };

    let function = HirFunction::default();
    let ctx = PrintCtx::build_with_profile(&function, PrintProfile::Hir);
    for (name, expected) in [
        (narrow_string_literal("\u{1b}[97m"), r#""\033[97m""#),
        (narrow_string_literal("\0"), r#""\000""#),
        (narrow_string_literal("é"), r#""\303\251""#),
        (narrow_string_literal("\"\\\n\t\r'"), r#""\"\\\n\t\r'""#),
        (narrow_string_literal("\u{1b}7f"), r#""\0337f""#),
        (narrow_string_literal(""), r#""""#),
        (
            utf16_string_literal("\u{1b}éĀ", Utf16LiteralPrefix::WideChar),
            r#"L"\033\351\u0100""#,
        ),
        (
            utf16_string_literal("\0😀", Utf16LiteralPrefix::Char16),
            r#"u"\000\U0001f600""#,
        ),
    ] {
        for expr in [HirExpr::AddressOfGlobal(name.clone()), HirExpr::Var(name)] {
            assert_eq!(print_expr(&expr), expected, "{expr:?}");
            assert_eq!(print_expr_with_ctx(&expr, &ctx), expected, "{expr:?}");
        }
    }
}

#[test]
fn c_string_literal_escapes_cover_subscripts_and_constant_names() {
    let name = fission_midend_core::ir::narrow_string_literal("\u{1b}7");
    let names = HashMap::from([(0x2000, name.clone())]);
    let function = HirFunction::default();
    let mut ctx = PrintCtx::build_with_profile(&function, PrintProfile::Hir);
    ctx.global_names = Some(&names);

    for base in [HirExpr::AddressOfGlobal(name.clone()), HirExpr::Var(name)] {
        let base = Box::new(base);
        let index = Box::new(HirExpr::Const(0, u64_ty()));
        let elem_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let expr = HirExpr::Index {
            base: base.clone(),
            index: index.clone(),
            elem_ty: elem_ty.clone(),
        };
        let lvalue = HirLValue::Index {
            base,
            index,
            elem_ty,
        };
        assert_eq!(print_expr(&expr), r#""\0337"[0]"#);
        assert_eq!(print_expr_with_ctx(&expr, &ctx), r#""\0337"[0]"#);
        assert_eq!(print_lvalue(&lvalue, 0), r#""\0337"[0]"#);
        assert_eq!(print_lvalue_ctx(&lvalue, 0, &ctx), r#""\0337"[0]"#);
    }

    let address = HirExpr::Const(0x2000, u64_ty());
    assert_eq!(print_expr_with_ctx(&address, &ctx), r#""\0337""#);

    let cast = HirExpr::Cast {
        ty: u8_ptr(),
        expr: Box::new(HirExpr::Const(0x2000, u8_ptr())),
    };
    let ctx = PrintCtx {
        profile: PrintProfile::Nir,
        ..ctx
    };
    assert_eq!(print_expr_with_ctx(&cast, &ctx), r#"(uchar *)"\0337""#);

    // An integer constant matching a symbol address inside division stays a
    // plain number instead of printing as the symbol name.
    let mut div_names = HashMap::new();
    div_names.insert(0x1000, "_init".to_string());
    let div_ctx = PrintCtx {
        global_names: Some(&div_names),
        ..ctx
    };
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let div = HirExpr::Binary {
        op: HirBinaryOp::Div,
        lhs: Box::new(HirExpr::Var("x".to_string())),
        rhs: Box::new(HirExpr::Const(0x1000, u32_ty.clone())),
        ty: u32_ty,
    };
    assert_eq!(print_expr_with_ctx(&div, &div_ctx), "x / 4096");
}

#[test]
fn width_minus_shift_count_zero_guard_parenthesizes_low_precedence_count() {
    let count = HirExpr::Binary {
        op: HirBinaryOp::And,
        lhs: Box::new(HirExpr::Var("x".to_string())),
        rhs: Box::new(HirExpr::Const(31, u64_ty())),
        ty: u64_ty(),
    };
    let shift_expr = HirExpr::Binary {
        op: HirBinaryOp::Shr,
        lhs: Box::new(HirExpr::Var("val".to_string())),
        rhs: Box::new(HirExpr::Binary {
            op: HirBinaryOp::Sub,
            lhs: Box::new(HirExpr::Const(32, u64_ty())),
            rhs: Box::new(count),
            ty: u64_ty(),
        }),
        ty: u64_ty(),
    };
    let printed_no_ctx = print_expr_prec(&shift_expr, 0, 0);
    assert!(
        printed_no_ctx.starts_with("(x & 31) == 0 ? 0 :"),
        "expected parenthesized zero-shift guard: {printed_no_ctx}"
    );
    let dummy = HirFunction::default();
    let ctx = PrintCtx::build(&dummy);
    let printed_with_ctx = print_expr_prec_ctx(&shift_expr, 0, 0, &ctx);
    assert!(
        printed_with_ctx.starts_with("(x & 31) == 0 ? 0 :"),
        "expected parenthesized zero-shift guard with ctx: {printed_with_ctx}"
    );
}

#[test]
fn logical_right_shift_casts_signed_left_operand_and_widens_narrow_shift() {
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let i64_ty = NirType::Int {
        bits: 64,
        signed: true,
    };
    let u64_ty = u64_ty();
    // Case 1: RV64 stripped (`long long a2; (a2 << 48) >> 48` where Shl.ty is u64).
    let mut f64_signed = HirFunction {
        name: "f64_signed".into(),
        return_type: i64_ty.clone(),
        ..Default::default()
    };
    f64_signed.params.push(NirBinding {
        name: "a2".into(),
        ty: i64_ty.clone(),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::ParamIndex(0)),
        initializer: None,
    });
    f64_signed.body = vec![HirStmt::Return(
        Some(HirExpr::Binary {
            op: HirBinaryOp::Shr,
            lhs: Box::new(HirExpr::Binary {
                op: HirBinaryOp::Shl,
                lhs: Box::new(HirExpr::Var("a2".into())),
                rhs: Box::new(HirExpr::Const(48, u64_ty.clone())),
                ty: u64_ty.clone(),
            }),
            rhs: Box::new(HirExpr::Const(48, u64_ty.clone())),
            ty: u64_ty.clone(),
        }),
        Default::default(),
    )];
    let printed_s64 = print_hir_function_with_profile(&f64_signed, None, PrintProfile::Hir);
    assert!(
        printed_s64.contains("(unsigned long long)(a2 << 48) >> 48"),
        "expected unsigned cast on signed shift lhs:\n{printed_s64}"
    );

    // Case 2: RV64 with DWARF `int b` (surface override on a 64-bit binding):
    // `(b << 48) >> 48` must widen `b` before shifting by 48.
    let mut f64_narrow = HirFunction {
        name: "f64_narrow".into(),
        return_type: i32_ty.clone(),
        ..Default::default()
    };
    f64_narrow.params.push(NirBinding {
        name: "b".into(),
        ty: i64_ty.clone(),
        surface_type_name: Some("int".into()),
        origin: Some(NirBindingOrigin::ParamIndex(0)),
        initializer: None,
    });
    f64_narrow.body = vec![HirStmt::Return(
        Some(HirExpr::Binary {
            op: HirBinaryOp::Shr,
            lhs: Box::new(HirExpr::Binary {
                op: HirBinaryOp::Shl,
                lhs: Box::new(HirExpr::Var("b".into())),
                rhs: Box::new(HirExpr::Const(48, u64_ty.clone())),
                ty: u64_ty.clone(),
            }),
            rhs: Box::new(HirExpr::Const(48, u64_ty.clone())),
            ty: u64_ty.clone(),
        }),
        Default::default(),
    )];
    let printed_narrow = print_hir_function_with_profile(&f64_narrow, None, PrintProfile::Hir);
    assert!(
        printed_narrow.contains("(unsigned long long)b << 48 >> 48"),
        "expected widened unsigned shift without double cast:\n{printed_narrow}"
    );

    // Case 3: RV32 (`int b; (b << 16) >> 16`).
    let mut f32_signed = HirFunction {
        name: "f32_signed".into(),
        return_type: i32_ty.clone(),
        ..Default::default()
    };
    f32_signed.params.push(NirBinding {
        name: "b".into(),
        ty: i32_ty.clone(),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::ParamIndex(0)),
        initializer: None,
    });
    f32_signed.body = vec![HirStmt::Return(
        Some(HirExpr::Binary {
            op: HirBinaryOp::Shr,
            lhs: Box::new(HirExpr::Binary {
                op: HirBinaryOp::Shl,
                lhs: Box::new(HirExpr::Var("b".into())),
                rhs: Box::new(HirExpr::Const(16, u64_ty.clone())),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
            }),
            rhs: Box::new(HirExpr::Const(16, u64_ty.clone())),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
        }),
        Default::default(),
    )];
    let printed_s32 = print_hir_function_with_profile(&f32_signed, None, PrintProfile::Hir);
    assert!(
        printed_s32.contains("(unsigned int)(b << 16) >> 16"),
        "expected unsigned int cast on signed 32-bit shift lhs:\n{printed_s32}"
    );
}

#[test]
fn bitop_with_pointer_var_does_not_corrupt_member_or_prefixed_identifiers() {
    let field_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let hir = HirFunction {
        name: "bitop_ptr_names".to_string(),
        locals: vec![
            NirBinding {
                name: "p".to_string(),
                ty: u8_ptr(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            },
            NirBinding {
                name: "p_low".to_string(),
                ty: field_ty.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            },
            NirBinding {
                name: "flags".to_string(),
                ty: field_ty.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            },
        ],
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("flags".to_string()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::And,
                    lhs: Box::new(HirExpr::Var("flags".to_string())),
                    rhs: Box::new(HirExpr::FieldAccess {
                        base: Box::new(HirExpr::Var("p".to_string())),
                        offset: 4,
                        field_name: "mask".to_string(),
                        ty: field_ty.clone(),
                    }),
                    ty: field_ty.clone(),
                },
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("flags".to_string()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::And,
                    lhs: Box::new(HirExpr::Var("flags".to_string())),
                    rhs: Box::new(HirExpr::Var("p_low".to_string())),
                    ty: field_ty,
                },
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("p".to_string()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::And,
                    lhs: Box::new(HirExpr::Var("p".to_string())),
                    rhs: Box::new(HirExpr::Var("flags".to_string())),
                    ty: u8_ptr(),
                },
            },
        ],
        ..HirFunction::default()
    };
    let rendered = print_hir_function(&hir);
    assert!(
        rendered.contains("flags & p->mask") || rendered.contains("flags &= p->mask"),
        "must not cast pointer field base as scalar:\n{rendered}"
    );
    assert!(
        !rendered.contains("(unsigned long long)p->mask"),
        "{rendered}"
    );
    assert!(
        !rendered.contains("(unsigned long long)p_low"),
        "{rendered}"
    );
    assert!(
        rendered.contains("(unsigned long long)p & flags"),
        "compound pointer bitop must cast p at AST print time:\n{rendered}"
    );
}

#[test]
fn reading_a_local_through_its_address_keeps_the_address_operator() {
    let bits = HirExpr::Load {
        ptr: Box::new(HirExpr::AddressOfLocal("x".to_string())),
        ty: NirType::Int {
            bits: 32,
            signed: false,
        },
    };
    let function = HirFunction {
        name: "float_bits".to_string(),
        params: vec![NirBinding {
            name: "x".to_string(),
            ty: NirType::Float { bits: 32 },
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        return_type: NirType::Int {
            bits: 32,
            signed: false,
        },
        body: vec![HirStmt::Return(Some(bits), Default::default())],
        ..Default::default()
    };
    let rendered = print_hir_function(&function);
    assert!(rendered.contains("return *(uint *)(&x);"), "{rendered}");
}

#[test]
fn float_typed_constants_render_as_round_tripping_floating_literals() {
    let f64_ty = NirType::Float { bits: 64 };
    let f32_ty = NirType::Float { bits: 32 };
    let cases = [
        // Range-test doubles from cvttsd2si (f64 -2^31-1 and 2^31)
        (
            (-2147483649.0_f64).to_bits() as i64,
            &f64_ty,
            "-2147483649.0",
        ),
        ((2147483648.0_f64).to_bits() as i64, &f64_ty, "2147483648.0"),
        (
            (-9223372036854775808.0_f64).to_bits() as i64,
            &f64_ty,
            "-9.223372036854776e18",
        ),
        (0_i64, &f64_ty, "0.0"),
        (0x8000_0000_0000_0000_u64 as i64, &f64_ty, "-0.0"),
        (0x7ff0_0000_0000_0000_u64 as i64, &f64_ty, "__builtin_inf()"),
        (
            0xfff0_0000_0000_0000_u64 as i64,
            &f64_ty,
            "-__builtin_inf()",
        ),
        (
            0x7ff8_0000_0000_0000_u64 as i64,
            &f64_ty,
            "__builtin_nan(\"\")",
        ),
        (
            0xfff8_0000_0000_0000_u64 as i64,
            &f64_ty,
            "-__builtin_nan(\"\")",
        ),
        (
            0x7ff8_0000_0000_002a_u64 as i64,
            &f64_ty,
            "__builtin_nan(\"0x2a\")",
        ),
        (
            0x7ff0_0000_0000_002a_u64 as i64,
            &f64_ty,
            "__builtin_nans(\"0x2a\")",
        ),
        // Magnitudes whose plain spelling is mostly zeros.
        ((1e300_f64).to_bits() as i64, &f64_ty, "1e300"),
        ((-2.5e-9_f64).to_bits() as i64, &f64_ty, "-2.5e-9"),
        ((1e15_f64).to_bits() as i64, &f64_ty, "1000000000000000.0"),
        ((0.00001_f64).to_bits() as i64, &f64_ty, "0.00001"),
        ((1e30_f32).to_bits() as i64, &f32_ty, "1e30f"),
        ((1.5_f32).to_bits() as i64, &f32_ty, "1.5f"),
        (0_i64, &f32_ty, "0.0f"),
        (0x8000_0000_u32 as i64, &f32_ty, "-0.0f"),
        (0x7f80_0000_u32 as i64, &f32_ty, "__builtin_inff()"),
        (0xffc0_0000_u32 as i64, &f32_ty, "-__builtin_nanf(\"\")"),
    ];
    for (bits, ty, expected) in cases {
        let rendered = print_expr(&HirExpr::Const(bits, ty.clone()));
        assert_eq!(rendered, expected, "bits=0x{:x} ty={ty:?}", bits as u64);
    }

    // Symbol/global names must not replace float-typed bit patterns.
    let hir = HirFunction {
        name: "cmp_float_const".to_string(),
        params: vec![NirBinding {
            name: "x".to_string(),
            ty: f64_ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        body: vec![HirStmt::Return(
            Some(HirExpr::Binary {
                op: HirBinaryOp::Lt,
                lhs: Box::new(HirExpr::Var("x".to_string())),
                rhs: Box::new(HirExpr::Const((2147483648.0_f64).to_bits() as i64, f64_ty)),
                ty: NirType::Bool,
            }),
            Default::default(),
        )],
        ..HirFunction::default()
    };
    let rendered = print_hir_function(&hir);
    assert!(
        rendered.contains("x < 2147483648.0"),
        "expected float literal comparison in:\n{rendered}"
    );
}

#[test]
fn every_statement_and_test_line_maps_to_its_own_instruction() {
    use fission_midend_core::ir::StmtOrigin;
    let ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let var = |name: &str| HirExpr::Var(name.into());
    let assign = |name: &str, value: i64, at: u64| HirStmt::Assign {
        origin: StmtOrigin::at(at),
        lhs: HirLValue::Var(name.into()),
        rhs: HirExpr::Const(value, ty.clone()),
    };
    let lt = |name: &str, bound: i64| HirExpr::Binary {
        op: HirBinaryOp::SLt,
        lhs: Box::new(var(name)),
        rhs: Box::new(HirExpr::Const(bound, ty.clone())),
        ty: NirType::Bool,
    };
    let mut function = HirFunction {
        name: "no_calls".into(),
        return_type: ty.clone(),
        ..Default::default()
    };
    for name in ["a", "i", "j"] {
        function.locals.push(NirBinding {
            name: name.into(),
            ty: ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        });
    }
    function.body = vec![
        assign("a", 1, 0x1000),
        HirStmt::If {
            origin: StmtOrigin::at(0x1004),
            cond: lt("a", 3),
            then_body: vec![assign("a", 2, 0x1008)],
            else_body: vec![assign("a", 4, 0x100c)],
        },
        HirStmt::While {
            origin: StmtOrigin::at(0x1010),
            cond: lt("a", 9),
            body: vec![assign("a", 5, 0x1014)],
        },
        HirStmt::DoWhile {
            origin: StmtOrigin::at(0x101c),
            body: vec![assign("j", 6, 0x1018)],
            cond: lt("j", 2),
        },
        HirStmt::For {
            origin: StmtOrigin::at(0x1024),
            init: Some(Box::new(assign("i", 0, 0x1020))),
            cond: Some(lt("i", 8)),
            update: Some(Box::new(assign("i", 7, 0x1028))),
            body: vec![assign("j", 8, 0x102c)],
        },
        HirStmt::Switch {
            origin: StmtOrigin::at(0x1030),
            expr: var("a"),
            cases: vec![fission_midend_core::ir::HirSwitchCase {
                values: vec![1],
                body: vec![assign("a", 9, 0x1034)],
            }],
            default: vec![],
        },
        HirStmt::Return(Some(var("a")), StmtOrigin::at(0x1038)),
    ];
    let (code, mappings) =
        print_hir_function_with_provenance(&function, None, PrintProfile::Hir, &HashMap::new());
    assert_eq!(
        code,
        print_hir_function_with_profile(&function, None, PrintProfile::Hir),
        "provenance must not change the text"
    );
    let lines: Vec<&str> = code.lines().collect();
    let on_line = |needle: &str| -> Vec<u64> {
        let index = lines
            .iter()
            .position(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("`{needle}` not printed:\n{code}"));
        mappings
            .iter()
            .filter(|mapping| mapping.line_number == index + 1)
            .flat_map(|mapping| mapping.addresses.clone())
            .collect()
    };
    assert_eq!(on_line("a = 1;"), vec![0x1000], "{code}");
    assert_eq!(on_line("if ("), vec![0x1004], "{code}");
    assert_eq!(on_line("a = 2;"), vec![0x1008], "{code}");
    assert_eq!(on_line("a = 4;"), vec![0x100c], "{code}");
    assert_eq!(on_line("while (a"), vec![0x1010], "{code}");
    assert_eq!(on_line("a = 5;"), vec![0x1014], "{code}");
    assert_eq!(on_line("j = 6;"), vec![0x1018], "{code}");
    // The test of a `do` loop prints after its body.
    assert_eq!(on_line("} while ("), vec![0x101c], "{code}");
    // A `for` header holds its init, test and update.
    let mut header = on_line("for (");
    header.sort_unstable();
    assert_eq!(header, vec![0x1020, 0x1024, 0x1028], "{code}");
    assert_eq!(on_line("j = 8;"), vec![0x102c], "{code}");
    assert_eq!(on_line("switch ("), vec![0x1030], "{code}");
    assert_eq!(on_line("a = 9;"), vec![0x1034], "{code}");
    assert_eq!(on_line("return a;"), vec![0x1038], "{code}");
    // No line is claimed twice for one address.
    for mapping in &mappings {
        let mut addresses = mapping.addresses.clone();
        addresses.dedup();
        assert_eq!(addresses, mapping.addresses);
        assert!(mapping.call_site.is_none() && mapping.defined_variables.is_empty());
    }
}

/// A label the last statement of a block -- the target of a `goto` that skips
/// the rest of it -- needs a statement after it in C11: `done: }` does not
/// parse, and a parser that recovers by dropping the function drops it all.
#[test]
fn a_label_last_in_a_block_is_followed_by_an_empty_statement() {
    use super::*;
    let int = NirType::Int {
        bits: 32,
        signed: true,
    };
    let mut function = HirFunction::default();
    let skip = HirStmt::If {
        cond: HirExpr::Var("x".into()),
        then_body: vec![
            HirStmt::Goto("inner".into()),
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("y".into()),
                rhs: HirExpr::Const(1, int.clone()),
            },
            HirStmt::Label("inner".into()),
        ],
        else_body: Vec::new(),
        origin: Default::default(),
    };
    function.body = vec![
        skip,
        HirStmt::Label("kept".into()),
        HirStmt::Return(None, Default::default()),
        HirStmt::Label("outer".into()),
    ];
    for profile in [PrintProfile::Hir, PrintProfile::Nir] {
        let code = print_hir_function_with_profile(&function, None, profile);
        assert!(code.contains("inner: ;\n"), "{code}");
        assert!(code.contains("outer: ;\n"), "{code}");
        assert!(
            code.contains("kept:\n"),
            "a label with a statement after it is unchanged:\n{code}"
        );
    }
}

#[test]
fn signed_compare_preserves_the_sign_of_a_narrow_unsigned_register_view() {
    let int = |bits, signed| NirType::Int { bits, signed };
    let narrow = HirExpr::Cast {
        ty: int(32, false),
        expr: Box::new(HirExpr::Var("wide".into())),
    };
    let cmp = |op| HirExpr::Binary {
        op,
        lhs: Box::new(narrow.clone()),
        rhs: Box::new(HirExpr::Const(0, int(32, true))),
        ty: NirType::Bool,
    };
    let mut function = HirFunction {
        name: "signed_bound".into(),
        params: vec![NirBinding {
            name: "wide".into(),
            ty: int(64, false),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        return_type: NirType::Bool,
        ..Default::default()
    };
    for (op, symbol) in [
        (HirBinaryOp::SLt, "<"),
        (HirBinaryOp::SLe, "<="),
        (HirBinaryOp::SGt, ">"),
        (HirBinaryOp::SGe, ">="),
    ] {
        let expr = cmp(op);
        let expected = format!("(int)(uint)wide {symbol} 0");
        assert_eq!(print_expr(&expr), expected);
        function.body = vec![HirStmt::Return(Some(expr), Default::default())];
        let printed = print_hir_function(&function);
        assert!(printed.contains(&expected), "{printed}");
    }
    // A nonsigned relational opcode must not get the signed reinterpretation.
    assert_eq!(print_expr(&cmp(HirBinaryOp::Ge)), "(uint)wide >= 0");
    // Context knows an unsigned binding's own width even with a bare Var.
    function.body = vec![HirStmt::Return(
        Some(HirExpr::Binary {
            op: HirBinaryOp::SLt,
            lhs: Box::new(HirExpr::Var("wide".into())),
            rhs: Box::new(HirExpr::Const(0, int(64, true))),
            ty: NirType::Bool,
        }),
        Default::default(),
    )];
    let printed = print_hir_function(&function);
    assert!(printed.contains("(long long)wide < 0"), "{printed}");
}

#[test]
fn signed_compare_reads_a_narrower_unsigned_operand_at_the_comparison_width() {
    // p-code `INT_SLESS(INT_ZEXT(b), 5:4)` lowered with the extension left
    // implicit: the HIR operand is a `uchar` under a 32-bit comparison. The
    // signed view must be the comparison's `int` (C zero-extends `b` into
    // it, as the p-code did); `(signed char)b` would sign-extend b >= 0x80.
    let int = |bits, signed| NirType::Int { bits, signed };
    let narrow_cmp = |lhs: HirExpr| HirExpr::Binary {
        op: HirBinaryOp::SLt,
        lhs: Box::new(lhs),
        rhs: Box::new(HirExpr::Const(5, int(32, true))),
        ty: NirType::Bool,
    };
    let function = HirFunction {
        name: "narrow_bound".into(),
        params: vec![NirBinding {
            name: "b".into(),
            ty: int(8, false),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        return_type: NirType::Bool,
        body: vec![HirStmt::Return(
            Some(narrow_cmp(HirExpr::Var("b".into()))),
            Default::default(),
        )],
        ..Default::default()
    };
    let printed = print_hir_function(&function);
    assert!(printed.contains("(int)b < 5"), "{printed}");
    assert!(!printed.contains("signed char"), "{printed}");

    // The context-free printer reaches the same view through a typed node.
    let typed_narrow = HirExpr::Cast {
        ty: int(8, false),
        expr: Box::new(HirExpr::Var("x".into())),
    };
    assert_eq!(print_expr(&narrow_cmp(typed_narrow)), "(int)(uchar)x < 5");

    // Both operands unsigned, different widths: both read at the wider one.
    let mixed = HirExpr::Binary {
        op: HirBinaryOp::SGe,
        lhs: Box::new(HirExpr::Cast {
            ty: int(16, false),
            expr: Box::new(HirExpr::Var("x".into())),
        }),
        rhs: Box::new(HirExpr::Cast {
            ty: int(64, false),
            expr: Box::new(HirExpr::Var("y".into())),
        }),
        ty: NirType::Bool,
    };
    assert_eq!(
        print_expr(&mixed),
        "(long long)(ushort)x >= (long long)(unsigned long long)y"
    );

    // An unsigned constant below the sign bit already prints as a signed
    // literal with the value the p-code reads; one at or above it does not.
    let against = |value| HirExpr::Binary {
        op: HirBinaryOp::SLt,
        lhs: Box::new(HirExpr::Cast {
            ty: int(32, false),
            expr: Box::new(HirExpr::Var("x".into())),
        }),
        rhs: Box::new(HirExpr::Const(value, int(32, false))),
        ty: NirType::Bool,
    };
    assert_eq!(print_expr(&against(5)), "(int)(uint)x < 5");
    assert_eq!(
        print_expr(&against(0xffff_ffff)),
        "(int)(uint)x < (int)4294967295"
    );
}

#[test]
fn signed_compare_casts_nothing_when_the_comparison_width_is_unknown() {
    // A bare variable has no type without its binding, so the context-free
    // printer cannot tell the comparison width and must not guess it from
    // the other operand: `(int)` on a `uint` under a 64-bit comparison would
    // sign-extend a value the p-code zero-extended.
    let int = |bits, signed| NirType::Int { bits, signed };
    let cmp = HirExpr::Binary {
        op: HirBinaryOp::SLt,
        lhs: Box::new(HirExpr::Cast {
            ty: int(32, false),
            expr: Box::new(HirExpr::Var("narrow".into())),
        }),
        rhs: Box::new(HirExpr::Var("wide".into())),
        ty: NirType::Bool,
    };
    assert_eq!(print_expr(&cmp), "(uint)narrow < wide");

    // An untyped constant (the builder's zero for a sign test of an operand
    // it had no type for) has no width of its own: the other operand's is the
    // comparison's. Out of the signed range it needs the view too.
    let sign_test = |value| HirExpr::Binary {
        op: HirBinaryOp::SLt,
        lhs: Box::new(HirExpr::Cast {
            ty: int(32, false),
            expr: Box::new(HirExpr::Var("narrow".into())),
        }),
        rhs: Box::new(HirExpr::Const(value, NirType::Unknown)),
        ty: NirType::Bool,
    };
    assert_eq!(print_expr(&sign_test(0)), "(int)(uint)narrow < 0");
    assert_eq!(
        print_expr(&sign_test(0xffff_ffff)),
        "(int)(uint)narrow < (int)4294967295"
    );
    // Two untyped constants have no width at all.
    let constants = HirExpr::Binary {
        op: HirBinaryOp::SLt,
        lhs: Box::new(HirExpr::Const(0xffff_ffff, NirType::Unknown)),
        rhs: Box::new(HirExpr::Const(0, NirType::Unknown)),
        ty: NirType::Bool,
    };
    assert_eq!(print_expr(&constants), "4294967295 < 0");

    // With the binding the context printer knows the width (64), and reads
    // the narrower operand at it.
    let function = HirFunction {
        name: "known_width".into(),
        params: vec![NirBinding {
            name: "wide".into(),
            ty: int(64, true),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        return_type: NirType::Bool,
        body: vec![HirStmt::Return(Some(cmp), Default::default())],
        ..Default::default()
    };
    let printed = print_hir_function(&function);
    assert!(
        printed.contains("(long long)(uint)narrow < wide"),
        "{printed}"
    );
}

/// `(unsigned __int128)-1` is all 128 bits; the constant widened here is the
/// low 64.
#[test]
fn a_widened_unsigned_constant_is_not_spelled_as_a_negative_number() {
    let u128 = NirType::Int {
        bits: 128,
        signed: false,
    };
    let cast_of = |value, to: &NirType| HirExpr::Cast {
        ty: to.clone(),
        expr: Box::new(HirExpr::Const(value, u64_ty())),
    };
    let cast = |to: &NirType| cast_of(-1, to);
    let hir = HirFunction::default();
    let ctx = PrintCtx::build(&hir);
    for (ty, expected) in [
        (u128, "(unsigned __int128)0xffffffffffffffffULL"),
        (
            NirType::Aggregate {
                size: 32,
                fields: Vec::new(),
            },
            "(undefined32)0xffffffffffffffffULL",
        ),
    ] {
        let expr = cast(&ty);
        assert_eq!(print_expr_prec(&expr, 0, 0), expected);
        assert_eq!(print_expr_prec_ctx(&expr, 0, 0, &ctx), expected);
    }
    assert_eq!(print_expr(&cast(&u64_ty())), "(unsigned long long)-1");
    // The dividend of `cqo; idiv` with a constant in rax.
    let i128 = NirType::Int {
        bits: 128,
        signed: true,
    };
    for (value, expected) in [
        (-7, "(__int128)-7"),
        (i64::MIN, "(__int128)(-9223372036854775807LL - 1)"),
    ] {
        let expr = cast_of(value, &i128);
        assert_eq!(print_expr_prec(&expr, 0, 0), expected);
        assert_eq!(print_expr_prec_ctx(&expr, 0, 0, &ctx), expected);
    }
}

#[test]
fn a_shifted_wide_constant_keeps_its_width() {
    let u128 = NirType::Int {
        bits: 128,
        signed: false,
    };
    let count = NirType::Int {
        bits: 8,
        signed: false,
    };
    let shift = HirExpr::Binary {
        op: HirBinaryOp::Shl,
        lhs: Box::new(HirExpr::Const(0xffff_ffff, u128.clone())),
        rhs: Box::new(HirExpr::Const(64, count)),
        ty: u128,
    };
    assert_eq!(print_expr(&shift), "(unsigned __int128)4294967295 << 64");
}

#[test]
fn narrow_left_shift_is_cast_back_to_its_width() {
    let u16_ty = NirType::Int {
        bits: 16,
        signed: false,
    };
    let u8_ty = NirType::Int {
        bits: 8,
        signed: false,
    };
    let shift16 = HirExpr::Binary {
        op: HirBinaryOp::Shl,
        lhs: Box::new(HirExpr::Cast {
            ty: u16_ty.clone(),
            expr: Box::new(HirExpr::Var("a1".to_string())),
        }),
        rhs: Box::new(HirExpr::Const(8, u8_ty.clone())),
        ty: u16_ty,
    };
    assert_eq!(print_expr(&shift16), "(ushort)((ushort)a1 << 8)");

    let shift8 = HirExpr::Binary {
        op: HirBinaryOp::Shl,
        lhs: Box::new(HirExpr::Var("b".to_string())),
        rhs: Box::new(HirExpr::Const(4, u8_ty.clone())),
        ty: u8_ty.clone(),
    };
    assert_eq!(print_expr(&shift8), "(uchar)(b << 4)");

    let hir = HirFunction::default();
    let ctx = PrintCtx::build(&hir);
    assert_eq!(
        print_expr_prec_ctx(&shift16, 0, 0, &ctx),
        "(ushort)((ushort)a1 << 8)"
    );
    assert_eq!(print_expr_prec_ctx(&shift8, 0, 0, &ctx), "(uchar)(b << 4)");
}

#[test]
fn wide_left_shift_casts_literal_and_guards_width_minus_count() {
    let u64_ty = NirType::Int {
        bits: 64,
        signed: false,
    };
    let u8_ty = NirType::Int {
        bits: 8,
        signed: false,
    };
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let shift64 = HirExpr::Binary {
        op: HirBinaryOp::Shl,
        lhs: Box::new(HirExpr::Const(1, u64_ty.clone())),
        rhs: Box::new(HirExpr::Const(32, u8_ty)),
        ty: u64_ty,
    };
    assert_eq!(print_expr(&shift64), "(unsigned long long)1 << 32");

    let shrd_left = HirExpr::Binary {
        op: HirBinaryOp::Shl,
        lhs: Box::new(HirExpr::Var("a2".to_string())),
        rhs: Box::new(HirExpr::Binary {
            op: HirBinaryOp::Sub,
            lhs: Box::new(HirExpr::Const(32, u32_ty.clone())),
            rhs: Box::new(HirExpr::Var("v1".to_string())),
            ty: u32_ty.clone(),
        }),
        ty: u32_ty,
    };
    assert_eq!(print_expr(&shrd_left), "v1 == 0 ? 0 : a2 << 32 - v1");
    let hir = HirFunction::default();
    let ctx = PrintCtx::build(&hir);
    assert_eq!(
        print_expr_prec_ctx(&shrd_left, 0, 0, &ctx),
        "v1 == 0 ? 0 : a2 << 32 - v1"
    );
}

/// A load, a store and a return move bits. Where the pointee and the object
/// are of different scalar classes, C would convert, so the access names a
/// pointer type that matches the value.
#[test]
fn memory_accesses_across_integer_and_float_copy_bits() {
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let f32_ty = NirType::Float { bits: 32 };
    let pointer = |name: &str, pointee: &NirType| NirBinding {
        name: name.to_string(),
        ty: NirType::Ptr(Box::new(pointee.clone())),
        surface_type_name: None,
        origin: None,
        initializer: None,
    };
    let value = |name: &str, ty: &NirType| NirBinding {
        name: name.to_string(),
        ty: ty.clone(),
        surface_type_name: None,
        origin: None,
        initializer: None,
    };
    let var = |name: &str| Box::new(HirExpr::Var(name.to_string()));
    let load = |name: &str, ty: &NirType| HirExpr::Load {
        ptr: var(name),
        ty: ty.clone(),
    };
    let assign = |lhs: HirLValue, rhs: HirExpr| HirStmt::Assign {
        origin: Default::default(),
        lhs,
        rhs,
    };
    let store = |name: &str, ty: &NirType, rhs: HirExpr| {
        assign(
            HirLValue::Deref {
                ptr: var(name),
                ty: ty.clone(),
            },
            rhs,
        )
    };
    let function = HirFunction {
        name: "bits".to_string(),
        params: vec![
            pointer("ip", &u32_ty),
            pointer("fp", &f32_ty),
            value("x", &f32_ty),
            value("i", &u32_ty),
        ],
        locals: vec![value("a", &u32_ty), value("b", &f32_ty)],
        return_type: u32_ty.clone(),
        body: vec![
            // Stores: a float into integer memory, an integer into float
            // memory, a float constant and a copy between the two.
            store("ip", &u32_ty, HirExpr::Var("x".to_string())),
            store("fp", &f32_ty, HirExpr::Var("i".to_string())),
            store("ip", &u32_ty, HirExpr::Const(0x3f80_0000, f32_ty.clone())),
            store("ip", &u32_ty, load("fp", &u32_ty)),
            assign(
                HirLValue::Index {
                    base: var("ip"),
                    index: Box::new(HirExpr::Const(1, u32_ty.clone())),
                    elem_ty: u32_ty.clone(),
                },
                HirExpr::Var("x".to_string()),
            ),
            // Loads: float memory into an integer, integer memory into a
            // float, and a float read of integer memory.
            assign(HirLValue::Var("a".to_string()), load("fp", &u32_ty)),
            assign(HirLValue::Var("b".to_string()), load("ip", &u32_ty)),
            assign(HirLValue::Var("b".to_string()), load("ip", &f32_ty)),
            // Same class on both sides keeps the plain spelling, and zero is
            // the same bits in both.
            store("fp", &f32_ty, HirExpr::Var("x".to_string())),
            store("ip", &u32_ty, HirExpr::Var("i".to_string())),
            store("fp", &f32_ty, HirExpr::Const(0, u32_ty.clone())),
            assign(HirLValue::Var("a".to_string()), load("ip", &u32_ty)),
            HirStmt::Return(Some(load("fp", &u32_ty)), Default::default()),
        ],
        ..HirFunction::default()
    };

    let rendered = print_hir_function(&function);
    for expected in [
        "*(float *)(ip) = x;",
        "*(uint *)(fp) = i;",
        "*(float *)(ip) = 1.0f;",
        "*(float *)(ip) = *fp;",
        "((float *)(ip))[1] = x;",
        "a = *(uint *)(fp);",
        "b = *(float *)(ip);",
        "*fp = x;",
        "*ip = i;",
        "*fp = 0;",
        "a = *ip;",
        "return *(uint *)(fp);",
    ] {
        assert!(
            rendered.contains(expected),
            "no `{expected}` in\n{rendered}"
        );
    }
    assert_eq!(
        rendered.matches("b = *(float *)(ip);").count(),
        2,
        "{rendered}"
    );
}

#[test]
fn indexing_a_global_steps_by_bytes_whatever_the_global_is_declared_as() {
    let function = HirFunction::default();
    let ctx = PrintCtx::build_with_profile(&function, PrintProfile::Hir);
    let add = |lhs: HirExpr, rhs: HirExpr, op| HirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: u64_ty(),
    };
    let table = || HirExpr::AddressOfGlobal("tbl".to_string());
    let offset = || HirExpr::Var("off".to_string());

    for (expr, expected) in [
        (
            add(table(), offset(), HirBinaryOp::Add),
            "(uint8_t *)&tbl + off",
        ),
        (
            add(offset(), table(), HirBinaryOp::Add),
            "off + (uint8_t *)&tbl",
        ),
        (
            add(table(), offset(), HirBinaryOp::Sub),
            "(uint8_t *)&tbl - off",
        ),
    ] {
        assert_eq!(print_expr(&expr), expected, "{expr:?}");
        assert_eq!(print_expr_with_ctx(&expr, &ctx), expected, "{expr:?}");
    }
    assert_eq!(print_expr(&table()), "&tbl");
}

#[test]
fn indexing_a_local_steps_by_bytes_whatever_the_local_is_declared_as() {
    let function = HirFunction::default();
    let ctx = PrintCtx::build_with_profile(&function, PrintProfile::Hir);
    let add = |lhs: HirExpr, rhs: HirExpr, op| HirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: u64_ty(),
    };
    let local = || HirExpr::AddressOfLocal("v1".to_string());
    let offset = || HirExpr::Var("off".to_string());

    for (expr, expected) in [
        (
            add(local(), offset(), HirBinaryOp::Add),
            "(uint8_t *)&v1 + off",
        ),
        (
            add(offset(), local(), HirBinaryOp::Add),
            "off + (uint8_t *)&v1",
        ),
        (
            add(local(), offset(), HirBinaryOp::Sub),
            "(uint8_t *)&v1 - off",
        ),
    ] {
        assert_eq!(print_expr(&expr), expected, "{expr:?}");
        assert_eq!(print_expr_with_ctx(&expr, &ctx), expected, "{expr:?}");
    }
    assert_eq!(print_expr(&local()), "&v1");
}
