use super::super::{
    HirBinaryOp, HirExpr, HirFunction, HirLValue, HirStmt, MlilPreviewOptions, NirBinding,
    NirBindingOrigin, NirType, PrintProfile, SWITCH_FALLTHROUGH_SENTINEL,
    render_hir_function_with_provenance,
};
use super::walk::{Case, LoopKind, Stmt, lower};
use super::*;
use fission_midend_core::ir::HirSwitchCase;

fn int(bits: u32, signed: bool) -> NirType {
    NirType::Int { bits, signed }
}

fn var(name: &str) -> HirExpr {
    HirExpr::Var(name.into())
}

fn konst(value: i64) -> HirExpr {
    HirExpr::Const(value, int(32, true))
}

fn call(target: &str) -> HirExpr {
    HirExpr::Call {
        origin: None,
        target: target.into(),
        args: vec![],
        ty: int(32, true),
    }
}

fn assign(name: &str, rhs: HirExpr) -> HirStmt {
    HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.into()),
        rhs,
    }
}

fn binding(name: &str, ty: NirType, origin: NirBindingOrigin) -> NirBinding {
    NirBinding {
        name: name.into(),
        ty,
        surface_type_name: None,
        origin: Some(origin),
        initializer: None,
    }
}

fn sample_function() -> HirFunction {
    let mut function = HirFunction {
        name: "sample".into(),
        return_type: int(32, true),
        ..Default::default()
    };
    function
        .params
        .push(binding("n", int(32, true), NirBindingOrigin::ParamIndex(0)));
    function.locals.push(binding(
        "acc",
        int(32, true),
        NirBindingOrigin::StackOffset(-8),
    ));
    function.body = vec![
        assign("acc", konst(0)),
        HirStmt::While {
            origin: Default::default(),
            cond: HirExpr::Binary {
                op: HirBinaryOp::SLt,
                lhs: Box::new(var("acc")),
                rhs: Box::new(var("n")),
                ty: NirType::Bool,
            },
            body: vec![assign("acc", call("step"))],
        },
        HirStmt::Return(Some(var("acc")), Default::default()),
    ];
    function
}

#[test]
fn c_is_the_default_language() {
    assert_eq!(OutputLanguage::default(), OutputLanguage::C);
    assert_eq!(
        MlilPreviewOptions::default().output_language,
        OutputLanguage::C
    );
}

#[test]
fn language_names_round_trip_through_the_flag_and_the_json_spelling() {
    for language in OutputLanguage::ALL {
        assert_eq!(OutputLanguage::parse(language.as_str()), Some(language));
        let json = serde_json::to_string(&language).expect("serialize");
        assert_eq!(json, format!("\"{}\"", language.as_str()));
    }
    assert_eq!(OutputLanguage::parse("C"), None);
    assert_eq!(OutputLanguage::parse("golang"), None);
}

#[test]
fn render_options_without_a_language_field_deserialize_as_c() {
    // Options serialized before the field existed (the subprocess worker
    // protocol carries them as JSON) must still mean C.
    let mut value = serde_json::to_value(MlilPreviewOptions::default()).expect("serialize");
    value
        .as_object_mut()
        .expect("object")
        .remove("output_language");
    let options: MlilPreviewOptions = serde_json::from_value(value).expect("deserialize");
    assert_eq!(options.output_language, OutputLanguage::C);
}

#[test]
fn c_backend_is_byte_identical_to_the_printer_it_wraps() {
    let function = sample_function();
    let options = MlilPreviewOptions::default();
    let definitions = HashMap::from([("acc".to_string(), 0x1000u64)]);
    let expected = render_hir_function_with_provenance(
        &function,
        &options,
        None,
        PrintProfile::Hir,
        &definitions,
    );
    let rendered = render_final_surface_of_tree(&function, &options, None, &definitions)
        .expect("C is available");
    assert_eq!(rendered, expected);
}

#[test]
fn a_language_this_build_cannot_print_is_an_error_not_c() {
    let function = sample_function();
    for language in OutputLanguage::ALL {
        let options = MlilPreviewOptions {
            output_language: language,
            ..Default::default()
        };
        let rendered = render_final_surface_of_tree(&function, &options, None, &HashMap::new());
        if output_language_available(language) {
            assert!(rendered.is_ok(), "{language:?}");
        } else {
            assert_eq!(
                rendered,
                Err(RenderSurfaceError::Unsupported(UnsupportedOutputLanguage(
                    language
                )))
            );
        }
    }
}

#[test]
fn break_and_continue_name_the_scope_they_leave() {
    // while (a) { switch (x) { case 1: break; } if (b) continue; for (;;) { break; } }
    let body = vec![HirStmt::While {
        origin: Default::default(),
        cond: var("a"),
        body: vec![
            HirStmt::Switch {
                origin: Default::default(),
                expr: var("x"),
                cases: vec![HirSwitchCase {
                    values: vec![1],
                    body: vec![HirStmt::Break],
                }],
                default: vec![],
            },
            HirStmt::If {
                origin: Default::default(),
                cond: var("b"),
                then_body: vec![HirStmt::Continue],
                else_body: vec![],
            },
            HirStmt::For {
                origin: Default::default(),
                init: None,
                cond: None,
                update: None,
                body: vec![HirStmt::Break],
            },
        ],
    }];
    let lowered = lower(&body);
    assert_eq!(lowered.scope_count, 3);
    let [
        Stmt::Loop {
            id: outer, body, ..
        },
    ] = lowered.body.as_slice()
    else {
        panic!("{:?}", lowered.body);
    };
    let [
        Stmt::Switch {
            id: switch, cases, ..
        },
        Stmt::If { then_body, .. },
        Stmt::Loop {
            id: inner,
            body: inner_body,
            ..
        },
    ] = body.as_slice()
    else {
        panic!("{body:?}");
    };
    // `break` in a case leaves the switch, not the loop around it.
    assert_eq!(cases[0].body, vec![Stmt::Break(*switch)]);
    // `continue` skips the switch and names the loop.
    assert_eq!(then_body, &vec![Stmt::Continue(*outer)]);
    assert_eq!(inner_body, &vec![Stmt::Break(*inner)]);
    assert!(outer != switch && switch != inner && outer != inner);
}

#[test]
fn continue_inside_a_switch_names_the_enclosing_loop() {
    let body = vec![HirStmt::DoWhile {
        origin: Default::default(),
        body: vec![HirStmt::Switch {
            origin: Default::default(),
            expr: var("x"),
            cases: vec![HirSwitchCase {
                values: vec![0],
                body: vec![HirStmt::Continue],
            }],
            default: vec![HirStmt::Break],
        }],
        cond: var("c"),
    }];
    let lowered = lower(&body);
    let [
        Stmt::Loop {
            id: loop_id,
            kind: LoopKind::DoWhile(_),
            body,
        },
    ] = lowered.body.as_slice()
    else {
        panic!("{:?}", lowered.body);
    };
    let [
        Stmt::Switch {
            id: switch_id,
            cases,
            default: Some(default),
            ..
        },
    ] = body.as_slice()
    else {
        panic!("{body:?}");
    };
    assert_eq!(cases[0].body, vec![Stmt::Continue(*loop_id)]);
    assert_eq!(default, &vec![Stmt::Break(*switch_id)]);
}

#[test]
fn a_case_ending_in_a_goto_to_the_next_case_falls_through() {
    // case 1: f(); goto L2;   case 2: L2: g();   default: h();
    let body = vec![HirStmt::Switch {
        origin: Default::default(),
        expr: var("x"),
        cases: vec![
            HirSwitchCase {
                values: vec![1],
                body: vec![
                    HirStmt::Expr(call("f"), Default::default()),
                    HirStmt::Goto("L2".into()),
                ],
            },
            HirSwitchCase {
                values: vec![2],
                body: vec![
                    HirStmt::Label("L2".into()),
                    HirStmt::Expr(call("g"), Default::default()),
                ],
            },
        ],
        default: vec![HirStmt::Expr(call("h"), Default::default())],
    }];
    let lowered = lower(&body);
    let [Stmt::Switch { cases, default, .. }] = lowered.body.as_slice() else {
        panic!("{:?}", lowered.body);
    };
    assert_eq!(
        cases,
        &vec![
            Case {
                values: vec![1],
                body: vec![Stmt::Expr(call("f"))],
                falls_through: true,
            },
            // The label's only `goto` became the fall-through, so the label
            // goes too.
            Case {
                values: vec![2],
                body: vec![Stmt::Expr(call("g"))],
                falls_through: false,
            },
        ]
    );
    assert_eq!(default, &Some(vec![Stmt::Expr(call("h"))]));
}

#[test]
fn the_fall_through_sentinel_falls_only_when_a_clause_follows() {
    let sentinel = || HirStmt::Goto(SWITCH_FALLTHROUGH_SENTINEL.into());
    let body = vec![HirStmt::Switch {
        origin: Default::default(),
        expr: var("x"),
        cases: vec![
            HirSwitchCase {
                values: vec![1],
                body: vec![HirStmt::Expr(call("f"), Default::default()), sentinel()],
            },
            HirSwitchCase {
                values: vec![2],
                body: vec![HirStmt::Expr(call("g"), Default::default()), sentinel()],
            },
        ],
        default: vec![],
    }];
    let lowered = lower(&body);
    let [Stmt::Switch { cases, default, .. }] = lowered.body.as_slice() else {
        panic!("{:?}", lowered.body);
    };
    assert!(cases[0].falls_through);
    // Last clause, empty default: nothing to fall into, so it leaves.
    assert!(!cases[1].falls_through);
    assert_eq!(cases[1].body, vec![Stmt::Expr(call("g"))]);
    assert_eq!(default, &None);
}

#[test]
fn a_goto_to_another_label_is_kept_and_so_is_its_label() {
    let body = vec![
        HirStmt::Label("unused".into()),
        HirStmt::If {
            origin: Default::default(),
            cond: var("c"),
            then_body: vec![HirStmt::Goto("out".into())],
            else_body: vec![],
        },
        HirStmt::Expr(call("f"), Default::default()),
        HirStmt::Label("out".into()),
        HirStmt::Return(None, Default::default()),
    ];
    let lowered = lower(&body);
    assert_eq!(
        lowered.body,
        vec![
            Stmt::If {
                cond: var("c"),
                then_body: vec![Stmt::Goto("out".into())],
                else_body: vec![],
            },
            Stmt::Expr(call("f")),
            Stmt::Label("out".into()),
            Stmt::Return(None),
        ]
    );
}

#[test]
fn lowering_keeps_every_statement_once_and_in_order() {
    // A for loop's init runs before its scope opens and its update inside it.
    let body = vec![
        HirStmt::For {
            origin: Default::default(),
            init: Some(Box::new(assign("i", konst(0)))),
            cond: Some(var("c")),
            update: Some(Box::new(HirStmt::Expr(call("next"), Default::default()))),
            body: vec![
                HirStmt::Expr(call("work"), Default::default()),
                HirStmt::Continue,
            ],
        },
        HirStmt::Break,
    ];
    let lowered = lower(&body);
    assert_eq!(
        lowered.body,
        vec![
            Stmt::Loop {
                id: 0,
                kind: LoopKind::For {
                    init: vec![Stmt::Assign {
                        lhs: HirLValue::Var("i".into()),
                        rhs: konst(0),
                    }],
                    cond: Some(var("c")),
                    update: vec![Stmt::Expr(call("next"))],
                },
                body: vec![Stmt::Expr(call("work")), Stmt::Continue(0)],
            },
            Stmt::StrayJump("break"),
        ]
    );
}

#[test]
fn explicit_vector_types_print_the_lane_shape_or_refuse_scalar_languages() {
    use fission_midend_core::vector::{LaneType, VectorType};
    let ty = NirType::Vector(VectorType::new(LaneType::F32, 4).unwrap());
    let function = HirFunction {
        name: "vector_identity".into(),
        return_type: ty.clone(),
        params: vec![binding("x", ty, NirBindingOrigin::ParamIndex(0))],
        body: vec![HirStmt::Return(Some(var("x")), Default::default())],
        ..Default::default()
    };
    let definitions = HashMap::new();
    let options = MlilPreviewOptions::default();
    let (code, _) = render_final_surface_of_tree(&function, &options, None, &definitions).unwrap();
    assert!(
        code.contains("float __attribute__((vector_size(16)))"),
        "{code}"
    );
    assert!(!code.contains("undefined16"), "{code}");
    for language in [
        OutputLanguage::Go,
        OutputLanguage::Rust,
        OutputLanguage::Python,
        OutputLanguage::LlvmIr,
    ] {
        let options = MlilPreviewOptions {
            output_language: language,
            ..Default::default()
        };
        assert_eq!(
            render_final_surface_of_tree(&function, &options, None, &definitions),
            Err(RenderSurfaceError::Unsupported(UnsupportedOutputLanguage(
                language
            )))
        );
    }
}
