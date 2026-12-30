//! Go emitter: one test per lowering rule, plus effect parity with C.

use super::super::{
    HirBinaryOp, HirExpr, HirFunction, HirLValue, HirStmt, MlilPreviewOptions, NirBinding,
    NirBindingOrigin, NirType,
};
use super::render_final_surface_of_tree;
use super::{OutputLanguage, go};
use fission_midend_core::ir::HirSwitchCase;
use std::collections::HashMap;

fn int(bits: u32, signed: bool) -> NirType {
    NirType::Int { bits, signed }
}

fn var(name: &str) -> HirExpr {
    HirExpr::Var(name.into())
}

fn c32(value: i64) -> HirExpr {
    HirExpr::Const(value, int(32, true))
}

fn call(target: &str, args: Vec<HirExpr>) -> HirExpr {
    HirExpr::Call {
        origin: None,
        target: target.into(),
        args,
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

fn bin(op: HirBinaryOp, lhs: HirExpr, rhs: HirExpr, ty: NirType) -> HirExpr {
    HirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty,
    }
}

fn function(body: Vec<HirStmt>) -> HirFunction {
    let mut function = HirFunction {
        name: "f".into(),
        return_type: int(32, true),
        is_64bit: true,
        ..Default::default()
    };
    function.params.push(NirBinding {
        name: "n".into(),
        ty: int(32, true),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::ParamIndex(0)),
        initializer: None,
    });
    function.params.push(NirBinding {
        name: "p".into(),
        ty: NirType::Ptr(Box::new(int(32, true))),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::ParamIndex(1)),
        initializer: None,
    });
    function.locals.push(NirBinding {
        name: "x".into(),
        ty: int(32, true),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::StackOffset(-8)),
        initializer: None,
    });
    function.locals.push(NirBinding {
        name: "u".into(),
        ty: int(32, false),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::StackOffset(-12)),
        initializer: None,
    });
    function.body = body;
    function
}

fn go(body: Vec<HirStmt>) -> String {
    go::render(&function(body), &MlilPreviewOptions::default())
}

fn c(body: Vec<HirStmt>) -> String {
    render_final_surface_of_tree(
        &function(body),
        &MlilPreviewOptions::default(),
        None,
        &HashMap::new(),
    )
    .expect("C")
    .0
}

/// Call targets in the order the text spells them, from `{` of the body on.
/// The function definition, without the `//fission:extern` lines above it.
fn definition(text: &str) -> &str {
    let start = text
        .find("\nfunc ")
        .or_else(|| text.rfind("\n{\n"))
        .unwrap_or(0);
    &text[start..]
}

fn calls_in_order(text: &str, names: &[&str]) -> Vec<String> {
    let body = definition(text);
    let mut found = Vec::new();
    let mut index = 0;
    while index < body.len() {
        let rest = &body[index..];
        let hit = names
            .iter()
            .filter_map(|name| {
                let needle = format!("{name}(");
                rest.find(&needle).map(|at| (at, *name))
            })
            .min();
        let Some((at, name)) = hit else {
            break;
        };
        let before = body[..index + at].chars().last();
        if !before.is_some_and(|ch| ch.is_alphanumeric() || ch == '_') {
            found.push(name.to_string());
        }
        index += at + name.len() + 1;
    }
    found
}

#[test]
fn the_go_backend_is_selected_by_the_render_options() {
    let options = MlilPreviewOptions {
        output_language: OutputLanguage::Go,
        ..Default::default()
    };
    let (text, mappings) =
        render_final_surface_of_tree(&function(vec![]), &options, None, &HashMap::new())
            .expect("go");
    assert!(
        text.contains("func f(n int32, p unsafe.Pointer) int32 {"),
        "{text}"
    );
    assert!(mappings.is_empty());
}

#[test]
fn locals_are_declared_at_the_top_and_marked_used() {
    let text = go(vec![HirStmt::Return(Some(var("x")), Default::default())]);
    let declared = text.find("var x int32").expect(&text);
    assert!(text.contains("_, _ = x, u"), "{text}");
    assert!(declared < text.find("return x").expect(&text));
}

#[test]
fn every_operand_is_converted_to_the_type_c_computes_in() {
    // x = u + n: C converts both to unsigned int; the result goes into int.
    let text = go(vec![assign(
        "x",
        bin(HirBinaryOp::Add, var("u"), var("n"), int(32, false)),
    )]);
    assert!(text.contains("x = int32(u + uint32(n))"), "{text}");
}

#[test]
fn logical_and_arithmetic_shifts_read_the_operand_unsigned_and_signed() {
    let text = go(vec![
        assign(
            "x",
            bin(HirBinaryOp::Shr, var("x"), var("n"), int(32, true)),
        ),
        assign("u", bin(HirBinaryOp::Sar, var("u"), c32(3), int(32, false))),
    ]);
    assert!(text.contains("x = int32(uint32(x) >> uint64(n))"), "{text}");
    assert!(text.contains("u = uint32(int32(u) >> 3)"), "{text}");
}

#[test]
fn pointer_arithmetic_scales_by_the_pointee_like_c() {
    // p + n with p an int*: the C print moves 4*n bytes.
    let text = go(vec![HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(bin(
                HirBinaryOp::Add,
                var("p"),
                var("n"),
                NirType::Ptr(Box::new(int(32, true))),
            )),
            ty: int(32, true),
        },
        rhs: c32(7),
    }]);
    assert!(
        text.contains("*(*int32)(unsafe.Add(p, int64(n)*4)) = 7"),
        "{text}"
    );
}

#[test]
fn an_integer_node_steps_a_pointer_by_bytes() {
    // p + n under an integer node counts bytes, as the C print casts p.
    let text = go(vec![HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(bin(HirBinaryOp::Add, var("p"), var("n"), int(64, false))),
            ty: int(32, true),
        },
        rhs: c32(7),
    }]);
    assert!(
        text.contains("*(*int32)(unsafe.Add(p, int64(n))) = 7"),
        "{text}"
    );
}

#[test]
fn a_byte_pointer_node_steps_a_pointer_by_bytes() {
    // p + n under a `void *` node counts bytes, as the C print casts p.
    let step = NirType::Ptr(Box::new(NirType::Unknown));
    let text = go(vec![HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(bin(HirBinaryOp::Add, var("p"), var("n"), step)),
            ty: int(32, true),
        },
        rhs: c32(7),
    }]);
    assert!(
        text.contains("*(*int32)(unsafe.Add(p, int64(n))) = 7"),
        "{text}"
    );
}

#[test]
fn a_ternary_assignment_is_an_if_and_a_nested_one_a_function_literal() {
    let select = HirExpr::Select {
        cond: Box::new(var("n")),
        then_expr: Box::new(call("a", vec![])),
        else_expr: Box::new(call("b", vec![])),
        ty: int(32, true),
    };
    let text = go(vec![
        assign("x", select.clone()),
        HirStmt::Expr(call("g", vec![select]), Default::default()),
    ]);
    assert!(
        text.contains("if n != 0 {\n        x = a()\n    } else {\n        x = b()\n    }"),
        "{text}"
    );
    assert!(
        text.contains("g(func() int32 { if n != 0 { return a() }; return b() }())"),
        "{text}"
    );
}

#[test]
fn while_do_and_for_all_become_for() {
    let text = go(vec![
        HirStmt::While {
            origin: Default::default(),
            cond: var("n"),
            body: vec![HirStmt::Expr(call("w", vec![]), Default::default())],
        },
        HirStmt::DoWhile {
            origin: Default::default(),
            body: vec![
                HirStmt::If {
                    origin: Default::default(),
                    cond: var("x"),
                    then_body: vec![HirStmt::Continue],
                    else_body: vec![],
                },
                HirStmt::Expr(call("d", vec![]), Default::default()),
            ],
            cond: var("u"),
        },
        HirStmt::For {
            origin: Default::default(),
            init: Some(Box::new(assign("x", c32(0)))),
            cond: Some(bin(HirBinaryOp::SLt, var("x"), var("n"), NirType::Bool)),
            update: Some(Box::new(assign(
                "x",
                bin(HirBinaryOp::Add, var("x"), c32(1), int(32, true)),
            ))),
            body: vec![HirStmt::Expr(call("b", vec![]), Default::default())],
        },
    ]);
    assert!(text.contains("for n != 0 {"), "{text}");
    // `continue` in a `do` must still test the condition.
    assert!(text.contains("goto fission_continue_1"), "{text}");
    assert!(
        text.contains("fission_continue_1:\n        if !(u != 0) {\n            break\n        }"),
        "{text}"
    );
    assert!(
        text.contains("x = 0\n    for ; x < n; x = x + 1 {"),
        "{text}"
    );
    assert!(!text.contains("while") && !text.contains(" do "), "{text}");
}

#[test]
fn a_case_that_falls_into_the_next_says_fallthrough() {
    let text = go(vec![HirStmt::Switch {
        origin: Default::default(),
        expr: var("n"),
        cases: vec![
            HirSwitchCase {
                values: vec![1, 2],
                body: vec![
                    HirStmt::Expr(call("a", vec![]), Default::default()),
                    HirStmt::Goto(crate::render::SWITCH_FALLTHROUGH_SENTINEL.into()),
                ],
            },
            HirSwitchCase {
                values: vec![3],
                body: vec![
                    HirStmt::Expr(call("b", vec![]), Default::default()),
                    HirStmt::Break,
                ],
            },
        ],
        default: vec![HirStmt::Expr(call("c", vec![]), Default::default())],
    }]);
    assert!(
        text.contains("case 1, 2:\n        a()\n        fallthrough\n    case 3:"),
        "{text}"
    );
    assert!(text.contains("default:\n        c()"), "{text}");
}

#[test]
fn a_goto_that_stays_out_of_blocks_is_kept() {
    let text = go(vec![
        HirStmt::If {
            origin: Default::default(),
            cond: var("n"),
            then_body: vec![HirStmt::Goto("done".into())],
            else_body: vec![],
        },
        HirStmt::Expr(call("work", vec![]), Default::default()),
        HirStmt::Label("done".into()),
        HirStmt::Return(Some(c32(0)), Default::default()),
    ]);
    assert!(text.contains("goto done"), "{text}");
    assert!(text.contains("\ndone:\n"), "{text}");
    assert!(!text.contains("fission_state"), "{text}");
}

#[test]
fn a_goto_into_a_block_turns_the_function_into_a_state_machine() {
    // goto inside; ... if (n) { inside: work(); }
    let body = vec![
        HirStmt::Goto("inside".into()),
        HirStmt::If {
            origin: Default::default(),
            cond: var("n"),
            then_body: vec![
                HirStmt::Label("inside".into()),
                HirStmt::Expr(call("work", vec![]), Default::default()),
            ],
            else_body: vec![],
        },
        HirStmt::Return(Some(c32(1)), Default::default()),
    ];
    let text = go(body.clone());
    assert!(text.contains("var fission_state int"), "{text}");
    assert!(text.contains("switch fission_state {"), "{text}");
    assert!(!text.contains("goto"), "{text}");
    // Still exactly one call to `work`, one `return 1`.
    assert_eq!(definition(&text).matches("work()").count(), 1, "{text}");
    assert_eq!(definition(&text).matches("return 1").count(), 1, "{text}");
    let _ = c(body);
}

#[test]
fn calls_keep_their_count_and_order_against_the_c_print() {
    let body = vec![
        assign("x", call("first", vec![call("inner", vec![])])),
        HirStmt::If {
            origin: Default::default(),
            cond: bin(
                HirBinaryOp::Eq,
                call("second", vec![]),
                c32(0),
                NirType::Bool,
            ),
            then_body: vec![HirStmt::Expr(
                call("third", vec![var("x")]),
                Default::default(),
            )],
            else_body: vec![HirStmt::Return(
                Some(call("fourth", vec![])),
                Default::default(),
            )],
        },
        HirStmt::While {
            origin: Default::default(),
            cond: call("fifth", vec![]),
            body: vec![HirStmt::Expr(call("sixth", vec![]), Default::default())],
        },
        HirStmt::Return(Some(var("x")), Default::default()),
    ];
    let names = [
        "first", "inner", "second", "third", "fourth", "fifth", "sixth",
    ];
    let c_calls = calls_in_order(&c(body.clone()), &names);
    let go_calls = calls_in_order(&go(body), &names);
    assert_eq!(c_calls.len(), 7, "{c_calls:?}");
    assert_eq!(go_calls, c_calls);
}

#[test]
fn a_function_whose_end_is_reachable_returns_a_marked_zero() {
    let text = go(vec![HirStmt::Expr(
        call("work", vec![]),
        Default::default(),
    )]);
    assert!(
        text.contains(&format!("return 0 {}", go::SYNTHETIC_RETURN_MARKER)),
        "{text}"
    );
    let ends = go(vec![HirStmt::Return(Some(c32(2)), Default::default())]);
    assert!(!ends.contains(go::SYNTHETIC_RETURN_MARKER), "{ends}");
}

#[test]
fn callees_and_globals_are_listed_for_whoever_builds_the_output() {
    let text = go(vec![
        assign("g_counter", call("helper", vec![var("n"), var("p")])),
        HirStmt::Return(Some(var("g_counter")), Default::default()),
    ]);
    assert!(
        text.contains("//fission:extern func helper(a0 int32, a1 unsafe.Pointer) int32"),
        "{text}"
    );
    assert!(
        text.contains("//fission:extern var g_counter uint64"),
        "{text}"
    );
}

#[test]
fn string_literals_are_nul_terminated_go_strings() {
    let text = go(vec![HirStmt::Expr(
        call(
            "puts",
            vec![HirExpr::AddressOfGlobal("\"hi\\n\\u{1}\\\"\"".into())],
        ),
        Default::default(),
    )]);
    assert!(
        text.contains("unsafe.StringData(\"hi\\n\\x01\\\"\\x00\")"),
        "{text}"
    );
}

/// The header asks for `import "math"` only for code that names the
/// package: text inside a string literal, escaped quotes included, does not.
#[test]
fn math_inside_a_string_literal_does_not_need_the_math_import() {
    let text = go(vec![HirStmt::Expr(
        call(
            "puts",
            vec![HirExpr::AddressOfGlobal(
                "\"say \\\"math.Inf(1)\\\" math.Pi\"".into(),
            )],
        ),
        Default::default(),
    )]);
    assert!(text.contains("math.Inf(1)"), "{text}");
    assert!(text.contains("needs import \"unsafe\"."), "{text}");
}

/// A UTF-16 literal is its code units in memory, two bytes each, with a
/// zero code unit at the end -- not the narrow bytes of its text.
#[test]
fn utf16_string_literals_are_their_code_units() {
    let text = go(vec![HirStmt::Expr(
        call(
            "GetEnvironmentVariableW",
            vec![HirExpr::AddressOfGlobal("L\"p\u{e9}\"".into())],
        ),
        Default::default(),
    )]);
    assert!(
        text.contains("unsafe.StringData(\"p\\x00\\xe9\\x00\\x00\\x00\")"),
        "{text}"
    );
}

#[test]
fn go_keywords_and_spelled_names_are_renamed() {
    assert_eq!(go::ident("type"), "type_");
    assert_eq!(go::ident("unsafe"), "unsafe_");
    assert_eq!(go::ident("int32"), "int32_");
    assert_eq!(go::ident("counter"), "counter");
}

#[test]
fn a_signed_division_reads_a_pointer_signed() {
    let quotient = bin(
        HirBinaryOp::Div,
        var("p"),
        HirExpr::Const(4, int(64, true)),
        int(64, true),
    );
    let text = go(vec![assign("x", quotient)]);
    let line = text
        .lines()
        .find(|line| line.contains("x = "))
        .unwrap_or("");
    assert!(
        line.contains("int64(") && !line.contains("uint64("),
        "{text}"
    );
}
