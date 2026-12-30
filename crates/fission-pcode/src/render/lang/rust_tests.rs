//! Rust emitter: one test per lowering rule (each goto shape included), plus
//! effect parity with C.

use super::super::{
    HirBinaryOp, HirExpr, HirFunction, HirLValue, HirStmt, MlilPreviewOptions, NirBinding,
    NirBindingOrigin, NirType,
};
use super::render_final_surface_of_tree;
use super::{OutputLanguage, rust};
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

fn call(target: &str) -> HirExpr {
    HirExpr::Call {
        origin: None,
        target: target.into(),
        args: vec![],
        ty: int(32, true),
    }
}

fn run(target: &str) -> HirStmt {
    HirStmt::Expr(call(target), Default::default())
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
    let binding = |name: &str, ty: NirType, origin| NirBinding {
        name: name.into(),
        ty,
        surface_type_name: None,
        origin: Some(origin),
        initializer: None,
    };
    HirFunction {
        name: "f".into(),
        return_type: int(32, true),
        is_64bit: true,
        params: vec![
            binding("n", int(32, true), NirBindingOrigin::ParamIndex(0)),
            binding(
                "p",
                NirType::Ptr(Box::new(int(16, false))),
                NirBindingOrigin::ParamIndex(1),
            ),
        ],
        locals: vec![
            binding("x", int(32, true), NirBindingOrigin::StackOffset(-8)),
            binding("u", int(64, false), NirBindingOrigin::StackOffset(-16)),
        ],
        body,
        ..Default::default()
    }
}

fn rust(body: Vec<HirStmt>) -> String {
    rust::render(&function(body), &MlilPreviewOptions::default())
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

/// The function definition, without the extern block above it.
fn definition(text: &str) -> &str {
    let start = text
        .find("pub unsafe extern \"C\" fn ")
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
            .filter_map(|name| rest.find(&format!("{name}(")).map(|at| (at, *name)))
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

/// `text` with whitespace runs collapsed, so a test can match a shape
/// without spelling the indentation.
fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn the_rust_backend_is_selected_by_the_render_options() {
    let options = MlilPreviewOptions {
        output_language: OutputLanguage::Rust,
        ..Default::default()
    };
    let (text, _) =
        render_final_surface_of_tree(&function(vec![]), &options, None, &HashMap::new())
            .expect("rust");
    assert!(
        text.contains("pub unsafe extern \"C\" fn f(mut n: i32, mut p: *mut u8) -> i32 {"),
        "{text}"
    );
}

#[test]
fn a_forward_goto_leaves_a_labeled_block_that_ends_at_its_label() {
    let text = rust(vec![
        HirStmt::If {
            origin: Default::default(),
            cond: var("n"),
            then_body: vec![HirStmt::Goto("out".into())],
            else_body: vec![],
        },
        run("work"),
        HirStmt::Label("out".into()),
        HirStmt::Return(Some(c32(0)), Default::default()),
    ]);
    assert!(
        flat(&text).contains("'g_out: { if n != 0 { break 'g_out; } work(); } return 0i32;"),
        "{text}"
    );
}

#[test]
fn a_backward_goto_restarts_a_loop_that_begins_at_its_label() {
    let text = rust(vec![
        HirStmt::Label("again".into()),
        run("work"),
        HirStmt::If {
            origin: Default::default(),
            cond: var("n"),
            then_body: vec![HirStmt::Goto("again".into())],
            else_body: vec![],
        },
        HirStmt::Return(Some(c32(0)), Default::default()),
    ]);
    assert!(
        flat(&text).contains(
            "'b_again: loop { work(); if n != 0 { continue 'b_again; } break 'b_again; } return 0i32;"
        ),
        "{text}"
    );
}

#[test]
fn crossing_forward_blocks_are_widened_to_nest() {
    // if (n) goto a; if (x) goto b; a: one(); b: two();
    // The block for `b` would start inside the block for `a` and end after
    // it, so it is widened to start where `a`'s does.
    let text = rust(vec![
        HirStmt::If {
            origin: Default::default(),
            cond: var("n"),
            then_body: vec![HirStmt::Goto("a".into())],
            else_body: vec![],
        },
        HirStmt::If {
            origin: Default::default(),
            cond: var("x"),
            then_body: vec![HirStmt::Goto("b".into())],
            else_body: vec![],
        },
        HirStmt::Label("a".into()),
        run("one"),
        HirStmt::Label("b".into()),
        run("two"),
        HirStmt::Return(Some(c32(0)), Default::default()),
    ]);
    let flat = flat(&text);
    assert!(
        flat.contains(
            "'g_b: { 'g_a: { if n != 0 { break 'g_a; } if x != 0 { break 'g_b; } } one(); } two();"
        ),
        "{text}"
    );
}

#[test]
fn a_jump_into_a_loop_falls_back_to_a_state_machine() {
    // goto inside; while (n) { work(); inside: more(); }
    let body = vec![
        HirStmt::Goto("inside".into()),
        HirStmt::While {
            origin: Default::default(),
            cond: var("n"),
            body: vec![run("work"), HirStmt::Label("inside".into()), run("more")],
        },
        HirStmt::Return(Some(c32(1)), Default::default()),
    ];
    let text = rust(body);
    assert!(text.contains("let mut fission_state: u32 = 0;"), "{text}");
    assert!(text.contains("match fission_state {"), "{text}");
    assert!(!text.contains("goto"), "{text}");
    assert_eq!(definition(&text).matches("work()").count(), 1, "{text}");
    assert_eq!(definition(&text).matches("more()").count(), 1, "{text}");
    assert_eq!(definition(&text).matches("n != 0").count(), 1, "{text}");
}

#[test]
fn a_backward_jump_into_an_earlier_block_is_a_state_machine_too() {
    // if (n) { top: work(); } ... goto top;
    let text = rust(vec![
        HirStmt::If {
            origin: Default::default(),
            cond: var("n"),
            then_body: vec![HirStmt::Label("top".into()), run("work")],
            else_body: vec![],
        },
        HirStmt::Goto("top".into()),
    ]);
    assert!(text.contains("match fission_state {"), "{text}");
    assert_eq!(definition(&text).matches("work()").count(), 1, "{text}");
}

#[test]
fn loops_and_switches_are_labeled_and_every_jump_names_its_target() {
    let text = rust(vec![HirStmt::While {
        origin: Default::default(),
        cond: var("n"),
        body: vec![HirStmt::Switch {
            origin: Default::default(),
            expr: var("x"),
            cases: vec![HirSwitchCase {
                values: vec![1],
                body: vec![run("one"), HirStmt::Break],
            }],
            default: vec![HirStmt::Continue],
        }],
    }]);
    let flat = flat(&text);
    assert!(flat.contains("'s0: while n != 0 {"), "{text}");
    assert!(
        flat.contains("'s1: { match x { 1 => { one(); break 's1; }"),
        "{text}"
    );
    assert!(flat.contains("_ => { continue 's0; }"), "{text}");
}

#[test]
fn a_continue_in_a_do_while_still_tests_the_condition() {
    let text = rust(vec![HirStmt::DoWhile {
        origin: Default::default(),
        body: vec![
            HirStmt::If {
                origin: Default::default(),
                cond: var("x"),
                then_body: vec![HirStmt::Continue],
                else_body: vec![],
            },
            run("work"),
        ],
        cond: var("n"),
    }]);
    assert!(
        flat(&text).contains(
            "'s0: loop { 'c0: { if x != 0 { break 'c0; } work(); } if !(n != 0) { break 's0; } }"
        ),
        "{text}"
    );
}

#[test]
fn switch_fall_through_is_a_cascade_of_labeled_blocks() {
    let text = rust(vec![HirStmt::Switch {
        origin: Default::default(),
        expr: var("n"),
        cases: vec![
            HirSwitchCase {
                values: vec![1],
                body: vec![
                    run("a"),
                    HirStmt::Goto(crate::render::SWITCH_FALLTHROUGH_SENTINEL.into()),
                ],
            },
            HirSwitchCase {
                values: vec![2],
                body: vec![run("b")],
            },
        ],
        default: vec![run("c")],
    }]);
    assert!(
        flat(&text).contains(
            "'s0: { 'k0_2: { 'k0_1: { 'k0_0: { match n { 1 => break 'k0_0, 2 => break 'k0_1, _ => break 'k0_2, } } a(); } b(); break 's0; } c(); }"
        ),
        "{text}"
    );
}

#[test]
fn integer_arithmetic_wraps_and_over_wide_shifts_follow_p_code() {
    let text = rust(vec![
        assign(
            "x",
            bin(HirBinaryOp::Add, var("x"), var("n"), int(32, true)),
        ),
        assign(
            "x",
            bin(HirBinaryOp::Sar, var("x"), var("n"), int(32, true)),
        ),
        assign("u", bin(HirBinaryOp::Div, var("u"), c32(3), int(64, false))),
    ]);
    assert!(text.contains("x = x.wrapping_add(n);"), "{text}");
    assert!(
        text.contains("x = { let (v, n) = (x, n as u64); if n >= 32 { if v < 0 { -1 } else { 0 } } else { v >> n } };"),
        "{text}"
    );
    assert!(text.contains("u = u.wrapping_div(3u64);"), "{text}");
}

#[test]
fn memory_is_read_and_written_unaligned_at_the_access_width() {
    // *(ushort *)(p + n) = (ushort)*(p + 1)   with p a ushort*: stride 2.
    let element = || NirType::Ptr(Box::new(int(16, false)));
    let text = rust(vec![HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(bin(HirBinaryOp::Add, var("p"), var("n"), element())),
            ty: int(16, false),
        },
        rhs: HirExpr::Load {
            ptr: Box::new(bin(HirBinaryOp::Add, var("p"), c32(1), element())),
            ty: int(16, false),
        },
    }]);
    assert!(
        text.contains("p.wrapping_offset(((n as i64) as isize).wrapping_mul(2)).cast::<u16>().write_unaligned(p.wrapping_offset(2isize).cast::<u16>().read_unaligned());"),
        "{text}"
    );
}

#[test]
fn an_integer_node_steps_a_pointer_by_bytes() {
    // The same under integer nodes: the C print casts p, so no scaling.
    let text = rust(vec![HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(bin(HirBinaryOp::Add, var("p"), var("n"), int(64, false))),
            ty: int(16, false),
        },
        rhs: HirExpr::Load {
            ptr: Box::new(bin(HirBinaryOp::Sub, var("p"), c32(1), int(64, false))),
            ty: int(16, false),
        },
    }]);
    assert!(
        text.contains("p.wrapping_offset(((n as i64) as isize)).cast::<u16>().write_unaligned(p.wrapping_offset(-1isize).cast::<u16>().read_unaligned());"),
        "{text}"
    );
}

#[test]
fn a_byte_pointer_node_steps_a_pointer_by_bytes() {
    // p + n under a `void *` node counts bytes, as the C print casts p.
    let step = NirType::Ptr(Box::new(NirType::Unknown));
    let text = rust(vec![HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(bin(HirBinaryOp::Add, var("p"), var("n"), step)),
            ty: int(16, false),
        },
        rhs: c32(7),
    }]);
    assert!(
        text.contains("p.wrapping_offset(((n as i64) as isize)).cast::<u16>()"),
        "{text}"
    );
}

#[test]
fn a_ternary_stays_an_if_expression() {
    let text = rust(vec![assign(
        "x",
        HirExpr::Select {
            cond: Box::new(var("n")),
            then_expr: Box::new(call("a")),
            else_expr: Box::new(call("b")),
            ty: int(32, true),
        },
    )]);
    assert!(
        text.contains("x = if n != 0 { a() } else { b() };"),
        "{text}"
    );
}

#[test]
fn calls_keep_their_count_and_order_against_the_c_print() {
    let body = vec![
        assign("x", call("first")),
        HirStmt::If {
            origin: Default::default(),
            cond: var("n"),
            then_body: vec![HirStmt::Goto("skip".into())],
            else_body: vec![],
        },
        run("second"),
        HirStmt::Label("skip".into()),
        HirStmt::DoWhile {
            origin: Default::default(),
            body: vec![run("third")],
            cond: call("fourth"),
        },
        HirStmt::Return(Some(call("fifth")), Default::default()),
    ];
    let names = ["first", "second", "third", "fourth", "fifth"];
    let c_calls = calls_in_order(&c(body.clone()), &names);
    assert_eq!(c_calls.len(), 5, "{c_calls:?}");
    assert_eq!(calls_in_order(&rust(body), &names), c_calls);
}

/// A UTF-16 literal is its code units in memory: Rust spells the bytes, the
/// C print keeps the `L` that says the characters are two bytes wide.
#[test]
fn utf16_string_literals_keep_their_width() {
    let body = || {
        vec![HirStmt::Expr(
            HirExpr::Call {
                origin: None,
                target: "GetEnvironmentVariableW".into(),
                args: vec![HirExpr::AddressOfGlobal("L\"p\u{e9}\"".into())],
                ty: int(32, true),
            },
            Default::default(),
        )]
    };
    let text = rust(body());
    assert!(
        text.contains("b\"p\\0\\xe9\\0\\0\\0\".as_ptr().cast_mut()"),
        "{text}"
    );
    let text = c(body());
    assert!(text.contains("GetEnvironmentVariableW(L\"p"), "{text}");
    assert!(
        text.contains("GetEnvironmentVariableW(const wchar_t *)"),
        "{text}"
    );
}

#[test]
fn externs_are_declared_in_an_unsafe_extern_block() {
    let text = rust(vec![
        assign("g_total", call("helper")),
        HirStmt::Return(Some(var("x")), Default::default()),
    ]);
    assert!(text.contains("unsafe extern \"C\" {"), "{text}");
    assert!(text.contains("    static mut g_total: u64;"), "{text}");
    assert!(text.contains("    fn helper() -> i32;"), "{text}");
}

#[test]
fn rust_keywords_become_raw_identifiers() {
    assert_eq!(rust::ident("match"), "r#match");
    assert_eq!(rust::ident("self"), "self_");
    assert_eq!(rust::ident("value"), "value");
}

#[test]
fn a_signed_division_reads_a_pointer_signed() {
    let quotient = bin(
        HirBinaryOp::Div,
        var("p"),
        HirExpr::Const(4, int(64, true)),
        int(64, true),
    );
    let text = rust(vec![assign("x", quotient)]);
    let line = text
        .lines()
        .find(|line| line.contains("x = "))
        .unwrap_or("");
    assert!(line.contains("as i64") && !line.contains("u64"), "{text}");
}
