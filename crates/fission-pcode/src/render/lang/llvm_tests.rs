//! Experimental LLVM IR emitter tests.

use super::super::{
    HirBinaryOp, HirExpr, HirFunction, HirLValue, HirStmt, HirUnaryOp, MlilPreviewOptions,
    NirBinding, NirBindingOrigin, NirType,
};
use super::OutputLanguage;
use super::llvm::{LLVM_IR_DIALECT, LLVM_IR_MINIMUM_LLVM};
use super::render_final_surface_of_tree;
use std::collections::HashMap;

fn int(bits: u32, signed: bool) -> NirType {
    NirType::Int { bits, signed }
}

fn var(name: &str) -> HirExpr {
    HirExpr::Var(name.into())
}

fn k32(value: i64) -> HirExpr {
    HirExpr::Const(value, int(32, true))
}

fn assign(name: &str, rhs: HirExpr) -> HirStmt {
    HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.into()),
        rhs,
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
    let mut function = HirFunction {
        name: "f".into(),
        return_type: int(32, true),
        is_64bit: true,
        ..Default::default()
    };
    function
        .params
        .push(binding("n", int(32, true), NirBindingOrigin::ParamIndex(0)));
    function.locals.push(binding(
        "x",
        int(32, true),
        NirBindingOrigin::StackOffset(-8),
    ));
    function.body = body;
    function
}

fn llvm(body: Vec<HirStmt>) -> String {
    let options = MlilPreviewOptions {
        output_language: OutputLanguage::LlvmIr,
        ..Default::default()
    };
    render_final_surface_of_tree(&function(body), &options, None, &HashMap::new())
        .expect("llvm-ir")
        .0
}

#[test]
fn the_llvm_ir_backend_is_selected_and_prints_a_module() {
    let text = llvm(vec![HirStmt::Return(Some(var("n")), Default::default())]);
    assert!(text.contains("define i32 @fn.f(i32 %a0) {"), "{text}");
    assert!(text.contains("store i32 %a0, ptr %v.n"), "{text}");
    assert!(text.contains("ret i32"), "{text}");
    assert!(
        text.contains(&format!(
            "; fission llvm-ir dialect: {LLVM_IR_DIALECT} (minimum LLVM {LLVM_IR_MINIMUM_LLVM}, opaque pointers)"
        )),
        "{text}"
    );
}

#[test]
fn va_start_uses_the_external_helper_not_an_llvm_intrinsic() {
    let function = custom_function(
        int(32, true),
        vec![binding("ap", NirType::Ptr(Box::new(NirType::Unknown)))],
        vec![
            HirStmt::VaStart {
                va_list: HirExpr::AddressOfLocal("ap".into()),
                last_named_param: "n".into(),
            },
            HirStmt::Return(Some(k32(0)), Default::default()),
        ],
    );
    let mut function = function;
    function.variadic_fixed_arity = Some(1);
    let text = llvm_of(&function);
    assert!(
        text.contains("declare void @fission_va_start(ptr)"),
        "{text}"
    );
    assert!(
        text.contains("call void @fission_va_start(ptr %v.ap)"),
        "{text}"
    );
    assert!(!text.contains("llvm.va_start"), "{text}");
}

#[test]
fn while_loop_becomes_basic_blocks() {
    let text = llvm(vec![
        assign("x", k32(0)),
        HirStmt::While {
            origin: Default::default(),
            cond: HirExpr::Binary {
                op: HirBinaryOp::SLt,
                lhs: Box::new(var("x")),
                rhs: Box::new(var("n")),
                ty: NirType::Bool,
            },
            body: vec![assign(
                "x",
                HirExpr::Binary {
                    op: HirBinaryOp::Add,
                    lhs: Box::new(var("x")),
                    rhs: Box::new(k32(1)),
                    ty: int(32, true),
                },
            )],
        },
        HirStmt::Return(Some(var("x")), Default::default()),
    ]);
    assert!(text.contains("bb0:"), "{text}");
    assert!(text.contains("br i1"), "{text}");
    assert!(text.contains("icmp slt i32"), "{text}");
}

fn custom_function(
    return_type: NirType,
    locals: Vec<NirBinding>,
    body: Vec<HirStmt>,
) -> HirFunction {
    let mut function = function(body);
    function.return_type = return_type;
    function.locals = locals;
    function
}

fn llvm_of(function: &HirFunction) -> String {
    let options = MlilPreviewOptions {
        output_language: OutputLanguage::LlvmIr,
        ..Default::default()
    };
    render_final_surface_of_tree(function, &options, None, &HashMap::new())
        .expect("llvm-ir")
        .0
}

fn call_expr(target: &str, ty: NirType) -> HirExpr {
    HirExpr::Call {
        origin: None,
        target: target.into(),
        args: vec![],
        ty,
    }
}

fn binding(name: &str, ty: NirType) -> NirBinding {
    NirBinding {
        name: name.into(),
        ty,
        surface_type_name: None,
        origin: Some(NirBindingOrigin::StackOffset(-16)),
        initializer: None,
    }
}

#[test]
fn select_branches_and_evaluates_one_arm() {
    let text = llvm(vec![HirStmt::Return(
        Some(HirExpr::Select {
            cond: Box::new(var("n")),
            then_expr: Box::new(call_expr("step", int(32, true))),
            else_expr: Box::new(k32(7)),
            ty: int(32, true),
        }),
        Default::default(),
    )]);
    assert!(text.contains("phi i32"), "{text}");
    assert!(text.contains("br i1"), "{text}");
    assert_eq!(text.matches("call i32 @fn.step()").count(), 1, "{text}");
    assert!(!text.contains(" = select i1"), "{text}");
}

#[test]
fn logical_and_keeps_the_right_operand_behind_a_branch() {
    let text = llvm(vec![HirStmt::Return(
        Some(HirExpr::Binary {
            op: HirBinaryOp::LogicalAnd,
            lhs: Box::new(var("n")),
            rhs: Box::new(call_expr("check", NirType::Bool)),
            ty: NirType::Bool,
        }),
        Default::default(),
    )]);
    assert!(text.contains("phi i8"), "{text}");
    assert_eq!(text.matches("call i8 @fn.check()").count(), 1, "{text}");
}

#[test]
fn switch_emits_a_switch_terminator() {
    use fission_midend_core::ir::HirSwitchCase;
    let text = llvm(vec![HirStmt::Switch {
        expr: var("n"),
        cases: vec![
            HirSwitchCase {
                values: vec![1, 2],
                body: vec![HirStmt::Return(Some(k32(10)), Default::default())],
            },
            HirSwitchCase {
                values: vec![5],
                body: vec![HirStmt::Return(Some(k32(20)), Default::default())],
            },
        ],
        default: vec![HirStmt::Return(Some(k32(0)), Default::default())],
        origin: Default::default(),
    }]);
    assert!(text.contains("switch i32"), "{text}");
    assert!(text.contains("i32 1, label %bb"), "{text}");
    assert!(text.contains("i32 5, label %bb"), "{text}");
}

#[test]
fn pointer_steps_are_byte_geps_and_loads_name_their_width() {
    let function = custom_function(
        int(16, true),
        vec![binding("p", NirType::Ptr(Box::new(int(8, false))))],
        vec![HirStmt::Return(
            Some(HirExpr::Load {
                ptr: Box::new(HirExpr::PtrOffset {
                    base: Box::new(var("p")),
                    offset: 8,
                }),
                ty: int(16, true),
            }),
            Default::default(),
        )],
    );
    let text = llvm_of(&function);
    assert!(text.contains("getelementptr i8, ptr"), "{text}");
    assert!(text.contains("load i16, ptr"), "{text}");
}

#[test]
fn float_constants_are_exact_bitcasts_and_arithmetic_is_float() {
    let f32_ty = NirType::Float { bits: 32 };
    let one = HirExpr::Const(0x3f80_0000, f32_ty.clone());
    let function = custom_function(
        f32_ty.clone(),
        vec![],
        vec![HirStmt::Return(
            Some(HirExpr::Binary {
                op: HirBinaryOp::Add,
                lhs: Box::new(one.clone()),
                rhs: Box::new(one),
                ty: f32_ty,
            }),
            Default::default(),
        )],
    );
    let text = llvm_of(&function);
    assert!(text.contains("bitcast i32 1065353216 to float"), "{text}");
    assert!(text.contains("fadd float"), "{text}");
}

#[test]
fn integer_pointer_casts_are_explicit() {
    let function = custom_function(
        NirType::Ptr(Box::new(NirType::Unknown)),
        vec![],
        vec![HirStmt::Return(
            Some(HirExpr::Cast {
                ty: NirType::Ptr(Box::new(NirType::Unknown)),
                expr: Box::new(HirExpr::Const(4096, int(64, false))),
            }),
            Default::default(),
        )],
    );
    let text = llvm_of(&function);
    assert!(text.contains("inttoptr i64 4096 to ptr"), "{text}");
}

#[test]
fn bool_locals_are_bytes_and_loads_are_normalized() {
    let function = custom_function(
        NirType::Bool,
        vec![binding("flag", NirType::Bool)],
        vec![HirStmt::Return(Some(var("flag")), Default::default())],
    );
    let text = llvm_of(&function);
    assert!(text.contains("%v.flag = alloca i8"), "{text}");
    assert!(text.contains("load i8, ptr %v.flag"), "{text}");
    assert!(text.contains("icmp ne i8"), "{text}");
}

fn ptr(inner: NirType) -> NirType {
    NirType::Ptr(Box::new(inner))
}

fn aggregate(size: u32) -> NirType {
    NirType::Aggregate {
        size,
        fields: Vec::new(),
    }
}

fn float(bits: u32) -> NirType {
    NirType::Float { bits }
}

fn ret(value: HirExpr) -> HirStmt {
    HirStmt::Return(Some(value), Default::default())
}

fn run(expr: HirExpr) -> HirStmt {
    HirStmt::Expr(expr, Default::default())
}

fn call_with(target: &str, args: Vec<HirExpr>, ty: NirType) -> HirExpr {
    HirExpr::Call {
        origin: None,
        target: target.into(),
        args,
        ty,
    }
}

fn add(lhs: HirExpr, rhs: HirExpr, ty: NirType) -> HirExpr {
    HirExpr::Binary {
        op: HirBinaryOp::Add,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty,
    }
}

fn load(address: HirExpr, ty: NirType) -> HirExpr {
    HirExpr::Load {
        ptr: Box::new(address),
        ty,
    }
}

fn field(base: HirExpr, offset: u32, ty: NirType) -> HirExpr {
    HirExpr::FieldAccess {
        base: Box::new(base),
        field_name: format!("field_{offset:x}"),
        offset,
        ty,
    }
}

fn set_field(base: HirExpr, offset: u32, ty: NirType, rhs: HirExpr) -> HirStmt {
    HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::FieldAccess {
            base: Box::new(base),
            field_name: format!("field_{offset:x}"),
            offset,
            ty,
        },
        rhs,
    }
}

#[test]
fn a_step_from_an_address_moves_by_the_object_size() {
    let out = ptr(int(32, true));
    let function = custom_function(
        int(32, true),
        vec![binding("x", int(32, true)), binding("p", out.clone())],
        vec![
            assign(
                "p",
                add(HirExpr::AddressOfLocal("x".into()), k32(1), out.clone()),
            ),
            assign("p", add(HirExpr::AddressOfGlobal("g".into()), k32(1), out)),
            ret(k32(0)),
        ],
    );
    let text = llvm_of(&function);
    let scales: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("= mul i64"))
        .filter_map(|line| line.rsplit(", ").next())
        .collect();
    // `&x + 1` moves 4 bytes; the undeclared `g` is a 64-bit word.
    assert_eq!(scales, ["4", "8"], "{text}");
}

#[test]
fn an_integer_node_steps_a_pointer_by_bytes() {
    let pointer = ptr(int(32, true));
    let function = custom_function(
        int(32, true),
        vec![binding("p", pointer.clone())],
        vec![
            assign("p", add(var("p"), var("n"), int(64, false))),
            assign("p", add(var("p"), var("n"), pointer)),
            ret(k32(0)),
        ],
    );
    let text = llvm_of(&function);
    let scales: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("= mul i64"))
        .filter_map(|line| line.rsplit(", ").next())
        .collect();
    // Only the pointer node counts elements, of 4 bytes each.
    assert_eq!(scales, ["4"], "{text}");
    assert_eq!(text.matches("getelementptr i8").count(), 2, "{text}");
}

#[test]
fn a_byte_pointer_node_steps_a_pointer_by_bytes() {
    let pointer = ptr(int(32, true));
    for pointee in [int(8, false), NirType::Unknown] {
        let function = custom_function(
            int(32, true),
            vec![binding("p", pointer.clone())],
            vec![
                assign("p", add(var("p"), var("n"), ptr(pointee.clone()))),
                ret(k32(0)),
            ],
        );
        let text = llvm_of(&function);
        assert!(!text.contains("= mul i64"), "{pointee:?}\n{text}");
        assert_eq!(
            text.matches("getelementptr i8").count(),
            1,
            "{pointee:?}\n{text}"
        );
    }
}

#[test]
fn x87_zeros_use_the_extended_spelling() {
    let function = custom_function(
        float(80),
        vec![binding("v", float(80))],
        vec![HirStmt::If {
            cond: var("v"),
            then_body: vec![HirStmt::Return(None, Default::default())],
            else_body: vec![],
            origin: Default::default(),
        }],
    );
    let text = llvm_of(&function);
    assert!(
        text.contains("ret x86_fp80 0xK00000000000000000000"),
        "{text}"
    );
    assert!(
        text.lines()
            .any(|line| line.contains("fcmp une x86_fp80")
                && line.ends_with("0xK00000000000000000000")),
        "{text}"
    );
}

#[test]
fn x87_constants_are_converted_values_not_double_bit_patterns() {
    let function = custom_function(float(80), vec![], vec![ret(HirExpr::Const(1, float(80)))]);
    let text = llvm_of(&function);
    assert!(text.contains("sitofp i64 1 to x86_fp80"), "{text}");
    assert!(!text.contains("bitcast i64 1 to double"), "{text}");
}

#[test]
fn variadic_calls_spell_the_function_type() {
    let function = custom_function(
        int(32, true),
        vec![binding("p", ptr(int(8, true)))],
        vec![
            run(call_with("printf", vec![var("p"), var("n")], int(32, true))),
            ret(k32(0)),
        ],
    );
    let text = llvm_of(&function);
    assert!(
        text.contains("call i32 (ptr, ...) @fn.printf(ptr "),
        "{text}"
    );
}

#[test]
fn call_sites_that_disagree_do_not_truncate_each_other() {
    let function = custom_function(
        int(32, true),
        vec![
            binding("narrow", int(32, true)),
            binding("wide", int(64, true)),
        ],
        vec![
            run(call_with("sink_value", vec![k32(1)], int(32, true))),
            run(call_with("sink_value", vec![var("wide")], int(32, true))),
            assign("narrow", call_with("make_value", vec![], int(32, true))),
            assign("wide", call_with("make_value", vec![], int(64, true))),
            ret(var("narrow")),
        ],
    );
    let text = llvm_of(&function);
    assert!(text.contains("declare i32 @fn.sink_value(i64)"), "{text}");
    assert!(text.contains("declare i64 @fn.make_value()"), "{text}");
    // Only the narrow use of `make_value` drops bits.
    assert_eq!(text.matches("= trunc i64").count(), 1, "{text}");
    assert!(!text.contains("= sext i32 %t"), "{text}");
}

#[test]
fn field_writes_through_aggregate_lvalues_reach_the_object() {
    let element = HirExpr::Index {
        base: Box::new(var("p")),
        index: Box::new(k32(1)),
        elem_ty: aggregate(8),
    };
    let nested = field(var("s"), 8, aggregate(8));
    let pointee = load(var("p"), aggregate(8));
    let function = custom_function(
        int(32, true),
        vec![binding("p", ptr(aggregate(8))), binding("s", aggregate(16))],
        vec![
            set_field(element, 4, int(32, true), k32(5)),
            set_field(nested, 4, int(32, true), k32(6)),
            set_field(pointee, 0, int(32, true), k32(7)),
            ret(k32(0)),
        ],
    );
    let text = llvm_of(&function);
    assert!(
        !text.contains("load [8 x i8]"),
        "stored into a copy:\n{text}"
    );
    for value in [5, 6, 7] {
        assert!(text.contains(&format!("store i32 {value}, ptr ")), "{text}");
    }
}

#[test]
fn a_wide_aggregate_converts_like_the_integer_the_c_print_types_it_as() {
    let function = custom_function(
        int(32, true),
        vec![
            binding("s", aggregate(16)),
            binding("low", int(64, false)),
            binding("d", float(64)),
        ],
        vec![
            assign("low", var("s")),
            assign("d", var("s")),
            assign("s", var("low")),
            ret(k32(0)),
        ],
    );
    let text = llvm_of(&function);
    // The low 64 bits are read out of all 128.
    assert_eq!(text.matches("= trunc i128 ").count(), 2, "{text}");
    // Widening fills the high bytes instead of reading past an 8-byte slot.
    let widened = text
        .lines()
        .find(|line| line.contains("= zext i64 ") && line.ends_with(" to i128"));
    assert!(widened.is_some(), "{text}");
}

#[test]
fn a_function_name_used_as_a_value_is_the_function() {
    let function = custom_function(
        int(32, true),
        vec![binding("wide", int(64, false))],
        vec![
            run(call_with("callee_value", vec![], int(32, true))),
            assign("wide", var("callee_value")),
            ret(k32(0)),
        ],
    );
    let text = llvm_of(&function);
    assert!(text.contains("ptrtoint ptr @fn.callee_value"), "{text}");
    assert!(!text.contains("@g.callee_value"), "{text}");
}

#[test]
fn a_debug_array_local_decays_to_its_address() {
    use fission_midend_core::ir::StructField;
    let elements = (0..16)
        .map(|index| StructField {
            offset: index,
            ty: int(8, true),
            name: format!("element_{index}"),
        })
        .collect();
    let mut buffer = binding(
        "buf",
        NirType::Aggregate {
            size: 16,
            fields: elements,
        },
    );
    buffer.surface_type_name = Some("char[16]".into());
    let function = custom_function(
        int(32, true),
        vec![buffer],
        vec![
            run(call_with("consume_buffer", vec![var("buf")], int(32, true))),
            ret(k32(0)),
        ],
    );
    let text = llvm_of(&function);
    assert!(text.contains("@fn.consume_buffer(ptr %v.buf)"), "{text}");
}

#[test]
fn raw_memory_accesses_do_not_assume_alignment() {
    let odd = HirExpr::PtrOffset {
        base: Box::new(var("p")),
        offset: 1,
    };
    let function = custom_function(
        int(32, true),
        vec![binding("p", ptr(int(8, false)))],
        vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(odd.clone()),
                    ty: int(32, true),
                },
                rhs: k32(3),
            },
            ret(load(odd, int(32, true))),
        ],
    );
    let text = llvm_of(&function);
    for access in ["store i32 3, ptr %t", "load i32, ptr %t"] {
        let line = text
            .lines()
            .find(|line| line.contains(access))
            .unwrap_or_else(|| panic!("no `{access}`:\n{text}"));
        assert!(line.ends_with(", align 1"), "{text}");
    }
}

#[test]
fn temporary_slots_are_allocated_in_the_entry_block() {
    let function = custom_function(
        int(32, true),
        vec![binding("x", int(32, true))],
        vec![
            HirStmt::While {
                origin: Default::default(),
                cond: var("n"),
                body: vec![assign(
                    "x",
                    field(
                        call_with("make_pair", vec![], aggregate(8)),
                        4,
                        int(32, true),
                    ),
                )],
            },
            ret(var("x")),
        ],
    );
    let text = llvm_of(&function);
    let (_, body) = text.split_once("br label %bb0").expect("entry block");
    assert!(!body.contains("= alloca"), "grows on each turn:\n{text}");
}

#[test]
fn a_statement_call_to_a_void_function_itself_is_printed() {
    let mut function = function(vec![run(call_with("f", vec![var("n")], NirType::Unknown))]);
    function.surface_return_type_name = Some("void".into());
    let text = llvm_of(&function);
    assert!(text.contains("call void @fn.f(i32 "), "{text}");
}

/// Each of these would print IR that is invalid or does something else than
/// the tree, so the emitter has to refuse the function and say why.
#[test]
fn constructs_without_an_exact_form_are_refused() {
    use fission_midend_core::ir::HirSwitchCase;
    use fission_midend_core::labels::OPAQUE_INDIRECT_CALL;

    let with_locals =
        |locals: Vec<NirBinding>, body: Vec<HirStmt>| custom_function(int(32, true), locals, body);
    let plain = |body: Vec<HirStmt>| function(body);
    let mut cases: Vec<(&str, HirFunction)> = vec![
        (
            "a goto to a missing label",
            plain(vec![HirStmt::Goto("nowhere".into()), ret(k32(0))]),
        ),
        (
            "a break outside any loop",
            plain(vec![HirStmt::Break, ret(k32(0))]),
        ),
        (
            "an indirect transfer without a target",
            plain(vec![ret(call_with(
                OPAQUE_INDIRECT_CALL,
                vec![],
                int(32, true),
            ))]),
        ),
        (
            "a field write into a temporary",
            plain(vec![
                set_field(
                    call_with("make_pair", vec![], aggregate(8)),
                    0,
                    int(32, true),
                    k32(1),
                ),
                ret(k32(0)),
            ]),
        ),
        (
            "a field of an integer expression",
            plain(vec![ret(field(
                add(var("n"), k32(8), int(32, true)),
                4,
                int(32, true),
            ))]),
        ),
        (
            "a copy between different sizes",
            with_locals(
                vec![binding("s", aggregate(24))],
                vec![assign("s", k32(1)), ret(k32(0))],
            ),
        ),
        (
            "two cases with one value",
            plain(vec![HirStmt::Switch {
                expr: var("n"),
                cases: vec![
                    HirSwitchCase {
                        values: vec![1],
                        body: vec![ret(k32(10))],
                    },
                    HirSwitchCase {
                        values: vec![0x1_0000_0001],
                        body: vec![ret(k32(20))],
                    },
                ],
                default: vec![ret(k32(0))],
                origin: Default::default(),
            }]),
        ),
        (
            "a recursive call with another argument count",
            plain(vec![ret(call_with("f", vec![], int(32, true)))]),
        ),
        (
            "a call through a variable's name",
            plain(vec![ret(call_with("x", vec![], int(32, true)))]),
        ),
        (
            "call sites with irreconcilable types",
            with_locals(
                vec![binding("d", float(64))],
                vec![
                    run(call_with("sink_value", vec![k32(1)], int(32, true))),
                    run(call_with("sink_value", vec![var("d")], int(32, true))),
                    ret(k32(0)),
                ],
            ),
        ),
        (
            "an undecodable string literal",
            custom_function(ptr(int(8, true)), vec![], vec![ret(var("\"\\q\""))]),
        ),
        (
            "a 128-bit float",
            custom_function(
                float(128),
                vec![binding("d", float(128))],
                vec![ret(var("d"))],
            ),
        ),
        (
            "a three-byte load",
            with_locals(
                vec![binding("p", ptr(int(8, false)))],
                vec![ret(load(var("p"), int(24, false)))],
            ),
        ),
        (
            "a bit operation on an x87 value",
            custom_function(
                int(64, false),
                vec![binding("v", float(80))],
                vec![ret(HirExpr::Unary {
                    op: HirUnaryOp::BitNot,
                    expr: Box::new(var("v")),
                    ty: int(64, false),
                })],
            ),
        ),
    ];

    cases.push((
        "a step over an x87 value",
        custom_function(
            int(32, true),
            vec![binding("p", ptr(float(80))), binding("d", float(80))],
            vec![
                assign(
                    "d",
                    HirExpr::Index {
                        base: Box::new(var("p")),
                        index: Box::new(k32(1)),
                        elem_ty: float(80),
                    },
                ),
                ret(k32(0)),
            ],
        ),
    ));

    let mut void_value = function(vec![
        assign("x", call_with("f", vec![var("n")], int(32, true))),
        HirStmt::Return(None, Default::default()),
    ]);
    void_value.surface_return_type_name = Some("void".into());
    cases.push(("the value of a void function", void_value));

    let mut unbound = function(vec![ret(var("n"))]);
    unbound.variadic_fixed_arity = Some(0);
    cases.push(("a parameter past the fixed arity", unbound));

    let mut wide_literal = custom_function(ptr(int(16, false)), vec![], vec![ret(var("L\"a\""))]);
    wide_literal.is_big_endian = true;
    cases.push(("a wide literal on a big-endian target", wide_literal));

    let options = MlilPreviewOptions {
        output_language: OutputLanguage::LlvmIr,
        ..Default::default()
    };
    let printed: Vec<String> = cases
        .iter()
        .filter_map(|(name, function)| {
            match render_final_surface_of_tree(function, &options, None, &HashMap::new()) {
                Ok((text, _)) => Some(format!("{name} was printed:\n{text}")),
                Err(error) => (!error.to_string().starts_with("llvm-ir: "))
                    .then(|| format!("{name}: {error}")),
            }
        })
        .collect();
    assert!(printed.is_empty(), "{}", printed.join("\n"));
}

#[test]
fn a_signed_division_reads_a_pointer_signed() {
    let pointer = ptr(int(32, true));
    let quotient = HirExpr::Binary {
        op: HirBinaryOp::Div,
        lhs: Box::new(var("p")),
        rhs: Box::new(HirExpr::Const(4, int(64, true))),
        ty: int(64, true),
    };
    let function = custom_function(
        int(32, true),
        vec![binding("p", pointer), binding("q", int(64, true))],
        vec![assign("q", quotient), ret(k32(0))],
    );
    let text = llvm_of(&function);
    assert!(
        text.contains("sdiv i64") && !text.contains("udiv"),
        "{text}"
    );
}
