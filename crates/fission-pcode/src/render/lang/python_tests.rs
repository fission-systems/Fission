//! Python emitter: one test per spelling rule. Every printed fixture is also
//! compiled by CPython when it is available (`py`), never executed.

use super::super::{
    HirBinaryOp, HirExpr, HirFunction, HirLValue, HirStmt, MlilPreviewOptions, NirBinding,
    NirBindingOrigin, NirType,
};
use super::python;
use super::python_check::compile_with_cpython;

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

fn ret(value: HirExpr) -> HirStmt {
    HirStmt::Return(Some(value), Default::default())
}

fn bin(op: HirBinaryOp, lhs: HirExpr, rhs: HirExpr, ty: NirType) -> HirExpr {
    HirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty,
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

/// `f(n: s32, p: *u16) -> s32` with locals `x: s32`, `u: u64` (64-bit).
fn function(body: Vec<HirStmt>) -> HirFunction {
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

/// Print `function` as Python, and compile it with CPython when present.
fn py_function(function: &HirFunction, options: &MlilPreviewOptions) -> String {
    let code = python::render(function, options).expect("python print");
    if let Err(error) = compile_with_cpython(&code) {
        panic!("CPython rejects the print:\n{error}\n{code}");
    }
    code
}

fn py_with(body: Vec<HirStmt>, options: &MlilPreviewOptions) -> String {
    py_function(&function(body), options)
}

fn py(body: Vec<HirStmt>) -> String {
    py_with(body, &MlilPreviewOptions::default())
}

#[test]
fn the_header_names_the_runtime_api_and_target() {
    let code = py(vec![ret(var("n"))]);
    assert!(
        code.starts_with(
            "# Python rendering (fission). Requires fission_rt api 1: fission_cli runtime python --out .\n\
             from fission_rt import *\n\
             # target: ptr_bits=64 little-endian\n"
        ),
        "{code}"
    );
    assert!(code.contains("\ndef f(n: s32, p: ptr) -> s32:\n"), "{code}");

    let big_endian = MlilPreviewOptions {
        is_big_endian: true,
        ..Default::default()
    };
    let code = py_with(vec![ret(var("n"))], &big_endian);
    assert!(
        code.contains("# target: ptr_bits=64 big-endian\n"),
        "{code}"
    );

    let mut narrow = function(vec![ret(var("n"))]);
    narrow.is_64bit = false;
    let code = py_function(&narrow, &MlilPreviewOptions::default());
    assert!(
        code.contains("# target: ptr_bits=32 little-endian\n"),
        "{code}"
    );
}

#[test]
fn locals_are_declared_with_their_type_and_zero() {
    let code = py(vec![ret(var("x"))]);
    assert!(code.contains("    x: s32 = 0\n    u: u64 = 0\n"), "{code}");
}

#[test]
fn names_that_collide_with_python_or_the_runtime_get_an_underscore() {
    let mut function = function(vec![
        assign("lambda", c32(1)),
        assign("mem", var("lambda")),
        assign("_first3", var("mem")),
        ret(var("_first3")),
    ]);
    for name in ["lambda", "mem", "_first3"] {
        function.locals.push(binding(
            name,
            int(32, true),
            NirBindingOrigin::StackOffset(-24),
        ));
    }
    let code = py_function(&function, &MlilPreviewOptions::default());
    assert!(code.contains("    lambda_ = 1\n"), "{code}");
    assert!(code.contains("    mem_ = lambda_\n"), "{code}");
    assert!(code.contains("    _first3_ = mem_\n"), "{code}");
    assert!(code.contains("    return _first3_\n"), "{code}");
    assert!(!code.contains("    mem = "), "{code}");
}

#[test]
fn callees_are_listed_and_addresses_defined() {
    let options = MlilPreviewOptions {
        global_names: [(0x401000, "g".to_string())].into_iter().collect(),
        ..Default::default()
    };
    let code = py_with(vec![run("h"), run("g"), run("h"), ret(c32(0))], &options);
    let header = code.split("\ndef ").next().unwrap();
    assert!(
        header.contains(
            "# extern def g() -> s32\n# extern def h() -> s32\ndefine(\"g\", 0x401000)\n"
        ),
        "{code}"
    );
    assert_eq!(code.matches("# extern def g()").count(), 1, "{code}");
    assert!(!code.contains("define(\"h\""), "{code}");
}

#[test]
fn calls_are_bare_names_in_order() {
    let code = py(vec![run("a"), run("b"), ret(c32(0))]);
    assert!(code.contains("    a()\n    b()\n"), "{code}");
}

#[test]
fn if_else_and_return() {
    let code = py(vec![HirStmt::If {
        cond: bin(HirBinaryOp::Ne, var("n"), c32(0), int(1, false)),
        then_body: vec![ret(c32(1))],
        else_body: vec![ret(c32(2))],
        origin: Default::default(),
    }]);
    assert!(
        code.contains("    if n != 0:\n        return 1\n    else:\n        return 2\n"),
        "{code}"
    );
}

#[test]
fn a_non_void_function_without_a_final_return_returns_zero_marked() {
    let code = py(vec![run("a")]);
    assert!(
        code.ends_with("    a()\n    return 0  # fission: no value in C\n"),
        "{code}"
    );
}

#[test]
fn output_is_deterministic() {
    let options = MlilPreviewOptions {
        global_names: [(0x401000, "g".to_string()), (0x402000, "k".to_string())]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    let body = || vec![run("k"), run("g"), run("h"), ret(c32(0))];
    assert_eq!(py_with(body(), &options), py_with(body(), &options));
}

// ---- integer semantics (spec §2) ----

fn s32() -> NirType {
    int(32, true)
}

fn unary(op: super::super::HirUnaryOp, expr: HirExpr) -> HirExpr {
    HirExpr::Unary {
        op,
        expr: Box::new(expr),
        ty: s32(),
    }
}

fn cast(ty: NirType, expr: HirExpr) -> HirExpr {
    HirExpr::Cast {
        ty,
        expr: Box::new(expr),
    }
}

/// `function(body)` plus a parameter `m: s32` and a local `w: u32`.
fn py_m(body: Vec<HirStmt>) -> String {
    let mut function = function(body);
    function
        .params
        .push(binding("m", s32(), NirBindingOrigin::ParamIndex(2)));
    function.locals.push(binding(
        "w",
        int(32, false),
        NirBindingOrigin::StackOffset(-24),
    ));
    py_function(&function, &MlilPreviewOptions::default())
}

fn add(lhs: HirExpr, rhs: HirExpr) -> HirExpr {
    bin(HirBinaryOp::Add, lhs, rhs, s32())
}

#[test]
fn a_wrap_chain_is_wrapped_once() {
    let code = py(vec![
        assign(
            "x",
            bin(HirBinaryOp::Mul, add(var("n"), c32(1)), c32(3), s32()),
        ),
        ret(var("x")),
    ]);
    assert!(code.contains("    x = s32((n + 1) * 3)\n"), "{code}");
}

#[test]
fn a_value_already_in_range_is_not_wrapped() {
    let code = py(vec![assign("x", var("n")), ret(var("x"))]);
    assert!(code.contains("    x = n\n"), "{code}");
    assert!(code.contains("    return x\n"), "{code}");
}

#[test]
fn comparisons_wrap_their_operands_first() {
    let code = py(vec![HirStmt::If {
        cond: bin(
            HirBinaryOp::SLt,
            add(var("n"), c32(1)),
            c32(10),
            int(1, false),
        ),
        then_body: vec![ret(c32(1))],
        else_body: vec![],
        origin: Default::default(),
    }]);
    assert!(code.contains("    if s32(n + 1) < 10:\n"), "{code}");
}

#[test]
fn unsigned_arithmetic_wraps_unsigned() {
    let u64t = int(64, false);
    let code = py(vec![
        assign(
            "u",
            bin(
                HirBinaryOp::Add,
                var("u"),
                HirExpr::Const(1, u64t.clone()),
                u64t,
            ),
        ),
        ret(c32(0)),
    ]);
    assert!(code.contains("    u = u64(u + 1)\n"), "{code}");
}

#[test]
fn signed_division_and_remainder_truncate() {
    let code = py(vec![
        assign("x", bin(HirBinaryOp::Div, var("n"), c32(3), s32())),
        assign(
            "x",
            bin(HirBinaryOp::Mod, add(var("n"), c32(1)), c32(3), s32()),
        ),
        ret(var("x")),
    ]);
    assert!(code.contains("    x = sdiv(n, 3)\n"), "{code}");
    assert!(code.contains("    x = smod(s32(n + 1), 3)\n"), "{code}");
}

#[test]
fn unsigned_division_uses_floor_ops_on_in_range_values() {
    let u64t = int(64, false);
    let three = HirExpr::Const(3, u64t.clone());
    let code = py(vec![
        assign(
            "u",
            bin(HirBinaryOp::Div, var("u"), three.clone(), u64t.clone()),
        ),
        assign("u", bin(HirBinaryOp::Mod, var("u"), three, u64t)),
        ret(c32(0)),
    ]);
    assert!(code.contains("    u = u // 3\n"), "{code}");
    assert!(code.contains("    u = u % 3\n"), "{code}");
}

#[test]
fn constant_in_range_shifts_print_plain() {
    let code = py(vec![
        assign("x", bin(HirBinaryOp::Shl, var("n"), c32(3), s32())),
        assign("x", bin(HirBinaryOp::Sar, var("n"), c32(3), s32())),
        assign("x", bin(HirBinaryOp::Shr, var("n"), c32(3), s32())),
        ret(var("x")),
    ]);
    assert!(code.contains("    x = s32(n << 3)\n"), "{code}");
    assert!(code.contains("    x = n >> 3\n"), "{code}");
    assert!(code.contains("    x = s32(u32(n) >> 3)\n"), "{code}");
}

#[test]
fn variable_and_over_wide_shifts_use_helpers() {
    let code = py_m(vec![
        assign("x", bin(HirBinaryOp::Shl, var("n"), var("m"), s32())),
        assign("x", bin(HirBinaryOp::Sar, var("n"), c32(40), s32())),
        assign("x", bin(HirBinaryOp::Shr, var("n"), var("m"), s32())),
        ret(var("x")),
    ]);
    assert!(code.contains("    x = s32(shl(n, m, 32))\n"), "{code}");
    assert!(code.contains("    x = sar(n, 40, 32)\n"), "{code}");
    assert!(code.contains("    x = s32(shr(u32(n), m, 32))\n"), "{code}");
}

#[test]
fn unary_minus_and_not_wrap_lazily() {
    use super::super::HirUnaryOp;
    let code = py(vec![
        assign("x", unary(HirUnaryOp::Neg, var("n"))),
        assign("x", unary(HirUnaryOp::BitNot, var("n"))),
        HirStmt::If {
            cond: unary(HirUnaryOp::Not, var("n")),
            then_body: vec![ret(c32(1))],
            else_body: vec![],
            origin: Default::default(),
        },
        ret(var("x")),
    ]);
    assert!(code.contains("    x = s32(-n)\n"), "{code}");
    assert!(code.contains("    x = s32(~n)\n"), "{code}");
    assert!(code.contains("    if n == 0:\n"), "{code}");
}

#[test]
fn widening_and_narrowing_casts() {
    let code = py(vec![
        assign("u", cast(int(64, false), var("n"))),
        assign("x", cast(s32(), cast(int(8, false), var("n")))),
        ret(var("x")),
    ]);
    assert!(code.contains("    u = u64(n)\n"), "{code}");
    assert!(code.contains("    x = u8(n)\n"), "{code}");
}

#[test]
fn select_and_logical_operators() {
    let code = py_m(vec![
        assign(
            "x",
            HirExpr::Select {
                cond: Box::new(var("n")),
                then_expr: Box::new(c32(1)),
                else_expr: Box::new(c32(2)),
                ty: s32(),
            },
        ),
        HirStmt::If {
            cond: bin(HirBinaryOp::LogicalAnd, var("n"), var("m"), int(1, false)),
            then_body: vec![ret(c32(1))],
            else_body: vec![],
            origin: Default::default(),
        },
        ret(var("x")),
    ]);
    assert!(code.contains("    x = 1 if n != 0 else 2\n"), "{code}");
    assert!(code.contains("    if n != 0 and m != 0:\n"), "{code}");
}

#[test]
fn an_overflowing_constant_prints_in_range() {
    let code = py_m(vec![
        assign("w", HirExpr::Const(-1, int(32, false))),
        ret(c32(0)),
    ]);
    assert!(code.contains("    w = 0xffffffff\n"), "{code}");
}

// ---- float semantics (spec §3) ----

fn float(bits: u32) -> NirType {
    NirType::Float { bits }
}

/// A float constant: the HIR carries its IEEE bits, as the C print reads it.
fn f64c(value: f64) -> HirExpr {
    HirExpr::Const(value.to_bits() as i64, float(64))
}

/// `function(body)` plus `a, b: f32` and `d, e: f64` parameters and an x87
/// local `t`.
fn py_f(body: Vec<HirStmt>) -> String {
    let mut function = function(body);
    for (index, (name, bits)) in [("a", 32), ("b", 32), ("d", 64), ("e", 64)]
        .into_iter()
        .enumerate()
    {
        function.params.push(binding(
            name,
            float(bits),
            NirBindingOrigin::ParamIndex(2 + index),
        ));
    }
    function
        .locals
        .push(binding("t", float(80), NirBindingOrigin::StackOffset(-32)));
    function.locals.push(binding(
        "w",
        int(32, false),
        NirBindingOrigin::StackOffset(-40),
    ));
    py_function(&function, &MlilPreviewOptions::default())
}

fn fbin(op: HirBinaryOp, lhs: HirExpr, rhs: HirExpr, bits: u32) -> HirExpr {
    bin(op, lhs, rhs, float(bits))
}

#[test]
fn every_f32_operation_rounds() {
    let code = py_f(vec![
        assign(
            "a",
            fbin(
                HirBinaryOp::Mul,
                fbin(HirBinaryOp::Add, var("a"), var("b"), 32),
                var("b"),
                32,
            ),
        ),
        ret(c32(0)),
    ]);
    assert!(code.contains("    a = f32(f32(a + b) * b)\n"), "{code}");
}

#[test]
fn f64_arithmetic_is_plain_float() {
    let code = py_f(vec![
        assign("d", fbin(HirBinaryOp::Add, var("d"), var("e"), 64)),
        ret(c32(0)),
    ]);
    assert!(code.contains("    d = d + e\n"), "{code}");
}

#[test]
fn float_constants_are_decoded_from_their_bits() {
    let code = py_f(vec![
        assign("d", f64c(0.1)),
        assign("e", f64c(f64::INFINITY)),
        assign("a", HirExpr::Const(0.1f32.to_bits() as i64, float(32))),
        assign("b", HirExpr::Const(0.5f32.to_bits() as i64, float(32))),
        assign("d", cast(float(64), c32(3))),
        ret(c32(0)),
    ]);
    assert!(code.contains("    d = 0.1\n"), "{code}");
    assert!(code.contains("    e = float(\"inf\")\n"), "{code}");
    assert!(code.contains("    a = f32(0.1)\n"), "{code}");
    assert!(code.contains("    b = 0.5\n"), "{code}");
    assert!(code.contains("    d = 3.0\n"), "{code}");
}

#[test]
fn division_by_a_variable_returns_ieee_results() {
    let code = py_f(vec![
        assign("d", fbin(HirBinaryOp::Div, var("d"), var("e"), 64)),
        assign("d", fbin(HirBinaryOp::Div, var("d"), f64c(2.0), 64)),
        assign("d", fbin(HirBinaryOp::Div, var("d"), f64c(0.0), 64)),
        ret(c32(0)),
    ]);
    assert!(code.contains("    d = fdiv(d, e)\n"), "{code}");
    assert!(code.contains("    d = d / 2.0\n"), "{code}");
    assert!(code.contains("    d = fdiv(d, 0.0)\n"), "{code}");
}

#[test]
fn float_to_int_truncates_with_the_p_code_rule() {
    let code = py_f(vec![assign("x", cast(s32(), var("d"))), ret(var("x"))]);
    assert!(code.contains("    x = ftoi(d, 32, True)\n"), "{code}");
}

#[test]
fn int_to_float_wraps_first() {
    let code = py_f(vec![
        assign("d", cast(float(64), add(var("n"), c32(1)))),
        assign("a", cast(float(32), var("n"))),
        ret(c32(0)),
    ]);
    assert!(code.contains("    d = float(s32(n + 1))\n"), "{code}");
    assert!(code.contains("    a = f32(n)\n"), "{code}");
}

#[test]
fn bit_operators_on_floats_read_their_bits() {
    let u64t = int(64, false);
    let code = py_f(vec![
        assign("u", bin(HirBinaryOp::Xor, var("d"), var("u"), u64t)),
        assign("w", bin(HirBinaryOp::And, var("a"), c32(1), int(32, false))),
        ret(c32(0)),
    ]);
    assert!(code.contains("    u = f64_bits(d) ^ u\n"), "{code}");
    assert!(code.contains("f32_bits(a) & 1"), "{code}");
}

#[test]
fn x87_values_are_annotated() {
    let code = py_f(vec![ret(c32(0))]);
    assert!(
        code.contains("    t: f80 = 0.0  # x87 80-bit held as f64\n"),
        "{code}"
    );
}

// ---- memory, globals, literals, calls (spec §4) ----

fn ptr_to(ty: NirType) -> NirType {
    NirType::Ptr(Box::new(ty))
}

fn u16t() -> NirType {
    int(16, false)
}

fn agg(size: u32) -> NirType {
    NirType::Aggregate {
        size,
        fields: vec![],
    }
}

fn load(ptr: HirExpr, ty: NirType) -> HirExpr {
    HirExpr::Load {
        ptr: Box::new(ptr),
        ty,
    }
}

fn offset(base: HirExpr, by: i64) -> HirExpr {
    HirExpr::PtrOffset {
        base: Box::new(base),
        offset: by,
    }
}

fn store(ptr: HirExpr, ty: NirType, rhs: HirExpr) -> HirStmt {
    HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(ptr),
            ty,
        },
        rhs,
    }
}

fn typed_call(target: &str, args: Vec<HirExpr>, ty: NirType) -> HirExpr {
    HirExpr::Call {
        origin: None,
        target: target.into(),
        args,
        ty,
    }
}

fn expr_stmt(expr: HirExpr) -> HirStmt {
    HirStmt::Expr(expr, Default::default())
}

/// `function(body)` with extra locals.
fn py_locals(locals: Vec<(&str, NirType)>, body: Vec<HirStmt>) -> String {
    let mut function = function(body);
    for (index, (name, ty)) in locals.into_iter().enumerate() {
        function.locals.push(binding(
            name,
            ty,
            NirBindingOrigin::StackOffset(-64 - 16 * index as i64),
        ));
    }
    py_function(&function, &MlilPreviewOptions::default())
}

#[test]
fn loads_and_stores_name_their_width() {
    let code = py(vec![
        assign("x", load(offset(var("p"), 8), u16t())),
        store(var("p"), u16t(), var("x")),
        expr_stmt(load(var("p"), s32())),
        expr_stmt(load(var("p"), int(64, false))),
        expr_stmt(load(var("p"), float(64))),
        expr_stmt(load(var("p"), ptr_to(u16t()))),
        expr_stmt(load(var("p"), NirType::Bool)),
        ret(c32(0)),
    ]);
    assert!(code.contains("    x = mem.u16[p + 8]\n"), "{code}");
    assert!(code.contains("    mem.u16[p] = u16(x)\n"), "{code}");
    for view in ["s32", "u64", "f64", "ptr", "bool"] {
        assert!(
            code.contains(&format!("    mem.{view}[p]\n")),
            "{view}: {code}"
        );
    }
}

#[test]
fn pointer_arithmetic_scales_by_stride() {
    let code = py_locals(
        vec![("q", ptr_to(int(8, false)))],
        vec![
            assign("q", bin(HirBinaryOp::Add, var("p"), c32(1), ptr_to(u16t()))),
            assign(
                "q",
                bin(HirBinaryOp::Sub, var("p"), var("n"), ptr_to(u16t())),
            ),
            ret(c32(0)),
        ],
    );
    assert!(code.contains("    q = ptr(p + 2)\n"), "{code}");
    assert!(code.contains("    q = ptr(p - n * 2)\n"), "{code}");
}

#[test]
fn an_integer_node_steps_a_pointer_by_bytes() {
    // p + n under an integer node counts bytes, as the C print casts p.
    let sum = bin(HirBinaryOp::Add, var("p"), var("n"), int(64, false));
    let code = py(vec![store(sum, u16t(), var("x")), ret(c32(0))]);
    assert!(code.contains("    mem.u16[p + n] = u16(x)\n"), "{code}");
}

#[test]
fn a_byte_pointer_node_steps_a_pointer_by_bytes() {
    // p + n under a `void *` node counts bytes, as the C print casts p.
    let step = ptr_to(NirType::Unknown);
    let sum = bin(HirBinaryOp::Add, var("p"), var("n"), step);
    let code = py(vec![store(sum, u16t(), var("x")), ret(c32(0))]);
    assert!(code.contains("    mem.u16[p + n] = u16(x)\n"), "{code}");
}

#[test]
fn store_binds_the_address_first_when_both_sides_have_effects() {
    let g = || typed_call("g", vec![], ptr_to(u16t()));
    let code = py(vec![
        store(g(), u16t(), call("h")),
        store(var("p"), u16t(), call("h")),
        store(g(), u16t(), var("x")),
        store(
            load(var("p"), ptr_to(u16t())),
            u16t(),
            load(var("p"), u16t()),
        ),
        ret(c32(0)),
    ]);
    assert!(
        code.contains("    _a1 = g()\n    mem.u16[_a1] = u16(h())\n"),
        "{code}"
    );
    assert!(code.contains("    mem.u16[p] = u16(h())\n"), "{code}");
    assert!(code.contains("    mem.u16[g()] = u16(x)\n"), "{code}");
    assert!(
        code.contains("    _a2 = mem.ptr[p]\n    mem.u16[_a2] = mem.u16[p]\n"),
        "{code}"
    );
}

#[test]
fn field_and_index_keep_names_as_comments() {
    let code = py(vec![
        assign(
            "u",
            HirExpr::FieldAccess {
                base: Box::new(var("p")),
                field_name: "len".into(),
                offset: 16,
                ty: int(32, false),
            },
        ),
        assign(
            "x",
            HirExpr::Index {
                base: Box::new(var("p")),
                index: Box::new(var("n")),
                elem_ty: u16t(),
            },
        ),
        ret(c32(0)),
    ]);
    assert!(
        code.contains("    u = mem.u32[p + 16]  # ->len\n"),
        "{code}"
    );
    assert!(code.contains("    x = mem.u16[p + n * 2]\n"), "{code}");
}

#[test]
fn aggregate_copy_reads_bytes() {
    let copy = || HirExpr::AggregateCopy {
        src: Box::new(var("p")),
        size: 24,
    };
    let code = py_locals(
        vec![("s", agg(24)), ("q", ptr_to(agg(24)))],
        vec![
            assign("s", copy()),
            store(var("q"), agg(24), copy()),
            ret(c32(0)),
        ],
    );
    assert!(code.contains("    s: bytes = bytes(24)\n"), "{code}");
    assert!(code.contains("    s = mem.read(p, 24)\n"), "{code}");
    assert!(
        code.contains("    mem.write(q, mem.read(p, 24))\n"),
        "{code}"
    );
}

#[test]
fn address_taken_locals_live_in_a_frame_slot() {
    let code = py(vec![
        expr_stmt(typed_call(
            "g",
            vec![HirExpr::AddressOfLocal("x".into())],
            s32(),
        )),
        assign("x", c32(5)),
        assign("u", add(var("x"), c32(1))),
        ret(var("x")),
    ]);
    assert!(code.contains("    x = frame.slot(4)\n"), "{code}");
    assert!(!code.contains("x: s32"), "{code}");
    assert!(code.contains("    u: u64 = 0\n"), "{code}");
    assert!(code.contains("    g(x)\n"), "{code}");
    assert!(code.contains("    mem.s32[x] = 5\n"), "{code}");
    assert!(
        code.contains("    u = u64(s32(mem.s32[x] + 1))\n"),
        "{code}"
    );
    assert!(code.contains("    return mem.s32[x]\n"), "{code}");
}

#[test]
fn aggregate_locals_accessed_by_field_live_in_a_frame_slot() {
    let field = |name: &str, at: u32| HirExpr::FieldAccess {
        base: Box::new(var("s")),
        field_name: name.into(),
        offset: at,
        ty: int(32, false),
    };
    let code = py_locals(
        vec![("s", agg(8))],
        vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::FieldAccess {
                    base: Box::new(var("s")),
                    field_name: "b".into(),
                    offset: 4,
                    ty: int(32, false),
                },
                rhs: c32(7),
            },
            assign("u", field("b", 4)),
            ret(c32(0)),
        ],
    );
    assert!(code.contains("    s = frame.slot(8)\n"), "{code}");
    assert!(code.contains("    mem.u32[s + 4] = 7  # .b\n"), "{code}");
    assert!(code.contains("    u = mem.u32[s + 4]  # .b\n"), "{code}");
}

#[test]
fn globals_are_listed_defined_and_read_through_their_address() {
    let mut options = MlilPreviewOptions::default();
    options.global_names.insert(0x404010, "G".into());
    let mut function = function(vec![
        assign("u", var("G")),
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("G".into()),
            rhs: c32(3),
        },
        assign("q", HirExpr::AddressOfGlobal("G".into())),
        ret(c32(0)),
    ]);
    function.locals.push(binding(
        "q",
        ptr_to(int(8, false)),
        NirBindingOrigin::StackOffset(-24),
    ));
    let code = py_function(&function, &options);
    // The C print's declaration types `G` from the constant stored to it.
    assert!(code.contains("# extern G: s32\n"), "{code}");
    assert!(code.contains("define(\"G\", 0x404010)\n"), "{code}");
    assert!(
        code.contains("    u = u64(mem.s32[addr(\"G\")])\n"),
        "{code}"
    );
    assert!(code.contains("    mem.s32[addr(\"G\")] = 3\n"), "{code}");
    assert!(code.contains("    q = addr(\"G\")\n"), "{code}");
}

#[test]
fn string_literals_keep_every_byte() {
    let name = format!("\"{}\"", "a\"\\\u{0}1\u{e9}".escape_default());
    let code = py(vec![
        expr_stmt(typed_call(
            "puts",
            vec![HirExpr::AddressOfGlobal(name)],
            s32(),
        )),
        ret(c32(0)),
    ]);
    assert!(
        code.contains(r#"    puts(cstr(b"a\"\\\x001\xc3\xa9\x00"))"#),
        "{code}"
    );
}

#[test]
fn indirect_calls_use_icall() {
    let code = py(vec![
        assign(
            "x",
            typed_call(
                fission_midend_core::labels::OPAQUE_INDIRECT_CALL,
                vec![var("p"), var("n"), load(var("p"), u16t())],
                s32(),
            ),
        ),
        ret(var("x")),
    ]);
    assert!(code.contains("    x = icall(p, n, mem.u16[p])\n"), "{code}");
}

#[test]
fn variadic_definitions_take_star_va() {
    let mut function = function(vec![
        HirStmt::VaStart {
            va_list: var("u"),
            last_named_param: "n".into(),
        },
        ret(c32(0)),
    ]);
    function.params.truncate(1);
    function.variadic_fixed_arity = Some(1);
    let code = py_function(&function, &MlilPreviewOptions::default());
    assert!(code.contains("\ndef f(n: s32, *va) -> s32:\n"), "{code}");
    assert!(code.contains("    u = va_start(va)\n"), "{code}");
}

/// The C print of `function(body)`.
fn c_print(body: Vec<HirStmt>) -> String {
    super::render_final_surface_of_tree(
        &function(body),
        &MlilPreviewOptions::default(),
        None,
        &std::collections::HashMap::new(),
    )
    .expect("C")
    .0
}

/// The names of `names` called in `text`, in order.
fn calls_in_order(text: &str, names: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    let mut index = 0;
    while index < text.len() {
        let rest = &text[index..];
        let hit = names
            .iter()
            .filter_map(|name| rest.find(&format!("{name}(")).map(|at| (at, *name)))
            .min();
        let Some((at, name)) = hit else {
            break;
        };
        let before = text[..index + at].chars().last();
        if !before.is_some_and(|ch| ch.is_alphanumeric() || ch == '_') {
            found.push(name.to_string());
        }
        index += at + name.len() + 1;
    }
    found
}

#[test]
fn calls_loads_and_stores_keep_their_count_and_order() {
    let body = vec![
        assign("x", call("first")),
        HirStmt::If {
            origin: Default::default(),
            cond: var("n"),
            then_body: vec![store(var("p"), u16t(), call("second"))],
            else_body: vec![run("third")],
        },
        expr_stmt(typed_call("fourth", vec![load(var("p"), u16t())], s32())),
        ret(add(call("fifth"), load(offset(var("p"), 2), s32()))),
    ];
    let names = ["first", "second", "third", "fourth", "fifth"];
    let c_text = c_print(body.clone());
    // The function body, below any prototypes.
    let c_body = &c_text[c_text.rfind("\n{\n").expect("a C body")..];
    let c_calls = calls_in_order(c_body, &names);
    assert_eq!(c_calls.len(), 5, "{c_calls:?}");
    let code = py(body.clone());
    let definition = &code[code.find("\ndef ").expect("a definition")..];
    assert_eq!(calls_in_order(definition, &names), c_calls);

    let mut accesses = 0;
    super::common::for_each_expr_in_function(&function(body.clone()), &mut |expr| {
        if matches!(expr, HirExpr::Load { .. }) {
            accesses += 1;
        }
    });
    accesses += body
        .iter()
        .flat_map(|stmt| match stmt {
            HirStmt::If { then_body, .. } => then_body.iter().collect::<Vec<_>>(),
            other => vec![other],
        })
        .filter(|stmt| {
            matches!(
                stmt,
                HirStmt::Assign {
                    lhs: HirLValue::Deref { .. },
                    ..
                }
            )
        })
        .count();
    assert_eq!(definition.matches("mem.").count(), accesses, "{code}");
}

#[test]
fn an_address_taken_parameter_moves_to_a_frame_slot() {
    let code = py(vec![
        expr_stmt(typed_call(
            "g",
            vec![HirExpr::AddressOfLocal("n".into())],
            s32(),
        )),
        ret(var("n")),
    ]);
    assert!(
        code.contains("    _a1 = frame.slot(4)\n    mem.s32[_a1] = n\n    n = _a1\n"),
        "{code}"
    );
    assert!(code.contains("    return mem.s32[n]\n"), "{code}");
}

// ---- structured control flow (spec §5) ----

use super::walk::lower;
use fission_midend_core::ir::HirSwitchCase;

fn lt10() -> HirExpr {
    bin(HirBinaryOp::SLt, var("x"), c32(10), NirType::Bool)
}

fn incr() -> HirStmt {
    assign("x", add(var("x"), c32(1)))
}

fn while_(cond: HirExpr, body: Vec<HirStmt>) -> HirStmt {
    HirStmt::While {
        origin: Default::default(),
        cond,
        body,
    }
}

fn do_while(body: Vec<HirStmt>, cond: HirExpr) -> HirStmt {
    HirStmt::DoWhile {
        origin: Default::default(),
        body,
        cond,
    }
}

fn for_(body: Vec<HirStmt>) -> HirStmt {
    HirStmt::For {
        origin: Default::default(),
        init: Some(Box::new(assign("x", c32(0)))),
        cond: Some(lt10()),
        update: Some(Box::new(incr())),
        body,
    }
}

fn if_then(cond: HirExpr, then_body: Vec<HirStmt>) -> HirStmt {
    HirStmt::If {
        origin: Default::default(),
        cond,
        then_body,
        else_body: vec![],
    }
}

fn switch(expr: HirExpr, cases: Vec<(Vec<i64>, Vec<HirStmt>)>, default: Vec<HirStmt>) -> HirStmt {
    HirStmt::Switch {
        origin: Default::default(),
        expr,
        cases: cases
            .into_iter()
            .map(|(values, body)| HirSwitchCase { values, body })
            .collect(),
        default,
    }
}

#[test]
fn while_loops_print_directly() {
    let code = py(vec![while_(lt10(), vec![incr()]), ret(var("x"))]);
    assert!(
        code.contains("    while x < 10:\n        x = s32(x + 1)\n"),
        "{code}"
    );
}

#[test]
fn a_for_without_continue_ends_its_body_with_the_update() {
    let code = py(vec![for_(vec![run("g")]), ret(var("x"))]);
    assert!(
        code.contains("    x = 0\n    while x < 10:\n        g()\n        x = s32(x + 1)\n"),
        "{code}"
    );
}

#[test]
fn a_for_with_continue_keeps_update_and_condition_once() {
    let code = py(vec![
        for_(vec![if_then(var("n"), vec![HirStmt::Continue]), run("g")]),
        ret(var("x")),
    ]);
    assert!(
        code.contains(
            "    x = 0
    _first1 = True
    while True:
        if not _first1:
            x = s32(x + 1)
        _first1 = False
        if not (x < 10):
            break
        if n != 0:
            continue
        g()
"
        ),
        "{code}"
    );
    assert_eq!(code.matches("x = s32(x + 1)").count(), 1, "{code}");
}

#[test]
fn a_do_while_with_continue_still_tests_the_condition() {
    let code = py(vec![
        do_while(
            vec![if_then(var("n"), vec![HirStmt::Continue]), incr()],
            lt10(),
        ),
        ret(var("x")),
    ]);
    assert!(
        code.contains(
            "    _first1 = True
    while True:
        if not _first1 and not (x < 10):
            break
        _first1 = False
        if n != 0:
            continue
        x = s32(x + 1)
"
        ),
        "{code}"
    );
    let code = py(vec![do_while(vec![incr()], lt10()), ret(var("x"))]);
    assert!(
        code.contains(
            "    while True:\n        x = s32(x + 1)\n        if not (x < 10):\n            break\n"
        ),
        "{code}"
    );
}

#[test]
fn a_continue_inside_a_plain_switch_is_plain() {
    let code = py(vec![
        while_(
            lt10(),
            vec![
                switch(var("x"), vec![(vec![1], vec![HirStmt::Continue])], vec![]),
                incr(),
            ],
        ),
        ret(var("x")),
    ]);
    // A `match` is not a loop: `continue` reaches the `while`.
    assert!(
        code.contains("            case 1:\n                continue\n"),
        "{code}"
    );
}

#[test]
fn a_switch_is_a_match() {
    let code = py(vec![
        switch(
            var("n"),
            vec![
                (vec![1, 2], vec![run("a"), HirStmt::Break]),
                (vec![3], vec![run("b"), HirStmt::Break]),
            ],
            vec![run("c")],
        ),
        ret(c32(0)),
    ]);
    assert!(
        code.contains(
            "    match n:\n        case 1 | 2:\n            a()\n        case 3:\n            b()\n        case _:\n            c()\n"
        ),
        "{code}"
    );
    let code = py(vec![
        switch(call("g"), vec![(vec![1], vec![run("a")])], vec![]),
        ret(c32(0)),
    ]);
    assert!(
        code.contains("    _sw1 = g()\n    match _sw1:\n        case 1:\n            a()\n        case _:\n            pass\n"),
        "{code}"
    );
}

#[test]
fn switch_fall_through_runs_following_bodies_once() {
    let code = py(vec![
        switch(
            var("n"),
            vec![
                (
                    vec![1],
                    vec![
                        run("a"),
                        HirStmt::Goto(crate::render::SWITCH_FALLTHROUGH_SENTINEL.into()),
                    ],
                ),
                (vec![2], vec![run("b")]),
            ],
            vec![run("c")],
        ),
        ret(c32(0)),
    ]);
    assert!(
        code.contains(
            "    match n:
        case 1:
            _sw1 = 0
        case 2:
            _sw1 = 1
        case _:
            _sw1 = 2
    while True:
        if _sw1 <= 0:
            a()
        if _sw1 <= 1:
            b()
            break
        if _sw1 <= 2:
            c()
        break
"
        ),
        "{code}"
    );
    let definition = &code[code.find("\ndef ").expect("a definition")..];
    assert_eq!(
        calls_in_order(definition, &["a", "b", "c"]),
        ["a", "b", "c"],
        "{code}"
    );
}

#[test]
fn a_mid_case_break_leaves_only_the_switch() {
    let code = py(vec![
        while_(
            lt10(),
            vec![
                switch(
                    var("n"),
                    vec![(
                        vec![1],
                        vec![
                            if_then(var("x"), vec![HirStmt::Break]),
                            run("a"),
                            HirStmt::Break,
                        ],
                    )],
                    vec![],
                ),
                incr(),
            ],
        ),
        ret(var("x")),
    ]);
    assert!(
        code.contains(
            "    while x < 10:
        while True:
            match n:
                case 1:
                    if x != 0:
                        break
                    a()
                    break
                case _:
                    pass
            break
        x = s32(x + 1)
"
        ),
        "{code}"
    );
}

#[test]
fn a_continue_out_of_a_wrapped_switch_uses_a_flag() {
    let code = py(vec![
        while_(
            lt10(),
            vec![
                switch(
                    var("n"),
                    vec![(
                        vec![1],
                        vec![if_then(var("x"), vec![HirStmt::Break]), HirStmt::Continue],
                    )],
                    vec![],
                ),
                incr(),
            ],
        ),
        ret(var("x")),
    ]);
    assert!(
        code.contains(
            "    while x < 10:
        _brk1 = False
        while True:
            match n:
                case 1:
                    if x != 0:
                        break
                    _brk1 = True
                    break
                case _:
                    pass
            break
        if _brk1:
            continue
        x = s32(x + 1)
"
        ),
        "{code}"
    );
}

#[test]
fn tangled_exits_ask_for_the_state_machine() {
    // `continue` from a wrapped switch inside a wrapped switch crosses two
    // Python loops (both wrappers) to reach the `while`.
    let wrapped = |inner: Vec<HirStmt>| {
        switch(
            var("x"),
            vec![(vec![1], {
                let mut body = vec![if_then(var("x"), vec![HirStmt::Break])];
                body.extend(inner);
                body
            })],
            vec![],
        )
    };
    let one = lower(&[while_(var("n"), vec![wrapped(vec![HirStmt::Continue])])]);
    assert!(!python::needs_state_machine(&one.body));
    let two = lower(&[while_(
        var("n"),
        vec![wrapped(vec![wrapped(vec![HirStmt::Continue])])],
    )]);
    assert!(python::needs_state_machine(&two.body));
}

// ---- the state machine and CPython's limits (spec §5, §6) ----

fn goto(label: &str) -> HirStmt {
    HirStmt::Goto(label.into())
}

fn label(name: &str) -> HirStmt {
    HirStmt::Label(name.into())
}

#[test]
fn a_forward_goto_prints_a_state_machine() {
    for body in [
        vec![
            if_then(var("n"), vec![goto("out")]),
            run("work"),
            label("out"),
            ret(c32(0)),
        ],
        vec![
            label("again"),
            run("work"),
            if_then(var("n"), vec![goto("again")]),
            ret(c32(0)),
        ],
    ] {
        let code = py(body);
        for shape in [
            "    _state = 0\n",
            "    while True:\n",
            "        match _state:\n",
            "            case 0:\n",
        ] {
            assert!(code.contains(shape), "{shape:?}: {code}");
        }
        let definition = &code[code.find("\ndef ").expect("a definition")..];
        assert_eq!(calls_in_order(definition, &["work"]), ["work"], "{code}");
    }
}

#[test]
fn the_state_machine_falls_off_with_the_zero_return() {
    let code = py(vec![
        if_then(var("n"), vec![goto("end")]),
        run("work"),
        label("end"),
    ]);
    assert!(code.contains("match _state:"), "{code}");
    assert!(
        code.contains("return 0  # fission: no value in C\n"),
        "{code}"
    );
}

#[test]
fn calls_keep_their_count_and_order_through_gotos_and_loops() {
    // The Rust emitter's body: a goto over a call, then a do-while.
    let body = vec![
        assign("x", call("first")),
        if_then(var("n"), vec![goto("skip")]),
        run("second"),
        label("skip"),
        do_while(vec![run("third")], call("fourth")),
        HirStmt::Return(Some(call("fifth")), Default::default()),
    ];
    let names = ["first", "second", "third", "fourth", "fifth"];
    let c_text = c_print(body.clone());
    let c_body = &c_text[c_text.rfind("\n{\n").expect("a C body")..];
    let c_calls = calls_in_order(c_body, &names);
    assert_eq!(c_calls.len(), 5, "{c_calls:?}");
    let code = py(body);
    assert!(code.contains("match _state:"), "{code}");
    // The state machine's `case` arms follow its block numbering, not the
    // source; `_state` decides the run order. Each call is printed once.
    let definition = &code[code.find("\ndef ").expect("a definition")..];
    let mut printed = calls_in_order(definition, &names);
    printed.sort();
    let mut expected = c_calls;
    expected.sort();
    assert_eq!(printed, expected, "{code}");
}

#[test]
fn deep_loop_nesting_falls_back_to_the_state_machine() {
    let mut body = vec![incr()];
    for _ in 0..25 {
        body = vec![while_(lt10(), body)];
    }
    body.push(ret(var("x")));
    let code = py(body);
    assert!(code.contains("match _state:"), "{code}");
}

#[test]
fn an_expression_too_deep_for_cpython_is_refused() {
    let mut value = var("n");
    for _ in 0..200 {
        value = add(var("n"), value);
    }
    let function = function(vec![ret(value)]);
    assert_eq!(
        python::render(&function, &MlilPreviewOptions::default()),
        Err(python::PythonLimitExceeded(
            "python: expression nesting exceeds CPython's limit"
        ))
    );
}

#[test]
fn symbol_names_print_as_valid_python_strings() {
    let mut options = MlilPreviewOptions::default();
    options
        .global_names
        .insert(0x404010, "odd\u{1b}\"name".into());
    let code = py_with(
        vec![
            assign("u", HirExpr::AddressOfGlobal("odd\u{1b}\"name".into())),
            ret(c32(0)),
        ],
        &options,
    );
    assert!(
        code.contains(r#"define("odd\x1b\"name", 0x404010)"#),
        "{code}"
    );
    assert!(code.contains(r#"addr("odd\x1b\"name")"#), "{code}");
}

// ---- the public surface ----

#[test]
fn the_python_backend_is_selected_by_the_render_options() {
    let options = MlilPreviewOptions {
        output_language: super::super::OutputLanguage::Python,
        ..Default::default()
    };
    let (code, mappings) = super::render_final_surface_of_tree(
        &function(vec![ret(var("n"))]),
        &options,
        None,
        &std::collections::HashMap::new(),
    )
    .expect("python is available");
    assert!(code.starts_with("# Python rendering (fission)"), "{code}");
    assert!(mappings.is_empty());
    assert!(super::output_language_available(
        super::super::OutputLanguage::Python
    ));
}

#[test]
fn a_function_too_deep_for_cpython_is_a_render_surface_error() {
    let mut value = var("n");
    for _ in 0..200 {
        value = add(var("n"), value);
    }
    let options = MlilPreviewOptions {
        output_language: super::super::OutputLanguage::Python,
        ..Default::default()
    };
    assert_eq!(
        super::render_final_surface_of_tree(
            &function(vec![ret(value)]),
            &options,
            None,
            &std::collections::HashMap::new(),
        ),
        Err(super::RenderSurfaceError::PythonLimit(
            "python: expression nesting exceeds CPython's limit"
        ))
    );
}

// ---- final review fixes ----

#[test]
fn a_field_store_alone_still_moves_the_aggregate_to_memory() {
    let store_field = |name: &str, at: u32, rhs: HirExpr| HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::FieldAccess {
            base: Box::new(var("s")),
            field_name: name.into(),
            offset: at,
            ty: int(32, false),
        },
        rhs,
    };
    let store_element = HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Index {
            base: Box::new(var("v")),
            index: Box::new(c32(1)),
            elem_ty: int(32, false),
        },
        rhs: c32(2),
    };
    let code = py_locals(
        vec![("s", agg(8)), ("v", agg(8))],
        vec![
            store_field("b", 4, c32(7)),
            store_element,
            expr_stmt(typed_call("g", vec![var("s"), var("v")], s32())),
            ret(c32(0)),
        ],
    );
    assert!(code.contains("    s = frame.slot(8)\n"), "{code}");
    assert!(code.contains("    v = frame.slot(8)\n"), "{code}");
    assert!(code.contains("    mem.u32[s + 4] = 7  # .b\n"), "{code}");
    assert!(code.contains("    mem.u32[v + 4] = 2\n"), "{code}");
}

#[test]
fn widening_an_f32_result_rounds_it_first() {
    let code = py_f(vec![
        assign(
            "d",
            cast(float(64), fbin(HirBinaryOp::Add, var("a"), var("b"), 32)),
        ),
        assign(
            "t",
            cast(float(80), fbin(HirBinaryOp::Mul, var("a"), var("b"), 32)),
        ),
        ret(c32(0)),
    ]);
    assert!(code.contains("    d = f32(a + b)\n"), "{code}");
    assert!(code.contains("    t = f32(a * b)\n"), "{code}");
}

#[test]
fn a_callee_named_like_a_python_builtin_is_not_the_builtin() {
    let code = py(vec![
        expr_stmt(typed_call("round", vec![], s32())),
        expr_stmt(typed_call("open", vec![], s32())),
        ret(c32(0)),
    ]);
    assert!(code.contains("    round_()\n"), "{code}");
    assert!(code.contains("    open_()\n"), "{code}");
    assert!(!code.contains(" round()"), "{code}");
}

#[test]
fn aggregate_and_scalar_conversions_go_through_bytes() {
    let code = py_locals(
        vec![("s", agg(8)), ("h", agg(2))],
        vec![
            assign("s", cast(agg(8), var("u"))),
            assign("x", cast(s32(), var("s"))),
            assign("h", cast(agg(2), var("n"))),
            ret(c32(0)),
        ],
    );
    assert!(
        code.contains("    s = u.to_bytes(8, \"little\")\n"),
        "{code}"
    );
    assert!(
        code.contains("    x = int.from_bytes(s[0:4], \"little\", signed=True)\n"),
        "{code}"
    );
    assert!(
        code.contains("    h = u32(n).to_bytes(4, \"little\")[0:2]\n"),
        "{code}"
    );
}

#[test]
fn a_constant_copied_into_an_aggregate_is_parenthesized() {
    let code = py_locals(
        vec![("s", agg(8))],
        vec![assign("s", cast(agg(8), c32(0))), ret(c32(0))],
    );
    assert!(
        code.contains("    s = (0).to_bytes(4, \"little\") + bytes(4)\n"),
        "{code}"
    );
}

#[test]
fn x87_constants_print_like_the_c_print() {
    let code = py_f(vec![assign("t", HirExpr::Const(1, float(80))), ret(c32(0))]);
    assert!(code.contains("    t = 1.0\n"), "{code}");
}

#[test]
fn a_store_through_an_in_memory_pointer_loads_the_pointer_first() {
    let code = py_locals(
        vec![("q", ptr_to(int(32, false)))],
        vec![
            expr_stmt(typed_call(
                "g",
                vec![HirExpr::AddressOfLocal("q".into())],
                s32(),
            )),
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::FieldAccess {
                    base: Box::new(var("q")),
                    field_name: "f".into(),
                    offset: 4,
                    ty: int(32, false),
                },
                rhs: call("h"),
            },
            ret(c32(0)),
        ],
    );
    assert!(
        code.contains("    _a1 = mem.ptr[q] + 4  # ->f\n    mem.u32[_a1] = u32(h())\n"),
        "{code}"
    );
}

#[test]
fn a_field_of_an_aggregate_value_reads_a_target_sized_pointer() {
    let mut function = function(vec![
        assign(
            "x",
            cast(
                s32(),
                HirExpr::FieldAccess {
                    base: Box::new(typed_call("g", vec![], agg(8))),
                    field_name: "p".into(),
                    offset: 4,
                    ty: ptr_to(u16t()),
                },
            ),
        ),
        ret(c32(0)),
    ]);
    function.is_64bit = false;
    let code = py_function(&function, &MlilPreviewOptions::default());
    assert!(code.contains("g()[4:4 + 4]"), "{code}");
}

#[test]
fn a_signed_division_reads_a_pointer_signed() {
    let quotient = bin(
        HirBinaryOp::Div,
        var("p"),
        HirExpr::Const(4, int(64, true)),
        int(64, true),
    );
    let code = py(vec![assign("x", quotient), ret(c32(0))]);
    let line = code
        .lines()
        .find(|line| line.contains("x = "))
        .unwrap_or("");
    assert!(line.contains("s64(p)"), "{code}");
}
