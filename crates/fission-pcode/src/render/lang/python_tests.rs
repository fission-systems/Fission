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
