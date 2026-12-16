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
