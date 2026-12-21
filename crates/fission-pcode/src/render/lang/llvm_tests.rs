//! Experimental LLVM IR emitter tests.

use super::super::{
    HirBinaryOp, HirExpr, HirFunction, HirLValue, HirStmt, MlilPreviewOptions, NirBinding,
    NirBindingOrigin, NirType,
};
use super::OutputLanguage;
use super::llvm::{LLVM_IR_DIALECT, LLVM_IR_MINIMUM_LLVM};
use super::render_final_surface;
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
    render_final_surface(&function(body), &options, None, &HashMap::new())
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
    render_final_surface(function, &options, None, &HashMap::new())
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
