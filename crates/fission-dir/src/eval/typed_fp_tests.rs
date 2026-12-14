//! Typed scalar FP evaluation through both tree interpreters.

use super::*;
use fission_midend_core::ir::{HirBinaryOp, HirExpr, HirFunction, HirStmt, NirBinding};
use fission_midend_prehir::{
    PreHirBinaryOp, PreHirBinding, PreHirExpr, PreHirFunction, PreHirStmt,
};

#[test]
fn both_tree_interpreters_use_fp_multiplication_and_numeric_return_cast() {
    let int = NirType::Int {
        bits: 32,
        signed: true,
    };
    let float = NirType::Float { bits: 32 };
    let hir = HirFunction {
        params: vec![NirBinding {
            name: "x".into(),
            ty: int.clone(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        return_type: int.clone(),
        body: vec![HirStmt::Return(
            Some(HirExpr::Binary {
                op: HirBinaryOp::Mul,
                lhs: Box::new(HirExpr::Cast {
                    ty: float.clone(),
                    expr: Box::new(HirExpr::Var("x".into())),
                }),
                rhs: Box::new(HirExpr::Const(1.5f32.to_bits() as i64, float.clone())),
                ty: float.clone(),
            }),
            Default::default(),
        )],
        ..HirFunction::default()
    };
    let pre = PreHirFunction {
        params: vec![PreHirBinding {
            name: "x".into(),
            ty: int.clone(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        return_type: int,
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::Mul,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: float.clone(),
                    expr: Box::new(PreHirExpr::Var("x".into())),
                }),
                rhs: Box::new(PreHirExpr::Const(1.5f32.to_bits() as i64, float.clone())),
                ty: float,
            }),
            Default::default(),
        )],
        ..PreHirFunction::default()
    };
    let world = World::default();
    assert_eq!(
        hir::run_typed_scalar(&hir, &[-300], &world).unwrap().ret,
        Some(-450)
    );
    assert_eq!(
        prehir::run_typed_scalar(&pre, &[-300], &world).unwrap().ret,
        Some(-450)
    );
    assert!(run_hir(&hir.body, &hir.params, &hir.locals, &[-300], &world).is_err());
    assert!(run_prehir(&pre.body, &pre.params, &pre.locals, &[-300], &world).is_err());
}

#[test]
fn float_negative_zero_does_not_take_the_true_branch() {
    let float = NirType::Float { bits: 32 };
    let int = NirType::Int {
        bits: 32,
        signed: true,
    };
    let hir = HirFunction {
        return_type: int.clone(),
        body: vec![HirStmt::Return(
            Some(HirExpr::Select {
                cond: Box::new(HirExpr::Const((-0.0f32).to_bits() as i64, float)),
                then_expr: Box::new(HirExpr::Const(1, int.clone())),
                else_expr: Box::new(HirExpr::Const(2, int.clone())),
                ty: int,
            }),
            Default::default(),
        )],
        ..HirFunction::default()
    };
    assert_eq!(
        hir::run_typed_scalar(&hir, &[], &World::default())
            .unwrap()
            .ret,
        Some(2)
    );
}

#[test]
fn typed_tree_records_zero_valued_load_bytes_without_writes() {
    let fp = NirType::Float { bits: 32 };
    let ptr = NirType::Ptr(Box::new(fp.clone()));
    let hir = HirFunction {
        return_type: fp.clone(),
        params: vec![NirBinding {
            name: "p".into(),
            ty: ptr,
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        body: vec![HirStmt::Return(
            Some(HirExpr::Load {
                ptr: Box::new(HirExpr::Var("p".into())),
                ty: fp,
            }),
            Default::default(),
        )],
        ..HirFunction::default()
    };
    let image = [(0x1000, 0), (0x1001, 0), (0x1002, 0), (0x1003, 0)];
    let world = World {
        image: &image,
        ..World::default()
    };
    let run = hir::run_typed_scalar(&hir, &[0x1000], &world).unwrap();
    assert_eq!(run.ret, Some(0));
    assert!(run.writes.is_empty());
    assert_eq!(
        run.reads.into_iter().collect::<Vec<_>>(),
        [0x1000, 0x1001, 0x1002, 0x1003]
    );
}
