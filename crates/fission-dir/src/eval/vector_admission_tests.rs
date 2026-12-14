use super::*;
use fission_midend_core::ir::{HirExpr, HirFunction, HirStmt};
use fission_midend_core::vector::{LaneType, VectorType};

#[test]
fn scalar_evaluator_refuses_vector_type_even_if_it_fits_in_i64() {
    let ty = NirType::Vector(VectorType::new(LaneType::I8, 8).unwrap());
    let function = HirFunction {
        return_type: ty.clone(),
        body: vec![HirStmt::Return(
            Some(HirExpr::Const(0, ty)),
            Default::default(),
        )],
        ..Default::default()
    };
    assert!(hir::run_typed_scalar(&function, &[], &World::default()).is_err());
    assert!(hir::interpret_function(&function, &[]).is_err());
}

#[test]
fn integer_tier_refuses_a_vector_tree_before_running_it() {
    // Parameters are refused when bound; an inner vector expression is
    // only caught by the integer tier's static tree check.
    let vector = NirType::Vector(VectorType::new(LaneType::I32, 2).unwrap());
    let int = NirType::Int {
        bits: 32,
        signed: true,
    };
    let body = [HirStmt::Return(
        Some(HirExpr::Cast {
            ty: int,
            expr: Box::new(HirExpr::Const(5, vector)),
        }),
        Default::default(),
    )];
    let err = hir::interpret(&body, &[], &[], &[]).unwrap_err();
    assert!(err.to_string().contains("vector"), "{err}");
}
