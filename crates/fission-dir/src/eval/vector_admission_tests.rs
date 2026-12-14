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
