use super::*;
use fission_midend_core::ir::{HirExpr, HirFunction, HirLValue, HirStmt, NirType};

#[test]
fn test_free_names_typed_ast_visitor() {
    let func = HirFunction {
        body: vec![
            // Assigned local temporary: should NOT be in free_names
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("uVar1".to_string()),
                rhs: HirExpr::Const(
                    10,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                ),
            },
            // Read of free variable "RBX" (e.g. caller saved register)
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("uVar2".to_string()),
                rhs: HirExpr::Var("RBX".to_string()),
            },
            HirStmt::Return(Some(HirExpr::Var("uVar1".to_string())), Default::default()),
        ],
        params: Vec::new(),
        locals: Vec::new(),
        ..Default::default()
    };

    let free = hir_free_names(&func);
    assert_eq!(free, vec!["RBX".to_string()]);
}
