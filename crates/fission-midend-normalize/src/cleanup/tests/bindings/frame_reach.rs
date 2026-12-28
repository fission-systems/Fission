use super::*;

/// When a lower stack slot's address is taken (`&local_4`), adjacent higher
/// stack slots (`local_3`, `local_2`, `local_1`) are reachable through pointer
/// arithmetic and must not be pruned (or later deleted as dead local clobbers).
#[test]
fn prune_unused_dead_local_bindings_keeps_slots_reached_by_lower_address() {
    let mut func = adjacent_byte_slots();
    prune_unused_dead_local_bindings(&mut func);

    assert_eq!(
        local_names(&func),
        vec!["local_4", "local_3", "local_2", "local_1"]
    );
    eliminate_dead_local_clobber_assigns(&mut func);
    assert_eq!(func.body.len(), 5);
}

fn adjacent_byte_slots() -> PreHirFunction {
    let slot = |name: &str, offset: i64| PreHirBinding {
        name: name.to_string(),
        ty: NirType::Int {
            bits: 8,
            signed: false,
        },
        surface_type_name: None,
        origin: Some(NirBindingOrigin::StackOffset(offset)),
        initializer: None,
    };
    let u8_ty = NirType::Int {
        bits: 8,
        signed: false,
    };
    let u64_ty = NirType::Int {
        bits: 64,
        signed: false,
    };
    PreHirFunction {
        name: "crypt".to_string(),
        locals: vec![
            slot("local_4", -4),
            slot("local_3", -3),
            slot("local_2", -2),
            slot("local_1", -1),
        ],
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("local_4".to_string()),
                rhs: PreHirExpr::Const(0x11, u8_ty.clone()),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("local_3".to_string()),
                rhs: PreHirExpr::Const(0x22, u8_ty.clone()),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("local_2".to_string()),
                rhs: PreHirExpr::Const(0x33, u8_ty.clone()),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("local_1".to_string()),
                rhs: PreHirExpr::Const(0x44, u8_ty.clone()),
            },
            PreHirStmt::Return(
                Some(PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::AddressOfLocal("local_4".to_string())),
                        rhs: Box::new(PreHirExpr::Const(1, u64_ty.clone())),
                        ty: u64_ty,
                    }),
                    ty: u8_ty,
                }),
                Default::default(),
            ),
        ],
        ..Default::default()
    }
}
