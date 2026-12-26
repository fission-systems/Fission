use super::super::apply_variable_merge_pass;
use crate::prelude::*;

#[test]
fn test_stack_slot_coalescing_and_domain_separation() {
    // Direct stack offset 1: offset -16, size 4
    let b1 = PreHirBinding {
        name: "local_10".to_string(),
        ty: NirType::Int {
            bits: 32,
            signed: false,
        },
        surface_type_name: None,
        origin: Some(NirBindingOrigin::StackOffset(-16)),
        initializer: None,
    };

    // Direct stack offset 2: offset -14, size 4 (overlaps with -16)
    let b2 = PreHirBinding {
        name: "local_0e".to_string(),
        ty: NirType::Int {
            bits: 32,
            signed: false,
        },
        surface_type_name: None,
        origin: Some(NirBindingOrigin::StackOffset(-14)),
        initializer: None,
    };

    // Derived stack offset: offset -8, size 4 (different offset)
    let b3 = PreHirBinding {
        name: "derived_08".to_string(),
        ty: NirType::Int {
            bits: 32,
            signed: false,
        },
        surface_type_name: None,
        origin: Some(NirBindingOrigin::DerivedFromStackOffset(-8)),
        initializer: None,
    };

    let mut func = PreHirFunction {
        name: "test_fn".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![],
        locals: vec![b1, b2, b3],
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("local_10".to_string()),
                rhs: PreHirExpr::Const(
                    1,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                ),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("local_0e".to_string()),
                rhs: PreHirExpr::Const(
                    2,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                ),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("derived_08".to_string()),
                rhs: PreHirExpr::Const(
                    3,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                ),
            },
        ],
        ..Default::default()
    };

    let changed = apply_variable_merge_pass(&mut func);
    assert!(changed);

    // local_10 and local_0e should be merged (same domain, overlapping spans)
    // derived_08 should NOT be merged (different domain and different offset)
    let names: Vec<String> = func.locals.iter().map(|l| l.name.clone()).collect();
    assert!(names.contains(&"local_10".to_string()) || names.contains(&"local_0e".to_string()));
    assert!(names.contains(&"derived_08".to_string()));
    assert_eq!(func.locals.len(), 2);
}

#[test]
fn overlapping_stack_views_at_different_offsets_do_not_merge_when_one_is_read() {
    // Write a 32-byte aggregate at stack offset 0, then read a 4-byte dword at
    // stack offset 8. Renaming the dword read to the enclosing aggregate drops
    // the +8 offset and compares a 32-byte struct with a scalar.
    let agg_ty = NirType::Aggregate {
        size: 32,
        fields: Vec::new(),
    };
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let mut func = PreHirFunction {
        name: "spare_for_like".to_string(),
        locals: vec![
            PreHirBinding {
                name: "local_50".to_string(),
                ty: agg_ty.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::StackOffset(0)),
                initializer: None,
            },
            PreHirBinding {
                name: "local_48".to_string(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::StackOffset(8)),
                initializer: None,
            },
        ],
        return_type: u32_ty.clone(),
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("local_50".to_string()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("p".to_string())),
                    ty: agg_ty,
                },
            },
            PreHirStmt::Return(
                Some(PreHirExpr::Var("local_48".to_string())),
                Default::default(),
            ),
        ],
        ..Default::default()
    };

    apply_variable_merge_pass(&mut func);

    assert_eq!(
        func.locals.len(),
        2,
        "overlapping stack views at different offsets must stay distinct when one is read: {:?}",
        func.locals
    );
    assert!(
        matches!(
            func.body.last(),
            Some(PreHirStmt::Return(Some(PreHirExpr::Var(name)), _)) if name == "local_48"
        ),
        "dword read at offset 8 must not be renamed to aggregate at offset 0: {:?}",
        func.body
    );
}
