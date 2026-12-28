use super::super::apply_use_driven_type_infer_pass;
use super::{make_func, make_typed_binding};
use crate::prelude::*;

#[test]
fn sign_extended_byte_load_promotes_uchar_ptr_to_char_ptr() {
    let u8_ty = NirType::Int {
        bits: 8,
        signed: false,
    };
    let i8_ty = NirType::Int {
        bits: 8,
        signed: true,
    };
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let body = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("c1".to_owned()),
            rhs: PreHirExpr::Cast {
                ty: i32_ty.clone(),
                expr: Box::new(PreHirExpr::Cast {
                    ty: i8_ty.clone(),
                    expr: Box::new(PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("s1".to_owned())),
                        ty: u8_ty.clone(),
                    }),
                }),
            },
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("c2".to_owned()),
            rhs: PreHirExpr::Cast {
                ty: i32_ty.clone(),
                expr: Box::new(PreHirExpr::Index {
                    base: Box::new(PreHirExpr::Var("s2".to_owned())),
                    index: Box::new(PreHirExpr::Const(1, i32_ty.clone())),
                    elem_ty: u8_ty.clone(),
                }),
            },
        },
    ];
    let mut func = make_func(
        vec![
            make_typed_binding("c1", i32_ty.clone(), NirBindingOrigin::Temp),
            make_typed_binding("c2", i32_ty, NirBindingOrigin::Temp),
        ],
        body,
        NirType::Unknown,
    );
    func.params = vec![
        make_typed_binding(
            "s1",
            NirType::Ptr(Box::new(u8_ty.clone())),
            NirBindingOrigin::ParamIndex(0),
        ),
        make_typed_binding(
            "s2",
            NirType::Ptr(Box::new(u8_ty)),
            NirBindingOrigin::ParamIndex(1),
        ),
    ];
    func.is_64bit = true;

    apply_use_driven_type_infer_pass(&mut func);

    let char_ptr = NirType::Ptr(Box::new(i8_ty));
    assert_eq!(func.params[0].ty, char_ptr);
    assert_eq!(func.params[1].ty, char_ptr);
}

#[test]
fn signed_byte_ptr_back_propagates_through_pointer_copy_aliases() {
    let u8_ty = NirType::Int {
        bits: 8,
        signed: false,
    };
    let i8_ty = NirType::Int {
        bits: 8,
        signed: true,
    };
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let uchar_ptr = NirType::Ptr(Box::new(u8_ty.clone()));
    let body = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("cursor".to_owned()),
            rhs: PreHirExpr::Var("param".to_owned()),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("c".to_owned()),
            rhs: PreHirExpr::Cast {
                ty: i32_ty.clone(),
                expr: Box::new(PreHirExpr::Cast {
                    ty: i8_ty.clone(),
                    expr: Box::new(PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("cursor".to_owned())),
                        ty: u8_ty,
                    }),
                }),
            },
        },
    ];
    let mut func = make_func(
        vec![
            make_typed_binding("cursor", uchar_ptr.clone(), NirBindingOrigin::Temp),
            make_typed_binding("c", i32_ty, NirBindingOrigin::Temp),
        ],
        body,
        NirType::Unknown,
    );
    func.params = vec![make_typed_binding(
        "param",
        uchar_ptr,
        NirBindingOrigin::ParamIndex(0),
    )];
    func.is_64bit = true;

    apply_use_driven_type_infer_pass(&mut func);

    let char_ptr = NirType::Ptr(Box::new(i8_ty));
    assert_eq!(func.locals[0].ty, char_ptr);
    assert_eq!(func.params[0].ty, char_ptr);
}
