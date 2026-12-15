use super::super::apply_use_driven_type_infer_pass;
use super::{make_binding, make_func, make_typed_binding};
use crate::prelude::*;

/// SLt comparison → operand is signed int
#[test]
fn infers_signed_from_slt() {
    let body = vec![PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Binary {
            op: PreHirBinaryOp::SLt,
            lhs: Box::new(PreHirExpr::Var("a".to_owned())),
            rhs: Box::new(PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 32,
                    signed: true,
                },
            )),
            ty: NirType::Bool,
        },
        then_body: vec![].into(),
        else_body: vec![].into(),
    }];
    let mut func = make_func(vec![make_binding("a")], body, NirType::Unknown);
    apply_use_driven_type_infer_pass(&mut func);
    assert_eq!(
        func.locals[0].ty,
        NirType::Int {
            bits: 32,
            signed: true
        }
    );
}

#[test]
fn signed_compare_promotes_unsigned_params_and_return() {
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let body = vec![PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Binary {
            op: PreHirBinaryOp::SLt,
            lhs: Box::new(PreHirExpr::Var("a".to_owned())),
            rhs: Box::new(PreHirExpr::Var("b".to_owned())),
            ty: NirType::Bool,
        },
        then_body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Var("b".to_owned())),
            Default::default(),
        )]
        .into(),
        else_body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Var("a".to_owned())),
            Default::default(),
        )]
        .into(),
    }];
    let mut func = PreHirFunction {
        name: "signed_max".to_owned(),
        int_param_offsets: Vec::new(),
        params: vec![
            make_typed_binding("a", u32_ty.clone(), NirBindingOrigin::ParamIndex(0)),
            make_typed_binding("b", u32_ty.clone(), NirBindingOrigin::ParamIndex(1)),
        ],
        locals: vec![],
        return_type: u32_ty,
        surface_return_type_name: None,
        body,
        ..Default::default()
    };

    assert!(apply_use_driven_type_infer_pass(&mut func));
    let signed_i32 = NirType::Int {
        bits: 32,
        signed: true,
    };
    assert_eq!(func.params[0].ty, signed_i32);
    assert_eq!(func.params[1].ty, signed_i32);
    assert_eq!(func.return_type, signed_i32);
}

#[test]
fn logical_shr_demotes_signed_param_to_unsigned() {
    // count_bits-style: signed stack param used with INT_RIGHT must become uint
    // so C `>>` is logical and `0xFFFFFFFF` terminates.
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let body = vec![PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("x".to_owned()),
        rhs: PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(PreHirExpr::Var("x".to_owned())),
            rhs: Box::new(PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            ty: i32_ty.clone(),
        },
    }];
    let mut func = PreHirFunction {
        name: "count_bits".to_owned(),
        int_param_offsets: Vec::new(),
        params: vec![make_typed_binding(
            "x",
            i32_ty,
            NirBindingOrigin::ParamIndex(0),
        )],
        locals: vec![],
        return_type: NirType::Int {
            bits: 32,
            signed: true,
        },
        surface_return_type_name: None,
        body,
        ..Default::default()
    };
    func.is_64bit = false;

    assert!(apply_use_driven_type_infer_pass(&mut func));
    assert_eq!(
        func.params[0].ty,
        NirType::Int {
            bits: 32,
            signed: false,
        },
        "logical SHR must force unsigned param typing"
    );
}

#[test]
fn logical_shr_through_the_builders_unsigned_view_still_demotes_the_param() {
    // The builder reads an `INT_RIGHT` operand as `(uint)x`. That view must
    // not hide `x` from the logical-shift constraint: the param is demoted to
    // `uint` exactly as for a bare `x >> k`, instead of staying `int` and
    // gaining a cast at every use.
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let body = vec![PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("x".to_owned()),
        rhs: PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(PreHirExpr::Cast {
                ty: u32_ty.clone(),
                expr: Box::new(PreHirExpr::Var("x".to_owned())),
            }),
            rhs: Box::new(PreHirExpr::Const(1, u32_ty.clone())),
            ty: i32_ty.clone(),
        },
    }];
    let mut func = PreHirFunction {
        name: "count_bits".to_owned(),
        int_param_offsets: Vec::new(),
        params: vec![make_typed_binding(
            "x",
            i32_ty.clone(),
            NirBindingOrigin::ParamIndex(0),
        )],
        locals: vec![],
        return_type: i32_ty,
        surface_return_type_name: None,
        body,
        ..Default::default()
    };
    func.is_64bit = false;

    assert!(apply_use_driven_type_infer_pass(&mut func));
    assert_eq!(func.params[0].ty, u32_ty);
}

#[test]
fn logical_shr_through_a_view_of_another_width_does_not_demote() {
    // A `(uint)` view of a 64-bit binding is a truncation, not the same
    // value: it is no evidence about the binding's own signedness.
    let i64_ty = NirType::Int {
        bits: 64,
        signed: true,
    };
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let body = vec![PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("x".to_owned()),
        rhs: PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(PreHirExpr::Cast {
                ty: u32_ty.clone(),
                expr: Box::new(PreHirExpr::Var("x".to_owned())),
            }),
            rhs: Box::new(PreHirExpr::Const(1, u32_ty.clone())),
            ty: u32_ty,
        },
    }];
    let mut func = PreHirFunction {
        name: "f".to_owned(),
        int_param_offsets: Vec::new(),
        params: vec![make_typed_binding(
            "x",
            i64_ty.clone(),
            NirBindingOrigin::ParamIndex(0),
        )],
        locals: vec![],
        return_type: i64_ty.clone(),
        surface_return_type_name: None,
        body,
        ..Default::default()
    };
    func.is_64bit = true;

    apply_use_driven_type_infer_pass(&mut func);
    assert_eq!(func.params[0].ty, i64_ty);
}

fn view_shr_of(name: &str, ty: &NirType) -> PreHirExpr {
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    PreHirExpr::Binary {
        op: PreHirBinaryOp::Shr,
        lhs: Box::new(PreHirExpr::Cast {
            ty: u32_ty.clone(),
            expr: Box::new(PreHirExpr::Var(name.to_owned())),
        }),
        rhs: Box::new(PreHirExpr::Const(1, u32_ty)),
        ty: ty.clone(),
    }
}

fn signed_test_of(name: &str) -> PreHirExpr {
    PreHirExpr::Binary {
        op: PreHirBinaryOp::SLt,
        lhs: Box::new(PreHirExpr::Var(name.to_owned())),
        rhs: Box::new(PreHirExpr::Const(
            0,
            NirType::Int {
                bits: 32,
                signed: true,
            },
        )),
        ty: NirType::Bool,
    }
}

fn local_function(body: Vec<PreHirStmt>, locals: Vec<PreHirBinding>) -> PreHirFunction {
    let mut func = PreHirFunction {
        name: "f".to_owned(),
        int_param_offsets: Vec::new(),
        params: vec![],
        locals,
        return_type: NirType::Int {
            bits: 32,
            signed: true,
        },
        surface_return_type_name: None,
        body,
        ..Default::default()
    };
    func.is_64bit = false;
    func
}

#[test]
fn logical_shr_view_does_not_demote_a_local_that_a_signed_compare_also_uses() {
    // `(uint)x >> 1` is the builder's reading of a shift; `x < 0` is the
    // source's sign test (`sub; jg`). The sign test must win: on a `uint`
    // it is always false. Both statement orders are checked, because with
    // the shift first the signed constraint is merged last and would win
    // even without the rule under test.
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let shift = PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("y".to_owned()),
        rhs: view_shr_of("x", &i32_ty),
    };
    let sign_test = PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("flag".to_owned()),
        rhs: signed_test_of("x"),
    };
    for (order, body) in [
        ("shift first", vec![shift.clone(), sign_test.clone()]),
        ("sign test first", vec![sign_test, shift]),
    ] {
        let mut func = local_function(
            body,
            vec![
                make_typed_binding("x", i32_ty.clone(), NirBindingOrigin::Temp),
                make_typed_binding("y", i32_ty.clone(), NirBindingOrigin::Temp),
                make_typed_binding("flag", NirType::Bool, NirBindingOrigin::Temp),
            ],
        );

        apply_use_driven_type_infer_pass(&mut func);
        assert_eq!(
            func.locals[0].ty, i32_ty,
            "signed compare must keep `x` signed ({order})"
        );
    }
}

#[test]
fn logical_shr_view_on_a_copy_alias_does_not_demote_the_signed_source() {
    // `r = x; (uint)r >> 1` carries the view fact to `x` through the copy;
    // `x < 0` elsewhere keeps `x` signed.
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let body = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("r".to_owned()),
            rhs: PreHirExpr::Var("x".to_owned()),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("y".to_owned()),
            rhs: view_shr_of("r", &i32_ty),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("flag".to_owned()),
            rhs: signed_test_of("x"),
        },
    ];
    let mut func = local_function(
        body,
        vec![
            make_typed_binding("x", i32_ty.clone(), NirBindingOrigin::Temp),
            make_typed_binding("r", i32_ty.clone(), NirBindingOrigin::Temp),
            make_typed_binding("y", i32_ty.clone(), NirBindingOrigin::Temp),
            make_typed_binding("flag", NirType::Bool, NirBindingOrigin::Temp),
        ],
    );

    apply_use_driven_type_infer_pass(&mut func);
    assert_eq!(func.locals[0].ty, i32_ty);
}

#[test]
fn logical_shr_keeps_a_local_unsigned_when_a_signed_register_stores_back_into_it() {
    // ARM -O0 `x >>= 1` on a stack local (#2064): `r0 = x >> 1; x = r0;`
    // where the shared register binding `r0` holds an `int` that this pass
    // cannot change (here: a declared surface type; in the binary, operand
    // evidence from unrelated flag tests that type flow re-applies every
    // round). The copy back into `x` must not make `x` signed, or C `>>` on
    // it turns arithmetic and the loop never ends for a negative input.
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let shift = PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("r0".to_owned()),
        rhs: PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(PreHirExpr::Var("x".to_owned())),
            rhs: Box::new(PreHirExpr::Const(1, u32_ty.clone())),
            ty: u32_ty.clone(),
        },
    };
    let store_back = PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("x".to_owned()),
        rhs: PreHirExpr::Var("r0".to_owned()),
    };
    for (order, body) in [
        ("shift first", vec![shift.clone(), store_back.clone()]),
        ("store first", vec![store_back, shift]),
    ] {
        let mut func = local_function(
            body,
            vec![
                make_typed_binding("x", u32_ty.clone(), NirBindingOrigin::StackOffset(-4)),
                PreHirBinding {
                    surface_type_name: Some("int".to_owned()),
                    ..make_typed_binding("r0", i32_ty.clone(), NirBindingOrigin::Temp)
                },
            ],
        );

        apply_use_driven_type_infer_pass(&mut func);
        assert_eq!(
            func.locals[0].ty, u32_ty,
            "logically shifted `x` must stay unsigned ({order})"
        );
    }
}

#[test]
fn logical_shr_unsigned_constraint_reaches_param_through_copy_alias() {
    let i64_ty = NirType::Int {
        bits: 64,
        signed: true,
    };
    let u64_ty = NirType::Int {
        bits: 64,
        signed: false,
    };
    let body = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("shifted".into()),
            rhs: PreHirExpr::Var("count".into()),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("shifted".into()),
            rhs: PreHirExpr::Binary {
                op: PreHirBinaryOp::Shr,
                lhs: Box::new(PreHirExpr::Var("shifted".into())),
                rhs: Box::new(PreHirExpr::Const(1, u64_ty.clone())),
                ty: i64_ty.clone(),
            },
        },
    ];
    let mut func = PreHirFunction {
        name: "test".into(),
        params: vec![make_typed_binding(
            "count",
            i64_ty.clone(),
            NirBindingOrigin::ParamIndex(0),
        )],
        locals: vec![make_typed_binding(
            "shifted",
            i64_ty,
            NirBindingOrigin::Temp,
        )],
        return_type: NirType::Unknown,
        body,
        ..Default::default()
    };

    assert!(apply_use_driven_type_infer_pass(&mut func));
    assert_eq!(func.params[0].ty, u64_ty);
    assert_eq!(func.locals[0].ty, func.params[0].ty);
}

#[test]
fn signed_neutral_arithmetic_result_promotes_operand_signedness() {
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let body = vec![PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var("a".to_owned())),
            rhs: Box::new(PreHirExpr::Var("b".to_owned())),
            ty: i32_ty.clone(),
        }),
        Default::default(),
    )];
    let mut func = PreHirFunction {
        name: "add".to_owned(),
        int_param_offsets: Vec::new(),
        params: vec![
            make_typed_binding("a", u32_ty.clone(), NirBindingOrigin::ParamIndex(0)),
            make_typed_binding("b", u32_ty, NirBindingOrigin::ParamIndex(1)),
        ],
        locals: vec![],
        return_type: i32_ty.clone(),
        surface_return_type_name: None,
        body,
        ..Default::default()
    };

    assert!(apply_use_driven_type_infer_pass(&mut func));
    assert_eq!(func.params[0].ty, i32_ty);
    assert_eq!(func.params[1].ty, i32_ty);
}

#[test]
fn signed_casted_arithmetic_result_promotes_operand_signedness() {
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let body = vec![PreHirStmt::Return(
        Some(PreHirExpr::Cast {
            ty: i32_ty.clone(),
            expr: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var("a".to_owned())),
                rhs: Box::new(PreHirExpr::Var("b".to_owned())),
                ty: u32_ty.clone(),
            }),
        }),
        Default::default(),
    )];
    let mut func = PreHirFunction {
        name: "add".to_owned(),
        int_param_offsets: Vec::new(),
        params: vec![
            make_typed_binding("a", u32_ty.clone(), NirBindingOrigin::ParamIndex(0)),
            make_typed_binding("b", u32_ty, NirBindingOrigin::ParamIndex(1)),
        ],
        locals: vec![],
        return_type: i32_ty.clone(),
        surface_return_type_name: None,
        body,
        ..Default::default()
    };

    assert!(apply_use_driven_type_infer_pass(&mut func));
    assert_eq!(func.params[0].ty, i32_ty);
    assert_eq!(func.params[1].ty, i32_ty);
}

#[test]
fn store_value_only_unsigned_param_defaults_to_signed_int() {
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let mut func = PreHirFunction {
        name: "fill".to_owned(),
        int_param_offsets: Vec::new(),
        params: vec![
            make_typed_binding(
                "param_1",
                NirType::Ptr(Box::new(u32_ty.clone())),
                NirBindingOrigin::ParamIndex(0),
            ),
            make_typed_binding("param_2", u32_ty.clone(), NirBindingOrigin::ParamIndex(1)),
        ],
        locals: vec![],
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        body: vec![PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::Var("param_1".to_owned())),
                ty: u32_ty.clone(),
            },
            rhs: PreHirExpr::Var("param_2".to_owned()),
        }],
        ..Default::default()
    };

    assert!(apply_use_driven_type_infer_pass(&mut func));
    assert_eq!(func.params[1].ty, i32_ty);
}

#[test]
fn store_value_param_keeps_unsigned_when_used_in_unsigned_comparison() {
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let mut func = PreHirFunction {
        name: "fill_guarded".to_owned(),
        int_param_offsets: Vec::new(),
        params: vec![
            make_typed_binding(
                "param_1",
                NirType::Ptr(Box::new(u32_ty.clone())),
                NirBindingOrigin::ParamIndex(0),
            ),
            make_typed_binding("param_2", u32_ty.clone(), NirBindingOrigin::ParamIndex(1)),
        ],
        locals: vec![],
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        body: vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Lt,
                    lhs: Box::new(PreHirExpr::Var("param_2".to_owned())),
                    rhs: Box::new(PreHirExpr::Const(10, u32_ty.clone())),
                    ty: NirType::Bool,
                },
                then_body: Vec::new().into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Var("param_1".to_owned())),
                    ty: u32_ty.clone(),
                },
                rhs: PreHirExpr::Var("param_2".to_owned()),
            },
        ],
        ..Default::default()
    };

    assert!(!apply_use_driven_type_infer_pass(&mut func));
    assert_eq!(func.params[1].ty, u32_ty);
}

#[test]
fn signed_compare_without_width_evidence_does_not_invent_type() {
    let body = vec![PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Binary {
            op: PreHirBinaryOp::SLt,
            lhs: Box::new(PreHirExpr::Var("a".to_owned())),
            rhs: Box::new(PreHirExpr::Var("b".to_owned())),
            ty: NirType::Bool,
        },
        then_body: vec![].into(),
        else_body: vec![].into(),
    }];
    let mut func = make_func(
        vec![make_binding("a"), make_binding("b")],
        body,
        NirType::Unknown,
    );
    assert!(!apply_use_driven_type_infer_pass(&mut func));
    assert_eq!(func.locals[0].ty, NirType::Unknown);
    assert_eq!(func.locals[1].ty, NirType::Unknown);
}

#[test]
fn signed_compare_uses_constant_width_evidence() {
    let body = vec![PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Binary {
            op: PreHirBinaryOp::SLt,
            lhs: Box::new(PreHirExpr::Var("a".to_owned())),
            rhs: Box::new(PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 16,
                    signed: true,
                },
            )),
            ty: NirType::Bool,
        },
        then_body: vec![].into(),
        else_body: vec![].into(),
    }];
    let mut func = make_func(vec![make_binding("a")], body, NirType::Unknown);
    assert!(apply_use_driven_type_infer_pass(&mut func));
    assert_eq!(
        func.locals[0].ty,
        NirType::Int {
            bits: 16,
            signed: true
        }
    );
}

/// `local_4 < x` with `x` an 8-bit unsigned value and `local_4` a 32-bit
/// int: the comparison is 32 bits wide, so `x` is zero-extended into it
/// first, and that extension is what `x`'s own signedness says. A signed
/// compare is a fact about 32-bit operands, not about `x`: reading it as
/// "`x` is signed" turns the zero-extension into a sign-extension, and every
/// byte >= 0x80 compares as negative (`movzbl` then `cmp`/`jge` became
/// `char x; if (local_4 < x)`).
#[test]
fn signed_compare_against_a_wider_operand_keeps_the_narrow_operands_signedness() {
    let u8_ty = NirType::Int {
        bits: 8,
        signed: false,
    };
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let body = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("x".to_owned()),
            rhs: PreHirExpr::Load {
                ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                ty: u8_ty.clone(),
            },
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Binary {
                op: PreHirBinaryOp::SLt,
                lhs: Box::new(PreHirExpr::Var("local_4".to_owned())),
                rhs: Box::new(PreHirExpr::Var("x".to_owned())),
                ty: NirType::Bool,
            },
            then_body: vec![].into(),
            else_body: vec![].into(),
        },
    ];
    let mut func = make_func(
        vec![
            make_typed_binding("local_4", i32_ty.clone(), NirBindingOrigin::Temp),
            make_typed_binding("x", u8_ty.clone(), NirBindingOrigin::Temp),
        ],
        body,
        NirType::Unknown,
    );
    apply_use_driven_type_infer_pass(&mut func);
    assert_eq!(func.locals[0].ty, i32_ty);
    assert_eq!(
        func.locals[1].ty, u8_ty,
        "the narrow operand of a wider signed compare must keep its own signedness"
    );
}

/// The same compare at one width still decides signedness: a `u8` compared
/// signed against another 8-bit value is an 8-bit signed compare.
#[test]
fn signed_compare_at_the_operands_own_width_still_promotes_it() {
    let u8_ty = NirType::Int {
        bits: 8,
        signed: false,
    };
    let i8_ty = NirType::Int {
        bits: 8,
        signed: true,
    };
    let body = vec![PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Binary {
            op: PreHirBinaryOp::SLt,
            lhs: Box::new(PreHirExpr::Var("a".to_owned())),
            rhs: Box::new(PreHirExpr::Var("x".to_owned())),
            ty: NirType::Bool,
        },
        then_body: vec![].into(),
        else_body: vec![].into(),
    }];
    let mut func = make_func(
        vec![
            make_typed_binding("a", i8_ty.clone(), NirBindingOrigin::Temp),
            make_typed_binding("x", u8_ty, NirBindingOrigin::Temp),
        ],
        body,
        NirType::Unknown,
    );
    assert!(apply_use_driven_type_infer_pass(&mut func));
    assert_eq!(func.locals[1].ty, i8_ty);
}

#[test]
fn signed_compare_against_a_wider_rhs_keeps_the_narrow_lhs_signedness() {
    let u8_ty = NirType::Int {
        bits: 8,
        signed: false,
    };
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let body = vec![
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var("x".to_owned()),
            rhs: PreHirExpr::Load {
                ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                ty: u8_ty.clone(),
            },
            origin: Default::default(),
        },
        PreHirStmt::If {
            cond: PreHirExpr::Binary {
                op: PreHirBinaryOp::SLt,
                lhs: Box::new(PreHirExpr::Var("x".to_owned())),
                rhs: Box::new(PreHirExpr::Var("local_4".to_owned())),
                ty: NirType::Bool,
            },
            then_body: vec![].into(),
            else_body: vec![].into(),
            origin: Default::default(),
        },
    ];
    let mut func = make_func(
        vec![
            make_typed_binding("local_4", i32_ty.clone(), NirBindingOrigin::Temp),
            make_typed_binding("x", u8_ty.clone(), NirBindingOrigin::Temp),
        ],
        body,
        NirType::Unknown,
    );
    apply_use_driven_type_infer_pass(&mut func);
    assert_eq!(func.locals[0].ty, i32_ty);
    assert_eq!(
        func.locals[1].ty, u8_ty,
        "the narrow LHS operand of a wider signed compare must keep its own signedness"
    );
}

#[test]
fn wide_arithmetic_does_not_erase_a_narrow_temp_assignment() {
    let byte_type = NirType::Int {
        bits: 8,
        signed: false,
    };
    let word_type = NirType::Int {
        bits: 32,
        signed: false,
    };
    let body = vec![
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var("byte".to_owned()),
            rhs: PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var("input".to_owned())),
                rhs: Box::new(PreHirExpr::Const(1, word_type.clone())),
                ty: word_type.clone(),
            },
            origin: Default::default(),
        },
        PreHirStmt::Return(Some(PreHirExpr::Var("byte".to_owned())), Default::default()),
    ];
    let mut func = make_func(
        vec![
            make_typed_binding("input", word_type, NirBindingOrigin::Temp),
            make_typed_binding("byte", byte_type.clone(), NirBindingOrigin::Temp),
        ],
        body,
        NirType::Unknown,
    );

    apply_use_driven_type_infer_pass(&mut func);
    assert_eq!(func.locals[1].ty, byte_type);
}
