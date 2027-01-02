use super::*;
use fission_midend_core::ir::{HirBinaryOp, HirExpr, HirLValue, HirStmt, NirBinding, NirType};

fn u32_const(v: i64) -> HirExpr {
    HirExpr::Const(
        v,
        NirType::Int {
            bits: 32,
            signed: false,
        },
    )
}

fn binary(op: HirBinaryOp, l: HirExpr, r: HirExpr, ty: NirType) -> HirExpr {
    HirExpr::Binary {
        op,
        lhs: Box::new(l),
        rhs: Box::new(r),
        ty,
    }
}

#[test]
fn floating_point_in_integer_abi_trees_is_explicitly_unsupported() {
    let float_ty = NirType::Float { bits: 32 };
    let comparison = HirExpr::Binary {
        op: HirBinaryOp::Le,
        lhs: Box::new(HirExpr::Const(0xc47a0000, float_ty.clone())),
        rhs: Box::new(HirExpr::Cast {
            ty: float_ty.clone(),
            expr: Box::new(u32_const(0)),
        }),
        ty: NirType::Bool,
    };
    // Even an unreachable float expression makes the tree unsupported:
    // input sampling must not accidentally bless unmodeled semantics.
    let body = vec![
        HirStmt::If {
            cond: u32_const(0),
            then_body: vec![HirStmt::Expr(comparison, Default::default())],
            else_body: vec![],
            origin: Default::default(),
        },
        HirStmt::Return(Some(u32_const(1)), Default::default()),
    ];
    let error = interpret_hir(&body, &[], &[], &[]).unwrap_err();
    assert!(error.to_string().contains("floating-point expression"));
    // A direct float->int conversion is refused by the independently
    // typed PreHIR interpreter as well (both share the macro).
    use fission_midend_prehir::{PreHirExpr, PreHirStmt};
    let prehir = [PreHirStmt::Return(
        Some(PreHirExpr::Cast {
            ty: NirType::Int {
                bits: 32,
                signed: true,
            },
            expr: Box::new(PreHirExpr::Const(0x3f800000, float_ty)),
        }),
        Default::default(),
    )];
    let error = interpret_prehir(&prehir, &[], &[], &[]).unwrap_err();
    assert!(error.to_string().contains("floating-point expression"));
    assert_eq!(
        interpret_hir(
            &[HirStmt::Return(Some(u32_const(1)), Default::default())],
            &[],
            &[],
            &[],
        )
        .unwrap(),
        Some(1)
    );
}

/// A value is stored zero-extended when its type is unsigned, so a signed
/// operation on a 32-bit operand must read the sign from bit 31 rather than
/// from bit 63 of the stored `i64`.
#[test]
fn signed_comparisons_use_the_operand_width_not_sixty_four_bits() {
    let boolean = NirType::Bool;
    let int_min = u32_const(0x8000_0000);
    let zero = u32_const(0);
    let eval = |op| {
        interpret_hir(
            &[HirStmt::Return(
                Some(binary(op, int_min.clone(), zero.clone(), boolean.clone())),
                Default::default(),
            )],
            &[],
            &[],
            &[],
        )
        .expect("interpret")
    };
    // 0x80000000 as a signed 32-bit value is negative.
    assert_eq!(eval(HirBinaryOp::SLt), Some(1));
    assert_eq!(eval(HirBinaryOp::SLe), Some(1));
    assert_eq!(eval(HirBinaryOp::SGt), Some(0));
    assert_eq!(eval(HirBinaryOp::SGe), Some(0));
    // Positive control: the unsigned comparison of the same bits is the
    // opposite, and a small positive pair is unaffected.
    assert_eq!(eval(HirBinaryOp::Gt), Some(1));
    let small = interpret_hir(
        &[HirStmt::Return(
            Some(binary(
                HirBinaryOp::SLt,
                u32_const(1),
                u32_const(2),
                boolean,
            )),
            Default::default(),
        )],
        &[],
        &[],
        &[],
    )
    .expect("interpret");
    assert_eq!(small, Some(1));
}

#[test]
fn arithmetic_shift_right_replicates_the_operand_sign_bit() {
    let result_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    // 0x80000000 >> 4 arithmetically, as a 32-bit value, is 0xF8000000.
    let value = interpret_hir(
        &[HirStmt::Return(
            Some(binary(
                HirBinaryOp::Sar,
                u32_const(0x8000_0000),
                u32_const(4),
                result_ty,
            )),
            Default::default(),
        )],
        &[],
        &[],
        &[],
    )
    .expect("interpret");
    assert_eq!(value, Some(0xF800_0000));
}

/// The shift contract (`crate::scalar_semantics`): the count is the
/// right operand's full unsigned value at its own width, and a count at
/// or past the shifted width saturates (zero, or the sign for `Sar`).
/// `& 63` made 64-bit `1 << 64` equal 1 and `1 << 65` equal 2, the
/// symbolic tier's bit-vector shift says 0 for both, and an UNSAT proof
/// then certified one semantics while this tier ran another.
#[test]
fn shift_counts_at_or_past_the_operand_width_saturate_instead_of_wrapping() {
    let u64_ty = NirType::Int {
        bits: 64,
        signed: false,
    };
    let i64_ty = NirType::Int {
        bits: 64,
        signed: true,
    };
    let i8_ty = NirType::Int {
        bits: 8,
        signed: true,
    };
    let eval = |op, value: HirExpr, count: HirExpr, ty: &NirType| {
        interpret_hir(
            &[HirStmt::Return(
                Some(binary(op, value, count, ty.clone())),
                Default::default(),
            )],
            &[],
            &[],
            &[],
        )
        .expect("interpret")
        .expect("value")
    };
    let c64 = |v: i64| HirExpr::Const(v, u64_ty.clone());
    assert_eq!(eval(HirBinaryOp::Shl, c64(1), c64(64), &u64_ty), 0);
    assert_eq!(eval(HirBinaryOp::Shl, c64(1), c64(65), &u64_ty), 0);
    assert_eq!(eval(HirBinaryOp::Shr, c64(-1), c64(64), &u64_ty), 0);
    assert_eq!(eval(HirBinaryOp::Shr, c64(-1), c64(65), &u64_ty), 0);
    // Arithmetic right shift past the width fills with the sign.
    let neg = HirExpr::Const(-8, i64_ty.clone());
    assert_eq!(eval(HirBinaryOp::Sar, neg.clone(), c64(64), &i64_ty), -1);
    assert_eq!(eval(HirBinaryOp::Sar, c64(8), c64(64), &u64_ty), 0);
    // A negative signed count is a huge unsigned count, not `count & 63`.
    let minus_one_i8 = HirExpr::Const(-1, i8_ty.clone());
    assert_eq!(
        eval(HirBinaryOp::Shl, c64(1), minus_one_i8.clone(), &u64_ty),
        0
    );
    // In-range counts are unchanged.
    assert_eq!(eval(HirBinaryOp::Shl, c64(1), c64(63), &u64_ty), i64::MIN);
    assert_eq!(eval(HirBinaryOp::Sar, neg, c64(1), &i64_ty), -4);
}

/// A right shift whose result type is narrower than its operand shifts
/// at the operand width first: 16-bit `0x0100 >> 1` truncated to 8 bits
/// is `0x80`.
#[test]
fn a_narrowing_right_shift_shifts_at_the_operand_width() {
    let u16_ty = NirType::Int {
        bits: 16,
        signed: false,
    };
    let u8_ty = NirType::Int {
        bits: 8,
        signed: false,
    };
    let value = interpret_hir(
        &[HirStmt::Return(
            Some(binary(
                HirBinaryOp::Shr,
                HirExpr::Const(0x0100, u16_ty.clone()),
                HirExpr::Const(1, u16_ty),
                u8_ty,
            )),
            Default::default(),
        )],
        &[],
        &[],
        &[],
    )
    .expect("interpret");
    assert_eq!(value, Some(0x80));
}

#[test]
fn local_initializer_is_normalized_to_declared_type() {
    // A local initialized with 0xff into a signed 8-bit integer must normalize to -1.
    let locals = vec![NirBinding {
        name: "x".to_string(),
        ty: NirType::Int {
            bits: 8,
            signed: true,
        },
        surface_type_name: None,
        origin: None,
        initializer: Some(HirExpr::Const(
            0xff,
            NirType::Int {
                bits: 32,
                signed: false,
            },
        )),
    }];
    let body = vec![HirStmt::Return(
        Some(HirExpr::Var("x".to_string())),
        Default::default(),
    )];
    let val = interpret_hir(&body, &[], &locals, &[]).expect("interpret");
    assert_eq!(val, Some(-1));
}

#[test]
fn store_target_handles_index_lvalue() {
    // Allocate an address (e.g. 0x1000) into a local pointer `base`.
    // Perform `base[2] = 42` (where elem_ty is 32-bit int, stride = 4, target addr = 0x1008).
    // Then read back `base[2]` -- the element, not its address.
    let locals = vec![NirBinding {
        name: "base".to_string(),
        ty: NirType::Ptr(Box::new(NirType::Int {
            bits: 32,
            signed: true,
        })),
        surface_type_name: None,
        origin: None,
        initializer: Some(HirExpr::Const(
            0x1000,
            NirType::Int {
                bits: 64,
                signed: false,
            },
        )),
    }];
    let elem_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let body = vec![
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Index {
                base: Box::new(HirExpr::Var("base".to_string())),
                index: Box::new(HirExpr::Const(
                    2,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                )),
                elem_ty: elem_ty.clone(),
            },
            rhs: HirExpr::Const(42, elem_ty.clone()),
        },
        HirStmt::Return(
            Some(HirExpr::Index {
                base: Box::new(HirExpr::Var("base".to_string())),
                index: Box::new(HirExpr::Const(
                    2,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                )),
                elem_ty,
            }),
            Default::default(),
        ),
    ];
    let val = interpret_hir(&body, &[], &locals, &[]).expect("interpret");
    assert_eq!(val, Some(42));
}

const PTR_U64: NirType = NirType::Int {
    bits: 64,
    signed: false,
};

fn narrow_ty() -> NirType {
    PTR_U64
}

fn u128_ty() -> NirType {
    NirType::Int {
        bits: 128,
        signed: false,
    }
}

/// A value is one `i64`, so a 128-bit one cannot be held: every operation on
/// it used to keep the low eight bytes and carry on, and a body that stored
/// a wide value then read as a divergence from a machine that wrote all
/// sixteen bytes (#1964). It is "cannot check this" instead.
#[test]
fn a_value_wider_than_sixty_four_bits_is_refused_not_truncated() {
    let ret = |expr| vec![HirStmt::Return(Some(expr), Default::default())];
    let wide_const = HirExpr::Cast {
        ty: u128_ty(),
        expr: Box::new(u32_const(7)),
    };
    let err = interpret_hir(&ret(wide_const.clone()), &[], &[], &[]).unwrap_err();
    assert!(err.to_string().contains("wider than 64 bits"), "{err}");

    // Through memory: the store writes a wide value, the load reads one.
    let locals = vec![NirBinding {
        name: "p".to_string(),
        ty: NirType::Ptr(Box::new(u128_ty())),
        surface_type_name: None,
        origin: None,
        initializer: Some(HirExpr::Const(
            0x1000,
            NirType::Int {
                bits: 64,
                signed: false,
            },
        )),
    }];
    let store = HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(HirExpr::Var("p".to_string())),
            ty: u128_ty(),
        },
        rhs: wide_const,
    };
    let err = interpret_hir(
        &[
            store,
            HirStmt::Return(Some(u32_const(0)), Default::default()),
        ],
        &[],
        &locals,
        &[],
    )
    .unwrap_err();
    assert!(err.to_string().contains("wider than 64 bits"), "{err}");

    // Positive control: a 64-bit store and load of the same shape is fine.
    let narrow = HirExpr::Const(
        7,
        NirType::Int {
            bits: 64,
            signed: false,
        },
    );
    let ok = interpret_hir(
        &[
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::Const(0x1000, PTR_U64)),
                    ty: narrow_ty(),
                },
                rhs: narrow,
            },
            HirStmt::Return(
                Some(HirExpr::Load {
                    ptr: Box::new(HirExpr::Const(0x1000, PTR_U64)),
                    ty: narrow_ty(),
                }),
                Default::default(),
            ),
        ],
        &[],
        &[],
        &[],
    )
    .expect("interpret");
    assert_eq!(ok, Some(7));
}

/// Declaring a wide parameter is not itself the problem; reading it is.
#[test]
fn a_wide_parameter_the_body_never_reads_does_not_stop_the_run() {
    let params = vec![NirBinding {
        name: "w".to_string(),
        ty: u128_ty(),
        surface_type_name: None,
        origin: None,
        initializer: None,
    }];
    let unused = interpret_hir(
        &[HirStmt::Return(Some(u32_const(3)), Default::default())],
        &params,
        &[],
        &[9],
    )
    .expect("interpret");
    assert_eq!(unused, Some(3));
    let err = interpret_hir(
        &[HirStmt::Return(
            Some(HirExpr::Var("w".to_string())),
            Default::default(),
        )],
        &params,
        &[],
        &[9],
    )
    .unwrap_err();
    assert!(err.to_string().contains("wider than 64 bits"), "{err}");
}

#[test]
fn store_target_handles_field_access_lvalue() {
    // Allocate address 0x2000 into a local pointer `st`.
    // Perform `st.field = 99` at offset 16 (where ty is 64-bit int, target addr = 0x2010).
    // Then read back `st.field`.
    let locals = vec![NirBinding {
        name: "st".to_string(),
        ty: NirType::Ptr(Box::new(NirType::Unknown)),
        surface_type_name: None,
        origin: None,
        initializer: Some(HirExpr::Const(
            0x2000,
            NirType::Int {
                bits: 64,
                signed: false,
            },
        )),
    }];
    let ty = NirType::Int {
        bits: 64,
        signed: false,
    };
    let body = vec![
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::FieldAccess {
                base: Box::new(HirExpr::Var("st".to_string())),
                field_name: "field".to_string(),
                offset: 16,
                ty: ty.clone(),
            },
            rhs: HirExpr::Const(99, ty.clone()),
        },
        HirStmt::Return(
            Some(HirExpr::FieldAccess {
                base: Box::new(HirExpr::Var("st".to_string())),
                field_name: "field".to_string(),
                offset: 16,
                ty,
            }),
            Default::default(),
        ),
    ];
    let val = interpret_hir(&body, &[], &locals, &[]).expect("interpret");
    assert_eq!(val, Some(99));
}

/// The guard reads the type's width, not its kind: a typed-tier store of an
/// 80-bit `long double` is refused as too wide for one scalar value before
/// anything tries to convert it, the same as a 128-bit integer (#2424).
#[test]
fn a_wide_non_integer_store_is_refused_by_its_width() {
    use fission_midend_core::ir::HirFunction;
    let long_double = NirType::Float { bits: 80 };
    let function = HirFunction {
        return_type: NirType::Int {
            bits: 32,
            signed: false,
        },
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::Const(0x1000, PTR_U64)),
                    ty: long_double,
                },
                rhs: u32_const(0),
            },
            HirStmt::Return(Some(u32_const(0)), Default::default()),
        ],
        ..Default::default()
    };
    let err = hir::run_typed_scalar(&function, &[], &World::default()).unwrap_err();
    assert!(err.to_string().contains("wider than 64 bits"), "{err}");
}

#[test]
fn field_access_on_indexed_aggregate_uses_element_stride_and_rejects_struct_value() {
    let agg_ty = NirType::Aggregate {
        size: 8,
        fields: Vec::new(),
    };
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let ptr_agg = NirType::Ptr(Box::new(agg_ty.clone()));
    let locals = vec![
        NirBinding {
            name: "arr".to_string(),
            ty: ptr_agg,
            surface_type_name: None,
            origin: None,
            initializer: Some(HirExpr::Const(0x3000, PTR_U64)),
        },
        NirBinding {
            name: "val".to_string(),
            ty: agg_ty.clone(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        },
    ];
    let elem_field = |offset: u32| HirExpr::FieldAccess {
        base: Box::new(HirExpr::Index {
            base: Box::new(HirExpr::Var("arr".to_string())),
            index: Box::new(HirExpr::Const(2, u32_ty.clone())),
            elem_ty: agg_ty.clone(),
        }),
        field_name: "f".to_string(),
        offset,
        ty: u32_ty.clone(),
    };
    let body = vec![
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::FieldAccess {
                base: Box::new(HirExpr::Index {
                    base: Box::new(HirExpr::Var("arr".to_string())),
                    index: Box::new(HirExpr::Const(2, u32_ty.clone())),
                    elem_ty: agg_ty.clone(),
                }),
                field_name: "f".to_string(),
                offset: 4,
                ty: u32_ty.clone(),
            },
            rhs: HirExpr::Const(0x1234_5678, u32_ty.clone()),
        },
        HirStmt::Return(Some(elem_field(4)), Default::default()),
    ];
    let val = interpret_hir(&body, &[], &locals, &[]).expect("indexed aggregate field access");
    assert_eq!(val, Some(0x1234_5678));

    let bad_body = vec![HirStmt::Return(
        Some(HirExpr::FieldAccess {
            base: Box::new(HirExpr::Var("val".to_string())),
            field_name: "f".to_string(),
            offset: 0,
            ty: u32_ty,
        }),
        Default::default(),
    )];
    let err = interpret_hir(&bad_body, &[], &locals, &[]).unwrap_err();
    assert!(
        err.to_string()
            .contains("member access on a non-pointer base (a struct value)"),
        "{err}"
    );
}
