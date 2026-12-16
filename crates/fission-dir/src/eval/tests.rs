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

/// Thousands of variables, each named by several separate nodes: far more
/// names than the evaluator's table of resolved name nodes has entries, so
/// nodes evict one another constantly. Every read must still reach the
/// variable of its own name, and a variable assigned the same value through
/// one node must read back through another.
#[test]
fn name_nodes_that_evict_each_other_still_reach_their_own_variable() {
    const COUNT: usize = 3000;
    let ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let name = |i: usize| format!("variable_{i}");
    let locals: Vec<NirBinding> = (0..COUNT)
        .map(|i| NirBinding {
            name: name(i),
            ty: ty.clone(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        })
        .collect();
    let mut locals = locals;
    locals.push(NirBinding {
        name: "acc".to_string(),
        ty: ty.clone(),
        surface_type_name: None,
        origin: None,
        initializer: Some(u32_const(0)),
    });
    let mut body = Vec::new();
    // Assign each variable its index through one node...
    for i in 0..COUNT {
        body.push(HirStmt::Assign {
            lhs: HirLValue::Var(name(i)),
            rhs: u32_const(i as i64 + 1),
            origin: Default::default(),
        });
    }
    // ...and add them all into one accumulator through other nodes, three
    // times over so the later passes meet a table the first filled. (A
    // running variable, not one long expression: the evaluator recurses.)
    for _ in 0..3 {
        for i in 0..COUNT {
            body.push(HirStmt::Assign {
                lhs: HirLValue::Var("acc".to_string()),
                rhs: binary(
                    HirBinaryOp::Add,
                    HirExpr::Var("acc".to_string()),
                    HirExpr::Var(name(i)),
                    ty.clone(),
                ),
                origin: Default::default(),
            });
        }
    }
    body.push(HirStmt::Return(
        Some(HirExpr::Var("acc".to_string())),
        Default::default(),
    ));
    let expected = 3 * (COUNT as i64 * (COUNT as i64 + 1) / 2);
    let got = interpret_hir(&body, &[], &locals, &[]).unwrap();
    assert_eq!(got, Some(expected & 0xFFFF_FFFF));
}
