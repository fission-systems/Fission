//! A merge may widen a variable only when every read of it still sees what the
//! narrow variable held (issue #2108).

use super::super::apply_variable_merge_pass;
use crate::prelude::*;

fn int(bits: u32, signed: bool) -> NirType {
    NirType::Int { bits, signed }
}

fn temp(name: &str, ty: NirType) -> PreHirBinding {
    PreHirBinding {
        name: name.to_owned(),
        ty,
        surface_type_name: None,
        origin: Some(NirBindingOrigin::Temp),
        initializer: None,
    }
}

fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        lhs: PreHirLValue::Var(name.to_owned()),
        rhs,
        origin: Default::default(),
    }
}

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_owned())
}

/// A table read (`Index`; a `Load` would mark its target as a merge barrier).
fn load(ty: NirType) -> PreHirExpr {
    PreHirExpr::Index {
        base: Box::new(PreHirExpr::AddressOfGlobal("table".to_owned())),
        index: Box::new(PreHirExpr::Const(1, int(64, true))),
        elem_ty: ty,
    }
}

/// `temp_wide` (64-bit) is written and read, then `temp_narrow` (32-bit) is loaded and
/// read by `reader`. Their live ranges are disjoint, so the pass may merge
/// them. `param_1` is the 32-bit peer a compare can use.
fn function_with_reader(
    param_ty: NirType,
    reader: impl FnOnce(PreHirExpr, PreHirExpr) -> PreHirExpr,
) -> PreHirFunction {
    let narrow_ty = int(32, false);
    let cond = reader(var("temp_narrow"), var("param_1"));
    PreHirFunction {
        params: vec![PreHirBinding {
            name: "param_1".to_owned(),
            ty: param_ty,
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        locals: vec![
            temp("temp_wide", int(64, false)),
            temp("temp_narrow", narrow_ty.clone()),
        ],
        return_type: int(32, true),
        body: vec![
            assign("temp_wide", PreHirExpr::Const(7, int(64, false))),
            PreHirStmt::Assign {
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Const(
                        0x5000,
                        NirType::Ptr(Box::new(int(64, false))),
                    )),
                    ty: int(64, false),
                },
                rhs: var("temp_wide"),
                origin: Default::default(),
            },
            assign("temp_narrow", load(narrow_ty)),
            PreHirStmt::If {
                cond,
                then_body: std::rc::Rc::new(vec![PreHirStmt::Return(
                    Some(PreHirExpr::Const(1, int(32, true))),
                    Default::default(),
                )]),
                else_body: std::rc::Rc::new(vec![PreHirStmt::Return(
                    Some(PreHirExpr::Const(0, int(32, true))),
                    Default::default(),
                )]),
                origin: Default::default(),
            },
        ],
        ..Default::default()
    }
}

fn compare(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: NirType::Bool,
    }
}

/// The right-hand side of the assignment that used to write `narrow`.
fn narrow_assign(func: &PreHirFunction) -> &PreHirExpr {
    func.body
        .iter()
        .find_map(|stmt| match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } if name == "temp_wide" && !matches!(rhs, PreHirExpr::Const(7, _)) => Some(rhs),
            _ => None,
        })
        .expect("the load assignment")
}

#[test]
fn signed_compare_of_a_widened_load_gets_its_sign_extension() {
    // `narrow` is read by a signed compare against a signed 32-bit parameter:
    // the 64-bit storage must hold the sign extension, not the load's zero
    // extension.
    let mut func = function_with_reader(int(32, true), |narrow, param| {
        compare(PreHirBinaryOp::SLe, param, narrow)
    });
    assert!(apply_variable_merge_pass(&mut func));
    assert_eq!(func.locals.len(), 1);
    assert_eq!(func.locals[0].ty, int(64, false));
    let rhs = narrow_assign(&func);
    assert!(
        matches!(
            rhs,
            PreHirExpr::Cast { ty, expr }
                if *ty == int(32, true) && matches!(**expr, PreHirExpr::Index { .. })
        ),
        "{rhs:?}"
    );
}

#[test]
fn equality_with_an_unsigned_peer_keeps_the_zero_extended_load() {
    let mut func = function_with_reader(int(32, false), |narrow, param| {
        compare(PreHirBinaryOp::Ne, narrow, param)
    });
    assert!(apply_variable_merge_pass(&mut func));
    assert_eq!(func.locals.len(), 1);
    // The load is already a 32-bit unsigned value: nothing to add.
    assert!(matches!(narrow_assign(&func), PreHirExpr::Index { .. }));
}

#[test]
fn equality_with_a_signed_peer_gets_a_sign_extension() {
    let mut func = function_with_reader(int(32, true), |narrow, param| {
        compare(PreHirBinaryOp::Ne, narrow, param)
    });
    assert!(apply_variable_merge_pass(&mut func));
    let rhs = narrow_assign(&func);
    assert!(
        matches!(rhs, PreHirExpr::Cast { ty, .. } if *ty == int(32, true)),
        "{rhs:?}"
    );
}

#[test]
fn signed_compare_against_an_unsigned_peer_is_not_widened() {
    // The peer is held zero-extended; at 64 bits a signed compare would read
    // it as a positive number the 32-bit compare saw as negative.
    let mut func = function_with_reader(int(32, false), |narrow, param| {
        compare(PreHirBinaryOp::SLt, narrow, param)
    });
    assert!(!apply_variable_merge_pass(&mut func));
    assert_eq!(func.locals.len(), 2);
}

/// The assignment of `value` to a signed `bits`-wide temporary that a signed
/// compare reads, after the temporary was widened.
fn widened_signed_value(bits: u32, value: PreHirExpr) -> PreHirExpr {
    let mut func = function_with_reader(int(32, true), |narrow, _| {
        compare(
            PreHirBinaryOp::SLt,
            narrow,
            PreHirExpr::Const(0, int(bits, true)),
        )
    });
    func.locals[1].ty = int(bits, true);
    func.body[2] = assign("temp_narrow", value);
    assert!(apply_variable_merge_pass(&mut func));
    assert_eq!(func.locals.len(), 1);
    // Pruning drops casts that restate a node's own type.
    crate::idioms::apply_subflow_pruning(&mut func);
    narrow_assign(&func).clone()
}

/// `lhs + param_1`, tagged signed.
fn signed_sum(bits: u32, lhs: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(lhs),
        rhs: Box::new(var("param_1")),
        ty: int(bits, true),
    }
}

fn unsigned_param() -> PreHirExpr {
    PreHirExpr::Cast {
        ty: int(32, false),
        expr: Box::new(var("param_1")),
    }
}

/// Whether `rhs` is an unsigned 32-bit operation reinterpreted as signed.
fn is_reinterpreted(rhs: &PreHirExpr) -> bool {
    let PreHirExpr::Cast { ty, expr } = rhs else {
        return false;
    };
    *ty == int(32, true)
        && matches!(
            &**expr,
            PreHirExpr::Binary { ty, .. } | PreHirExpr::Select { ty, .. }
                if *ty == int(32, false)
        )
}

#[test]
fn signed_arithmetic_over_an_unsigned_operand_keeps_its_sign_extension() {
    // The sum is tagged signed, but C adds `uint + int` as `uint` and would
    // zero-extend it into the wide storage, where `< 0` never holds.
    let rhs = widened_signed_value(32, signed_sum(32, unsigned_param()));
    assert!(is_reinterpreted(&rhs), "{rhs:?}");
}

#[test]
fn a_signed_ternary_over_an_unsigned_arm_keeps_its_sign_extension() {
    let rhs = widened_signed_value(
        32,
        PreHirExpr::Select {
            cond: Box::new(var("param_1")),
            then_expr: Box::new(unsigned_param()),
            else_expr: Box::new(var("param_1")),
            ty: int(32, true),
        },
    );
    assert!(is_reinterpreted(&rhs), "{rhs:?}");
}

#[test]
fn signed_arithmetic_over_signed_operands_merges_without_a_cast() {
    let rhs = widened_signed_value(32, signed_sum(32, var("param_1")));
    assert!(matches!(rhs, PreHirExpr::Binary { .. }), "{rhs:?}");
}

#[test]
fn a_sixteen_bit_sum_is_left_for_the_printer_to_cut() {
    // C computes it as `int`, and it is printed cut to the node's signed type.
    let rhs = widened_signed_value(16, signed_sum(16, unsigned_param()));
    assert!(matches!(rhs, PreHirExpr::Binary { .. }), "{rhs:?}");
}

#[test]
fn conflicting_extensions_are_not_widened() {
    // One read needs the sign extension, another the zero extension.
    let mut func = function_with_reader(int(32, true), |narrow, param| PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalAnd,
        lhs: Box::new(compare(PreHirBinaryOp::SLt, narrow.clone(), param)),
        rhs: Box::new(compare(
            PreHirBinaryOp::Lt,
            narrow,
            PreHirExpr::Const(9, int(32, false)),
        )),
        ty: NirType::Bool,
    });
    assert!(!apply_variable_merge_pass(&mut func));
    assert_eq!(func.locals.len(), 2);
}

#[test]
fn a_flag_intrinsic_keeps_computing_at_the_narrow_width() {
    // The intrinsic works at its first operand's width, so the widened read
    // is cast back to the declared 32-bit type.
    let mut func = function_with_reader(int(32, true), |narrow, param| PreHirExpr::Call {
        origin: None,
        target: "__sborrow".to_owned(),
        args: vec![narrow, param],
        ty: NirType::Bool,
    });
    assert!(apply_variable_merge_pass(&mut func));
    assert_eq!(func.locals.len(), 1);
    let Some(PreHirStmt::If {
        cond: PreHirExpr::Call { args, .. },
        ..
    }) = func.body.last()
    else {
        panic!("{:?}", func.body.last());
    };
    assert!(
        matches!(&args[0], PreHirExpr::Cast { ty, expr }
            if *ty == int(32, false) && matches!(**expr, PreHirExpr::Var(_))),
        "{:?}",
        args[0]
    );
}

#[test]
fn a_widening_cast_reads_the_extension_it_names() {
    // `(long long)narrow` is a sign extension also when type recovery made
    // `narrow` unsigned: apart from a merge, it ends as `(long long)(int)narrow`.
    // The unsigned table read assigned to it has to be sign-extended in the
    // wide storage.
    let extend = |narrow: PreHirExpr| PreHirExpr::Cast {
        ty: int(64, true),
        expr: Box::new(narrow),
    };
    let mut func = function_with_reader(int(32, true), |narrow, _| {
        compare(
            PreHirBinaryOp::Ne,
            extend(narrow),
            PreHirExpr::Const(0, int(64, true)),
        )
    });
    let mut unmerged = func.clone();
    crate::cleanup::canonicalize_extension_binding_casts(&mut unmerged);
    let Some(PreHirStmt::If { cond, .. }) = unmerged.body.last() else {
        panic!("{:?}", unmerged.body.last());
    };
    let view = PreHirExpr::Cast {
        ty: int(32, true),
        expr: Box::new(var("temp_narrow")),
    };
    assert!(
        matches!(cond, PreHirExpr::Binary { lhs, .. } if **lhs == extend(view)),
        "{cond:?}"
    );

    assert!(apply_variable_merge_pass(&mut func));
    assert_eq!(func.locals.len(), 1);
    let rhs = narrow_assign(&func);
    assert!(
        matches!(rhs, PreHirExpr::Cast { ty, .. } if *ty == int(32, true)),
        "{rhs:?}"
    );
}

#[test]
fn a_zero_extending_cast_of_a_signed_name_is_kept() {
    // `(ulong)narrow` with a signed `narrow` is a zero extension.
    let mut func = function_with_reader(int(32, true), |narrow, _| {
        compare(
            PreHirBinaryOp::Ne,
            PreHirExpr::Cast {
                ty: int(64, false),
                expr: Box::new(narrow),
            },
            PreHirExpr::Const(0, int(64, false)),
        )
    });
    func.locals[1].ty = int(32, true);
    func.body[2] = assign("temp_narrow", load(int(32, true)));
    assert!(apply_variable_merge_pass(&mut func));
    assert_eq!(func.locals.len(), 1);
    let rhs = narrow_assign(&func);
    assert!(
        matches!(rhs, PreHirExpr::Cast { ty, .. } if *ty == int(32, false)),
        "{rhs:?}"
    );
}

#[test]
fn modular_arithmetic_at_the_narrow_width_merges_without_a_cast() {
    // Only the low 32 bits of `narrow + 1` are observed, so no extension is
    // needed and the assignment stays as it was.
    let mut func = function_with_reader(int(32, true), |narrow, param| {
        compare(
            PreHirBinaryOp::Eq,
            PreHirExpr::Cast {
                ty: int(32, true),
                expr: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(narrow),
                    rhs: Box::new(PreHirExpr::Const(1, int(32, true))),
                    ty: int(32, true),
                }),
            },
            param,
        )
    });
    assert!(apply_variable_merge_pass(&mut func));
    assert_eq!(func.locals.len(), 1);
    assert!(matches!(narrow_assign(&func), PreHirExpr::Index { .. }));
}

#[test]
fn a_truth_test_needs_a_normalized_value_not_garbage_above_the_width() {
    // The 32-bit variable is assigned a 64-bit value and dropped its upper
    // half; the merged one would keep it and `if (x)` would see a non-zero
    // value.
    let mut func = function_with_reader(int(32, true), |narrow, _| narrow);
    let wide_load = load(int(64, false));
    for stmt in &mut func.body {
        if let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } = stmt
        {
            if name == "temp_narrow" {
                *rhs = wide_load.clone();
            }
        }
    }
    assert!(apply_variable_merge_pass(&mut func));
    let rhs = narrow_assign(&func);
    assert!(
        matches!(rhs, PreHirExpr::Cast { ty, .. } if *ty == int(32, false)),
        "{rhs:?}"
    );
}

#[test]
fn a_name_of_unknown_width_is_not_merged_into_a_wider_one_when_its_value_is_tested() {
    // Nothing says how wide the unknown-typed temporary is, so there is no
    // width to extend its assignment from, and `if (x)` looks at all of it.
    let mut func = function_with_reader(int(32, true), |narrow, _| narrow);
    func.locals[1].ty = NirType::Unknown;
    assert!(!apply_variable_merge_pass(&mut func));
    assert_eq!(func.locals.len(), 2);
}

/// `function_with_reader` with the narrow temporary declared `declared`,
/// loaded from a `loaded` element and compared by `op` after the extension
/// casts were canonicalized, as normalize does last.
fn widened_load(declared: NirType, loaded: NirType, op: PreHirBinaryOp) -> PreHirExpr {
    let mut func =
        function_with_reader(declared.clone(), |narrow, param| compare(op, param, narrow));
    func.locals[1].ty = declared;
    func.body[2] = assign("temp_narrow", load(loaded));
    assert!(apply_variable_merge_pass(&mut func));
    assert_eq!(func.locals.len(), 1);
    crate::cleanup::canonicalize_extension_binding_casts(&mut func);
    narrow_assign(&func).clone()
}

#[test]
fn a_zero_extended_byte_is_not_sign_extended_when_a_signed_temp_is_widened() {
    // `int t = table_u8[1]; if (param <=s t)`: widening `t` must not spell the
    // load's zero extension as a signed widening cast, which is read as
    // `movsx` and prints `(int)(char)`.
    let rhs = widened_load(int(32, true), int(8, false), PreHirBinaryOp::SLe);
    assert!(
        matches!(
            &rhs,
            PreHirExpr::Cast { ty, expr }
                if *ty == int(32, false) && matches!(**expr, PreHirExpr::Index { .. })
        ),
        "{rhs:?}"
    );
}

#[test]
fn a_sign_extended_byte_stays_sign_extended_when_an_unsigned_temp_is_widened() {
    // `uint t = table_s8[1]; if (param <= t)`: the byte is sign-extended to 32
    // bits and only then zero-extended into the wide storage.
    let rhs = widened_load(int(32, false), int(8, true), PreHirBinaryOp::Le);
    assert!(
        matches!(
            &rhs,
            PreHirExpr::Cast { ty, expr }
                if *ty == int(32, false)
                    && matches!(
                        &**expr,
                        PreHirExpr::Cast { ty, expr }
                            if *ty == int(32, true)
                                && matches!(**expr, PreHirExpr::Index { .. })
                    )
        ),
        "{rhs:?}"
    );
}
