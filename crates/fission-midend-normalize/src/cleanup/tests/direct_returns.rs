use super::*;

/// The return-value names the builder fills for x86-64: `rax` and its low parts.
fn x86_64_return_values() -> Vec<String> {
    ["rax", "eax", "ax", "al"].map(str::to_owned).to_vec()
}

#[test]
fn collapse_trivial_assign_returns_skips_preserved_temp() {
    let mut stmts = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("uVar0".to_string()),
            rhs: PreHirExpr::Binary {
                op: PreHirBinaryOp::Sub,
                lhs: Box::new(PreHirExpr::Var("eax".to_string())),
                rhs: Box::new(PreHirExpr::Var("ecx".to_string())),
                ty: int(32),
            },
        },
        PreHirStmt::Return(
            Some(PreHirExpr::Var("uVar0".to_string())),
            Default::default(),
        ),
    ];

    assert!(!collapse_trivial_assign_returns(
        &mut stmts,
        &["uVar0"].into_iter().collect::<HashSet<_>>(),
        &x86_64_return_values(),
    ));
    assert!(matches!(stmts[0], PreHirStmt::Assign { .. }));
    assert!(matches!(
        stmts[1],
        PreHirStmt::Return(Some(PreHirExpr::Var(_)), _)
    ));
}

#[test]
fn collapse_trivial_assign_returns_folds_eax_const() {
    use utils::is_abi_return_register_name;
    assert!(is_abi_return_register_name("eax", &x86_64_return_values()));
    let mut stmts = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("eax".to_string()),
            rhs: PreHirExpr::Const(7, int(32)),
        },
        PreHirStmt::Return(Some(PreHirExpr::Var("eax".to_string())), Default::default()),
    ];
    assert!(collapse_trivial_assign_returns(
        &mut stmts,
        &HashSet::default(),
        &x86_64_return_values(),
    ));
    assert_eq!(stmts.len(), 1);
    assert!(matches!(
        &stmts[0],
        PreHirStmt::Return(Some(PreHirExpr::Const(7, _)), _)
    ));
}

#[test]
fn collapse_trivial_assign_returns_folds_eax_const_even_if_preserved() {
    let mut stmts = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("eax".to_string()),
            rhs: PreHirExpr::Const(7, int(32)),
        },
        PreHirStmt::Return(Some(PreHirExpr::Var("eax".to_string())), Default::default()),
    ];
    assert!(collapse_trivial_assign_returns(
        &mut stmts,
        &["eax"].into_iter().collect::<HashSet<_>>(),
        &x86_64_return_values(),
    ));
    assert_eq!(stmts.len(), 1);
    assert!(matches!(
        &stmts[0],
        PreHirStmt::Return(Some(PreHirExpr::Const(7, _)), _)
    ));
}

#[test]
fn collapse_trivial_assign_returns_folds_rax_param_add() {
    use fission_midend_core::ir::NirType;
    use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirLValue, PreHirStmt};
    let mut stmts = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("rax".to_string()),
            rhs: PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var("param_1".to_string())),
                rhs: Box::new(PreHirExpr::Const(
                    5,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                )),
                ty: NirType::Int {
                    bits: 32,
                    signed: true,
                },
            },
        },
        PreHirStmt::Return(Some(PreHirExpr::Var("rax".to_string())), Default::default()),
    ];
    assert!(collapse_trivial_assign_returns(
        &mut stmts,
        &crate::HashSet::default(),
        &x86_64_return_values(),
    ));
    assert_eq!(stmts.len(), 1);
    match &stmts[0] {
        PreHirStmt::Return(
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                ..
            }),
            _,
        ) => {}
        other => panic!("expected folded return add, got {other:?}"),
    }
}

fn param_plus_five() -> PreHirExpr {
    PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(PreHirExpr::Var("param_1".to_string())),
        rhs: Box::new(PreHirExpr::Const(5, int(32))),
        ty: int(32),
    }
}

/// `reg = param_1 + 5; return reg;` with `reg` a preserved binding: only the
/// convention's return register folds into the return.
fn folds_through_return_register(reg: &str, return_values: &[&str]) -> Vec<PreHirStmt> {
    let mut stmts = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(reg.to_string()),
            rhs: param_plus_five(),
        },
        PreHirStmt::Return(Some(PreHirExpr::Var(reg.to_string())), Default::default()),
    ];
    let return_values: Vec<String> = return_values
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    collapse_trivial_assign_returns(&mut stmts, &[reg].into_iter().collect(), &return_values);
    stmts
}

/// PowerPC returns in `r3`.
#[test]
fn ppc32_return_r3_is_folded() {
    assert_eq!(
        folds_through_return_register("r3", &["r3"]),
        vec![PreHirStmt::Return(
            Some(param_plus_five()),
            Default::default()
        )]
    );
}

/// SPARC returns in `o0`; its convention is `Generic`, so the name comes
/// from the facts alone.
#[test]
fn sparc_return_o0_is_folded() {
    assert_eq!(
        folds_through_return_register("o0", &["o0"]),
        vec![PreHirStmt::Return(
            Some(param_plus_five()),
            Default::default()
        )]
    );
}

/// The same register is no return value under a convention that returns
/// elsewhere: the preserved binding stays.
#[test]
fn a_preserved_register_that_is_not_a_return_value_is_not_folded() {
    assert_eq!(folds_through_return_register("r3", &["v0"]).len(), 2);
}
