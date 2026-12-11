use fission_solver::{SatResult, Solver, SymExpr};

#[test]
fn carry_across_u64_boundary_is_not_truncated() {
    for width in [128, 256, 512] {
        let sum = SymExpr::new_add(
            SymExpr::new_const(u64::MAX, width),
            SymExpr::new_const(1, width),
        );
        let high = SymExpr::Extract {
            expr: Box::new(sum),
            lsb: 64,
            size: 1,
        };
        let mut solver = Solver::new();
        solver.assert(SymExpr::new_eq(high, SymExpr::new_const(0, 1)));
        assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat, "{width}");
    }
}

#[test]
fn full_width_witness_is_lossless_and_epoch_scoped() {
    for width in [65u32, 128, 256, 512] {
        let mut solver = Solver::new();
        let id = solver.register_var("wide".into(), width);
        let expr = solver.nodes()[&id].clone();
        let mut bytes = vec![0xa5; width.div_ceil(8) as usize];
        if width % 8 != 0 {
            *bytes.last_mut().unwrap() = 1;
        }
        let value = SymExpr::new_bv_from_le_bytes(&bytes, width).unwrap();
        solver.assert(SymExpr::new_eq(expr.clone(), value));
        assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
        let witness = solver.get_wide_model_value(id).unwrap();
        assert_eq!(witness.width_bits, width);
        assert_eq!(witness.le_bytes, bytes);
        assert!(witness.exact);
        assert_eq!(solver.get_value(id), None);
        assert!(solver.eval_in_model(&expr).is_none());
        assert!(solver.eval(&expr, 1).is_empty());
        assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
        solver.assert(SymExpr::new_const(0, 1));
        assert!(solver.get_wide_model_value(id).is_none());
        assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat);
        assert!(solver.get_wide_model_value(id).is_none());
    }
}

#[test]
fn literal_construction_rejects_lossy_or_unbounded_inputs() {
    assert!(SymExpr::new_bv_from_le_bytes(&[0; 65], 513).is_none());
    assert!(SymExpr::new_bv_from_le_bytes(&[0; 16], 256).is_none());
    assert!(SymExpr::new_bv_from_le_bytes(&[255], 7).is_none());
    assert!(SymExpr::new_bv_from_le_bytes(&[], 0).is_none());
}

#[test]
fn smtlib_wide_literals_and_not_roundtrip() {
    use fission_solver::smtlib::{self, parse_script};
    let decimal = "340282366920938463463374607431768211455";
    let input = format!("(declare-const x (_ BitVec 128)) (assert (= x (_ bv{decimal} 128))) (assert (= (bvnot x) #x{})) (check-sat)", "00".repeat(16));
    let parsed = parse_script(&input).unwrap();
    let exported = smtlib::script(&parsed.assertions).unwrap();
    for assertions in [
        parsed.assertions,
        parse_script(&exported).unwrap().assertions,
    ] {
        let mut solver = Solver::new();
        for a in assertions {
            solver.assert(a);
        }
        assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    }
    assert!(parse_script(
        "(assert (= (_ bv340282366920938463463374607431768211456 128) (_ bv0 128)))"
    )
    .is_err());
    assert!(parse_script(&format!("(assert (= #b{} #b1))", "1".repeat(513))).is_err());
}

#[test]
fn wide_array_paths_remain_unsupported() {
    for (domain, range) in [(128, 8), (64, 128)] {
        for name in ["memory", "space_1"] {
            let select = SymExpr::ArraySelect {
                array: Box::new(SymExpr::new_array_var(name, domain, range)),
                index: Box::new(SymExpr::new_const(0, domain)),
            };
            let mut solver = Solver::new();
            solver.assert(SymExpr::new_eq(select, SymExpr::new_const(0, range)));
            assert_eq!(solver.check_sat().unwrap(), SatResult::Unknown);
        }
    }
}
