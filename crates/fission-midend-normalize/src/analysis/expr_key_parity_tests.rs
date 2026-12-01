//! Differential parity and performance tests for structural expression interning (#1188).

use super::{
    ExprInterner, PureExprMap, PureExprTable, invalidate_pure_map, is_commutative, is_pure_keyable,
    pure_expr_eq, pure_expr_key,
};
use crate::prelude::*;

fn i32_ty(signed: bool) -> NirType {
    NirType::Int { bits: 32, signed }
}

fn u64_ty() -> NirType {
    NirType::Int {
        bits: 64,
        signed: false,
    }
}

fn ptr(inner: NirType) -> NirType {
    NirType::Ptr(Box::new(inner))
}

fn bin(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr, ty: NirType) -> PreHirExpr {
    PreHirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty,
    }
}

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_owned())
}

fn sample_corpus() -> Vec<PreHirExpr> {
    let u32_t = i32_ty(false);
    let i32_t = i32_ty(true);
    let f64_t = NirType::Float { bits: 64 };
    let agg_t = NirType::Aggregate {
        size: 16,
        fields: vec![],
    };
    let agg_wide_t = NirType::Aggregate {
        size: 32,
        fields: vec![],
    };

    let base_a = var("alpha");
    let base_b = var("beta");
    let c1 = PreHirExpr::Const(1, u32_t.clone());
    let c2 = PreHirExpr::Const(-5, i32_t.clone());

    let mut exprs = vec![
        c1.clone(),
        c2.clone(),
        base_a.clone(),
        base_b.clone(),
        PreHirExpr::AddressOfLocal("alpha".into()),
        PreHirExpr::AddressOfGlobal("alpha".into()),
        PreHirExpr::Cast {
            ty: NirType::Unknown,
            expr: Box::new(base_a.clone()),
        },
        PreHirExpr::Cast {
            ty: NirType::Bool,
            expr: Box::new(base_a.clone()),
        },
        PreHirExpr::Cast {
            ty: f64_t,
            expr: Box::new(base_a.clone()),
        },
        PreHirExpr::Cast {
            ty: ptr(i32_t.clone()),
            expr: Box::new(base_a.clone()),
        },
        PreHirExpr::Cast {
            ty: ptr(u64_ty()),
            expr: Box::new(base_a.clone()),
        },
        PreHirExpr::Cast {
            ty: agg_t,
            expr: Box::new(base_a.clone()),
        },
        PreHirExpr::Cast {
            ty: agg_wide_t,
            expr: Box::new(base_a.clone()),
        },
        PreHirExpr::Unary {
            op: PreHirUnaryOp::BitNot,
            expr: Box::new(base_a.clone()),
            ty: u32_t.clone(),
        },
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Neg,
            expr: Box::new(base_a.clone()),
            ty: i32_t.clone(),
        },
        PreHirExpr::PtrOffset {
            base: Box::new(PreHirExpr::AddressOfLocal("buf".into())),
            offset: 16,
        },
        PreHirExpr::PtrOffset {
            base: Box::new(PreHirExpr::AddressOfGlobal("buf".into())),
            offset: 16,
        },
        // Commutative & non-commutative orderings
        bin(
            PreHirBinaryOp::Add,
            base_a.clone(),
            base_b.clone(),
            u32_t.clone(),
        ),
        bin(
            PreHirBinaryOp::Add,
            base_b.clone(),
            base_a.clone(),
            u32_t.clone(),
        ),
        bin(
            PreHirBinaryOp::Sub,
            base_a.clone(),
            base_b.clone(),
            u32_t.clone(),
        ),
        bin(
            PreHirBinaryOp::Sub,
            base_b.clone(),
            base_a.clone(),
            u32_t.clone(),
        ),
        bin(
            PreHirBinaryOp::Mul,
            base_a.clone(),
            c1.clone(),
            u32_t.clone(),
        ),
        bin(
            PreHirBinaryOp::Mul,
            c1.clone(),
            base_a.clone(),
            u32_t.clone(),
        ),
        bin(
            PreHirBinaryOp::And,
            base_a.clone(),
            c2.clone(),
            i32_t.clone(),
        ),
        bin(
            PreHirBinaryOp::And,
            c2.clone(),
            base_a.clone(),
            i32_t.clone(),
        ),
        // Impure / excluded nodes (all must yield None from both string & interned keyers)
        PreHirExpr::Load {
            ptr: Box::new(base_a.clone()),
            ty: u32_t.clone(),
        },
        PreHirExpr::Call {
            origin: None,
            target: "pure_looking".into(),
            args: vec![base_a.clone()],
            ty: u32_t.clone(),
        },
        PreHirExpr::Select {
            cond: Box::new(base_a.clone()),
            then_expr: Box::new(c1.clone()),
            else_expr: Box::new(c2),
            ty: u32_t.clone(),
        },
        PreHirExpr::Index {
            base: Box::new(base_a.clone()),
            index: Box::new(c1),
            elem_ty: u32_t.clone(),
        },
        PreHirExpr::FieldAccess {
            base: Box::new(base_a.clone()),
            field_name: "f".into(),
            offset: 0,
            ty: u32_t.clone(),
        },
        PreHirExpr::AggregateCopy {
            src: Box::new(base_a.clone()),
            size: 8,
        },
        // Pure outer wrapper around impure inner node
        bin(
            PreHirBinaryOp::Add,
            base_a.clone(),
            PreHirExpr::Load {
                ptr: Box::new(base_b),
                ty: u32_t.clone(),
            },
            u32_t.clone(),
        ),
    ];

    // Deep nested commutative trees (depth 64+) to verify O(n) fallback in `pure_expr_eq`.
    let mut deep_left = var("d0");
    let mut deep_right = var("d0");
    for idx in 1..=64 {
        let leaf = PreHirExpr::Const(idx as i64, u32_t.clone());
        deep_left = bin(PreHirBinaryOp::Add, deep_left, leaf.clone(), u32_t.clone());
        deep_right = bin(PreHirBinaryOp::Add, leaf, deep_right, u32_t.clone());
    }
    exprs.push(deep_left.clone());
    exprs.push(deep_right);
    exprs.push(bin(
        PreHirBinaryOp::Add,
        deep_left,
        PreHirExpr::Load {
            ptr: Box::new(base_a),
            ty: u32_t,
        },
        i32_ty(false),
    ));

    exprs
}

#[test]
fn interner_and_pure_expr_eq_match_string_oracle_across_corpus() {
    let corpus = sample_corpus();
    let mut interner = ExprInterner::default();

    for (i, lhs) in corpus.iter().enumerate() {
        let str_lhs = pure_expr_key(lhs);
        assert_eq!(
            is_pure_keyable(lhs),
            str_lhs.is_some(),
            "is_pure_keyable mismatch on expr[{i}]"
        );
        let id_lhs = interner.intern_expr(lhs);
        assert_eq!(
            id_lhs.is_some(),
            str_lhs.is_some(),
            "intern_expr Option mismatch on expr[{i}]"
        );
        assert_eq!(
            interner.lookup_expr(lhs),
            id_lhs,
            "lookup_expr must match intern_expr on expr[{i}]"
        );

        for (j, rhs) in corpus.iter().enumerate() {
            let str_rhs = pure_expr_key(rhs);
            let id_rhs = interner.intern_expr(rhs);
            let oracle_eq = matches!((&str_lhs, &str_rhs), (Some(a), Some(b)) if a == b);

            assert_eq!(
                id_lhs.is_some() && id_lhs == id_rhs,
                oracle_eq,
                "ExprId equality diverged from string oracle at ({i}, {j})"
            );
            assert_eq!(
                pure_expr_eq(lhs, rhs),
                oracle_eq,
                "pure_expr_eq diverged from string oracle at ({i}, {j})"
            );
        }
    }
}

#[test]
fn pure_expr_table_avoids_delimiter_substring_collisions_and_tracks_deps() {
    let mut interner = ExprInterner::default();
    let mut table = PureExprTable::default();
    let ty = i32_ty(false);

    // Variable names containing string-key formatting delimiters cannot falsely collide.
    let e_weird = bin(
        PreHirBinaryOp::Add,
        var("x,V(ghost)"),
        PreHirExpr::AddressOfLocal("ghost".into()),
        ty.clone(),
    );
    let id_weird = interner.intern_expr(&e_weird).expect("pure");
    let rep_sym = interner.intern_sym("res");
    table.insert(&interner, id_weird, rep_sym);

    // Defining unrelated `"ghost"` (`Var`) must NOT invalidate `AddressOfLocal("ghost")`
    // or `"x,V(ghost)"`!
    table.invalidate_operand_var(&interner, "ghost");
    assert_eq!(table.get(id_weird), Some(rep_sym));

    // Defining `"x,V(ghost)"` MUST invalidate `e_weird`.
    table.invalidate_operand_var(&interner, "x,V(ghost)");
    assert_eq!(table.get(id_weird), None);

    // Re-inserting with a new representative `r2` and later invalidating old `r1` must keep `r2`.
    let e_clean = bin(PreHirBinaryOp::Add, var("a"), var("b"), ty);
    let id_clean = interner.intern_expr(&e_clean).expect("pure");
    let r1 = interner.intern_sym("r1");
    let r2 = interner.intern_sym("r2");
    table.insert(&interner, id_clean, r1);
    table.insert(&interner, id_clean, r2);
    table.invalidate_representative(&interner, "r1");
    assert_eq!(table.get(id_clean), Some(r2));
    table.invalidate_representative(&interner, "r2");
    assert_eq!(table.get(id_clean), None);
}

#[test]
fn pure_expr_table_matches_reference_map_across_mutation_trace() {
    let ty = i32_ty(false);
    let exprs = [
        bin(PreHirBinaryOp::Add, var("v0"), var("v1"), ty.clone()),
        bin(PreHirBinaryOp::Add, var("v1"), var("v0"), ty.clone()),
        bin(PreHirBinaryOp::Sub, var("v1"), var("v2"), ty.clone()),
        bin(
            PreHirBinaryOp::Mul,
            bin(PreHirBinaryOp::Add, var("v0"), var("v2"), ty.clone()),
            PreHirExpr::Const(4, ty.clone()),
            ty,
        ),
    ];

    let mut interner = ExprInterner::default();
    let mut table = PureExprTable::default();
    let mut oracle = PureExprMap::default();

    let steps = [
        ("insert", 0usize, "t0"),
        ("insert", 2, "t1"),
        ("invalidate_op", 0, "v0"),
        ("insert", 1, "t2"),
        ("invalidate_rep", 0, "t1"),
        ("insert", 3, "t3"),
        ("invalidate_op", 0, "v2"),
    ];

    for (op, idx, name) in steps {
        match op {
            "insert" => {
                let expr = &exprs[idx];
                let id = interner.intern_expr(expr).unwrap();
                let sym = interner.intern_sym(name);
                table.insert(&interner, id, sym);
                oracle.insert(pure_expr_key(expr).unwrap(), name.to_owned());
            }
            "invalidate_op" => {
                table.invalidate_operand_var(&interner, name);
                invalidate_pure_map(&mut oracle, name);
            }
            "invalidate_rep" => {
                table.invalidate_representative(&interner, name);
                oracle.retain(|_, v| v != name);
            }
            _ => unreachable!(),
        }

        for expr in &exprs {
            let expected = pure_expr_key(expr).and_then(|k| oracle.get(&k).cloned());
            let actual = interner
                .lookup_expr(expr)
                .and_then(|id| table.get(id))
                .map(|sym| interner.sym_name(sym).to_owned());
            assert_eq!(actual, expected, "table diverged after {op}({idx}, {name})");
        }
    }
}

fn synthetic_workload(stmt_count: usize) -> Vec<PreHirStmt> {
    let ty = i32_ty(false);
    let mut stmts = Vec::with_capacity(stmt_count);
    let vars = ["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"];
    for i in 0..stmt_count {
        let a = var(vars[i % vars.len()]);
        let b = var(vars[(i + 3) % vars.len()]);
        let inner = bin(
            PreHirBinaryOp::Add,
            if i % 2 == 0 { a.clone() } else { b.clone() },
            if i % 2 == 0 { b } else { a },
            ty.clone(),
        );
        let rhs = bin(
            PreHirBinaryOp::Mul,
            bin(PreHirBinaryOp::Xor, inner, var("seed"), ty.clone()),
            PreHirExpr::Const(((i % 5) + 1) as i64, ty.clone()),
            ty.clone(),
        );
        let lhs_name = format!("r{}", i % 16);
        stmts.push(PreHirStmt::Assign {
            lhs: PreHirLValue::Var(lhs_name),
            rhs,
        });
    }
    let _ = is_commutative(PreHirBinaryOp::Add);
    stmts
}

fn run_legacy_cse_simulation(stmts: &[PreHirStmt], iters: usize) -> usize {
    let mut hits = 0usize;
    let mut map = PureExprMap::default();
    for _ in 0..iters {
        map.clear();
        for stmt in stmts {
            if let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(target),
                rhs,
            } = stmt
            {
                map.retain(|_, rep| rep != target);
                if let Some(k) = pure_expr_key(rhs) {
                    if map.contains_key(&k) {
                        hits += 1;
                    } else {
                        map.insert(k, target.clone());
                    }
                }
                invalidate_pure_map(&mut map, target);
            }
        }
    }
    hits
}

fn run_interned_cse_simulation(stmts: &[PreHirStmt], iters: usize) -> usize {
    let mut hits = 0usize;
    for _ in 0..iters {
        let mut interner = ExprInterner::default();
        let mut table = PureExprTable::default();
        for stmt in stmts {
            if let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(target),
                rhs,
            } = stmt
            {
                table.invalidate_representative(&interner, target);
                if let Some(id) = interner.intern_expr(rhs) {
                    if table.get(id).is_some() {
                        hits += 1;
                    } else {
                        let rep = interner.intern_sym(target);
                        table.insert(&interner, id, rep);
                    }
                }
                table.invalidate_operand_var(&interner, target);
            }
        }
    }
    hits
}

#[test]
#[ignore = "run explicitly in --release with --nocapture to measure before/after key+invalidation cost"]
fn measure_small_and_heavy_cse_workload_timings() {
    for (label, stmt_count, iters) in [
        ("small_10", 10usize, 20_000usize),
        ("heavy_500", 500, 1_000),
    ] {
        let stmts = synthetic_workload(stmt_count);

        let t0 = std::time::Instant::now();
        let legacy_hits = run_legacy_cse_simulation(&stmts, iters);
        let legacy_elapsed = t0.elapsed();

        let t1 = std::time::Instant::now();
        let interned_hits = run_interned_cse_simulation(&stmts, iters);
        let interned_elapsed = t1.elapsed();

        assert_eq!(
            legacy_hits, interned_hits,
            "{label}: hit count parity failed"
        );
        eprintln!(
            "{label} ({iters} iters, hits={interned_hits}): legacy={legacy_elapsed:?}, interned={interned_elapsed:?}"
        );
    }
}
