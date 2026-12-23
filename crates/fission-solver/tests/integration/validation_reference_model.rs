//! The validator against a reference model of its rules.
//!
//! `ValidatedDag` elaborates iteratively, hash-conses, and fails early; the
//! model below is the plain recursive reading of the sort rules in the
//! `validate` module docs. Random terms over a fixed pool of leaves -- most of
//! them ill-sorted on purpose -- must get the same verdict from both, and an
//! accepted term the same sort, pure-bitvector flag and height.

use fission_solver::validate::{validate_expr, ValidatedDag, ValidationBudget, VarSortEnv};
use fission_solver::{Sort, SymExpr};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn b(e: SymExpr) -> Box<SymExpr> {
    Box::new(e)
}

#[derive(Debug, Clone, PartialEq)]
struct Info {
    sort: Sort,
    pure: bool,
    height: usize,
}

fn bv(w: u32) -> Sort {
    Sort::BitVector(w)
}

fn in_range(w: u32) -> bool {
    (1..=64).contains(&w)
}

/// The sort rules, read recursively. `vars` records each id's first sort.
fn model(e: &SymExpr, vars: &mut Vec<(u32, Sort)>) -> Option<Info> {
    let leaf = |sort: Sort, pure: bool| {
        Some(Info {
            sort,
            pure,
            height: 0,
        })
    };
    let node = |sort: Sort, pure: bool, kids: &[&Info]| {
        Some(Info {
            sort,
            pure,
            height: kids.iter().map(|k| k.height).max().unwrap_or(0) + 1,
        })
    };
    let bv_of = |i: &Info| match i.sort {
        Sort::BitVector(w) => Some(w),
        _ => None,
    };
    // A float operand: a float, or a bit-pattern constant of the same width.
    let float_of = |i: &Info, expr: &SymExpr| match (&i.sort, expr) {
        (Sort::Float(w), _) => Some(*w),
        (Sort::BitVector(w), SymExpr::Const { .. }) => Some(*w),
        _ => None,
    };
    match e {
        SymExpr::Const { size, .. } => (*size != 0)
            .then(|| ())
            .and(leaf(bv(*size), in_range(*size))),
        SymExpr::Var { id, sort, .. } => {
            if matches!(sort, Sort::BitVector(0) | Sort::Float(0)) {
                return None;
            }
            match vars.iter().find(|(v, _)| v == id) {
                Some((_, s)) if s != sort => return None,
                Some(_) => {}
                None => vars.push((*id, sort.clone())),
            }
            leaf(
                sort.clone(),
                matches!(sort, Sort::BitVector(w) if in_range(*w)),
            )
        }
        SymExpr::Add(x, y)
        | SymExpr::Sub(x, y)
        | SymExpr::Mul(x, y)
        | SymExpr::Udiv(x, y)
        | SymExpr::Urem(x, y)
        | SymExpr::And(x, y)
        | SymExpr::Or(x, y)
        | SymExpr::Xor(x, y) => {
            let (a, c) = (model(x, vars)?, model(y, vars)?);
            let (wa, wc) = (bv_of(&a)?, bv_of(&c)?);
            node(
                bv(wa.max(wc)),
                a.pure && c.pure && in_range(wa) && in_range(wc),
                &[&a, &c],
            )
        }
        SymExpr::Sdiv(x, y)
        | SymExpr::Srem(x, y)
        | SymExpr::Smod(x, y)
        | SymExpr::Shl(x, y)
        | SymExpr::Lshr(x, y)
        | SymExpr::Ashr(x, y) => {
            let (a, c) = (model(x, vars)?, model(y, vars)?);
            let (wa, wc) = (bv_of(&a)?, bv_of(&c)?);
            (wa == wc).then_some(())?;
            node(bv(wa), a.pure && c.pure && in_range(wa), &[&a, &c])
        }
        SymExpr::Ult(x, y) | SymExpr::Ule(x, y) => {
            let (a, c) = (model(x, vars)?, model(y, vars)?);
            bv_of(&a)?;
            bv_of(&c)?;
            node(bv(1), a.pure && c.pure, &[&a, &c])
        }
        SymExpr::Slt(x, y) | SymExpr::Sle(x, y) | SymExpr::Sgt(x, y) => {
            let (a, c) = (model(x, vars)?, model(y, vars)?);
            (bv_of(&a)? == bv_of(&c)?).then_some(())?;
            node(bv(1), a.pure && c.pure, &[&a, &c])
        }
        SymExpr::Eq(x, y) | SymExpr::Neq(x, y) => {
            let (a, c) = (model(x, vars)?, model(y, vars)?);
            let ok = match (&a.sort, &c.sort) {
                (Sort::BitVector(_), Sort::BitVector(_)) => true,
                (Sort::Float(wa), Sort::Float(wc)) => wa == wc,
                (Sort::Float(wa), Sort::BitVector(wc)) => {
                    wa == wc && matches!(**y, SymExpr::Const { .. })
                }
                (Sort::BitVector(wa), Sort::Float(wc)) => {
                    wa == wc && matches!(**x, SymExpr::Const { .. })
                }
                _ => false,
            };
            ok.then_some(())?;
            let both_bv = bv_of(&a).is_some() && bv_of(&c).is_some();
            node(bv(1), a.pure && c.pure && both_bv, &[&a, &c])
        }
        SymExpr::FNeg(x) | SymExpr::FAbs(x) | SymExpr::FSqrt(x) => {
            let a = model(x, vars)?;
            let w = float_of(&a, x)?;
            node(Sort::Float(w), false, &[&a])
        }
        SymExpr::FpBitcast { expr, to_float } => {
            let a = model(expr, vars)?;
            let w = match (&a.sort, to_float) {
                (Sort::BitVector(w), true) | (Sort::Float(w), false) => *w,
                _ => return None,
            };
            fission_solver::FloatLayout::from_width(w)?;
            node(if *to_float { Sort::Float(w) } else { bv(w) }, false, &[&a])
        }
        SymExpr::FpEval {
            op,
            mode,
            a,
            b,
            c,
            flags,
        } => {
            use fission_solver::{FloatLayout, FpConversion, FpOperation};
            let m = model(mode, vars)?;
            let aa = model(a, vars)?;
            (bv_of(&m)? == 3
                && op.operands() == 1 + usize::from(b.is_some()) + usize::from(c.is_some()))
            .then_some(())?;
            let w = match op {
                FpOperation::Convert(FpConversion::IntToFloat { .. }) => {
                    let w = bv_of(&aa)?;
                    (1..=128).contains(&w).then_some(())?;
                    w
                }
                _ => {
                    let w = float_of(&aa, a)?;
                    FloatLayout::from_width(w)?;
                    w
                }
            };
            let sort = op.result_sort(&aa.sort);
            match sort {
                Sort::Float(w) => {
                    FloatLayout::from_width(w)?;
                }
                Sort::BitVector(w) => {
                    (1..=128).contains(&w).then_some(())?;
                }
                _ => return None,
            }
            let sort = if *flags { bv(5) } else { sort };
            if let (Some(b), Some(c)) = (b, c) {
                let bb = model(b, vars)?;
                let cc = model(c, vars)?;
                (w == float_of(&bb, b)? && w == float_of(&cc, c)?).then_some(())?;
                node(sort, false, &[&m, &aa, &bb, &cc])
            } else if let Some(b) = b {
                let bb = model(b, vars)?;
                (w == float_of(&bb, b)?).then_some(())?;
                node(sort, false, &[&m, &aa, &bb])
            } else {
                node(sort, false, &[&m, &aa])
            }
        }
        SymExpr::FConvert { expr, conversion } => {
            use fission_solver::{FloatLayout, FpConversion};
            let a = model(expr, vars)?;
            let valid_source = match conversion {
                FpConversion::IntToFloat { .. } => (1..=128).contains(&bv_of(&a)?),
                _ => FloatLayout::from_width(float_of(&a, expr)?).is_some(),
            };
            let sort = conversion.result_sort();
            let valid_target = match sort {
                Sort::Float(w) => FloatLayout::from_width(w).is_some(),
                Sort::BitVector(w) => (1..=128).contains(&w),
                _ => false,
            };
            (valid_source && valid_target).then_some(())?;
            node(sort, false, &[&a])
        }
        SymExpr::FIsNan(x) => {
            let a = model(x, vars)?;
            float_of(&a, x)?;
            node(bv(1), false, &[&a])
        }
        SymExpr::FAdd(x, y) | SymExpr::FSub(x, y) | SymExpr::FMul(x, y) | SymExpr::FDiv(x, y) => {
            let (a, c) = (model(x, vars)?, model(y, vars)?);
            let w = float_of(&a, x)?;
            (w == float_of(&c, y)?).then_some(())?;
            node(Sort::Float(w), false, &[&a, &c])
        }
        SymExpr::FEq(x, y) | SymExpr::FNeq(x, y) | SymExpr::FLt(x, y) | SymExpr::FLe(x, y) => {
            let (a, c) = (model(x, vars)?, model(y, vars)?);
            (float_of(&a, x)? == float_of(&c, y)?).then_some(())?;
            node(bv(1), false, &[&a, &c])
        }
        SymExpr::Ite { cond, t, f } => {
            let (k, a, c) = (model(cond, vars)?, model(t, vars)?, model(f, vars)?);
            (k.sort == bv(1)).then_some(())?;
            let sort = match (&a.sort, &c.sort) {
                (Sort::BitVector(wa), Sort::BitVector(wc)) => bv((*wa).max(*wc)),
                (Sort::Float(wa), Sort::Float(wc)) if wa == wc => Sort::Float(*wa),
                (Sort::Float(wa), Sort::BitVector(wc))
                    if wa == wc && matches!(**f, SymExpr::Const { .. }) =>
                {
                    Sort::Float(*wa)
                }
                (Sort::BitVector(wa), Sort::Float(wc))
                    if wa == wc && matches!(**t, SymExpr::Const { .. }) =>
                {
                    Sort::Float(*wc)
                }
                (Sort::Array { .. }, Sort::Array { .. }) if a.sort == c.sort => a.sort.clone(),
                _ => return None,
            };
            let pure =
                k.pure && a.pure && c.pure && matches!(sort, Sort::BitVector(w) if in_range(w));
            node(sort, pure, &[&k, &a, &c])
        }
        SymExpr::Extract { expr, lsb, size } => {
            let a = model(expr, vars)?;
            let src = bv_of(&a)?;
            (*size != 0 && lsb.checked_add(*size).is_some_and(|end| end <= src)).then_some(())?;
            node(bv(*size), a.pure && in_range(*size), &[&a])
        }
        SymExpr::Concat(x, y) => {
            let (a, c) = (model(x, vars)?, model(y, vars)?);
            let sum = bv_of(&a)?.checked_add(bv_of(&c)?)?;
            node(bv(sum), a.pure && c.pure && in_range(sum), &[&a, &c])
        }
        SymExpr::ArraySelect { array, index } => {
            let (a, i) = (model(array, vars)?, model(index, vars)?);
            let Sort::Array { domain, range } = &a.sort else {
                return None;
            };
            (i.sort == **domain).then_some(())?;
            node(range.as_ref().clone(), false, &[&a, &i])
        }
        SymExpr::ArrayStore {
            array,
            index,
            value,
        } => {
            let (a, i, v) = (
                model(array, vars)?,
                model(index, vars)?,
                model(value, vars)?,
            );
            let Sort::Array { domain, range } = &a.sort else {
                return None;
            };
            (i.sort == **domain && v.sort == **range).then_some(())?;
            node(a.sort.clone(), false, &[&a, &i, &v])
        }
    }
}

struct Leaves {
    pool: Vec<SymExpr>,
}

impl Leaves {
    fn new() -> Self {
        let var = |name: &str, sort: Sort| SymExpr::Var {
            id: match name {
                "x8" => 7_000_001,
                "x4" => 7_000_002,
                "x1" => 7_000_003,
                "wide" => 7_000_004,
                "f32" => 7_000_005,
                "mem" => 7_000_006,
                "fmem" => 7_000_007,
                "x8_as_4" => 7_000_001,
                "zero" => 7_000_008,
                "f64" => 7_000_010,
                _ => 7_000_009,
            },
            name: name.to_string(),
            sort,
        };
        let arr = |d: Sort, r: Sort| Sort::Array {
            domain: Box::new(d),
            range: Box::new(r),
        };
        let pool = vec![
            var("x8", bv(8)),
            var("x8", bv(8)),
            var("x4", bv(4)),
            var("x1", bv(1)),
            var("x1", bv(1)),
            var("wide", bv(100)),
            var("f32", Sort::Float(32)),
            var("f32", Sort::Float(32)),
            var("mem", arr(bv(8), bv(8))),
            var("mem", arr(bv(8), bv(8))),
            var("f64", Sort::Float(64)),
            var("fmem", arr(bv(4), Sort::Float(32))),
            var("x8_as_4", bv(4)),
            var("zero", bv(0)),
            SymExpr::Const { val: 0xA5, size: 8 },
            SymExpr::Const { val: 3, size: 4 },
            SymExpr::Const { val: 1, size: 1 },
            SymExpr::Const {
                val: 0x3f80_0000,
                size: 32,
            },
            SymExpr::Const { val: 0, size: 0 },
            SymExpr::Const { val: 9, size: 64 },
            SymExpr::Const { val: 9, size: 65 },
        ];
        Self { pool }
    }

    fn pick(&self, rng: &mut Rng) -> SymExpr {
        self.pool[rng.below(self.pool.len() as u64) as usize].clone()
    }
}

fn term(rng: &mut Rng, leaves: &Leaves, depth: u32) -> SymExpr {
    if depth == 0 || rng.below(4) == 0 {
        return leaves.pick(rng);
    }
    let mut sub = || term(rng, leaves, depth - 1);
    let (x, y) = (sub(), sub());
    let two = |rng: &mut Rng, x: SymExpr, y: SymExpr| -> SymExpr {
        let (x, y) = (b(x), b(y));
        match rng.below(26) {
            0 => SymExpr::Add(x, y),
            1 => SymExpr::Sub(x, y),
            2 => SymExpr::Mul(x, y),
            3 => SymExpr::Udiv(x, y),
            4 => SymExpr::Urem(x, y),
            5 => SymExpr::And(x, y),
            6 => SymExpr::Or(x, y),
            7 => SymExpr::Xor(x, y),
            8 => SymExpr::Sdiv(x, y),
            9 => SymExpr::Srem(x, y),
            10 => SymExpr::Smod(x, y),
            11 => SymExpr::Shl(x, y),
            12 => SymExpr::Lshr(x, y),
            13 => SymExpr::Ashr(x, y),
            14 => SymExpr::Eq(x, y),
            15 => SymExpr::Neq(x, y),
            16 => SymExpr::Ult(x, y),
            17 => SymExpr::Ule(x, y),
            18 => SymExpr::Slt(x, y),
            19 => SymExpr::Sle(x, y),
            20 => SymExpr::Sgt(x, y),
            21 => SymExpr::FAdd(x, y),
            22 => SymExpr::FEq(x, y),
            23 => SymExpr::FLt(x, y),
            24 => SymExpr::Concat(x, y),
            _ => SymExpr::ArraySelect { array: x, index: y },
        }
    };
    match rng.below(10) {
        0 => SymExpr::FNeg(b(x)),
        1 => SymExpr::FIsNan(b(x)),
        2 => SymExpr::Extract {
            expr: b(x),
            lsb: rng.below(6) as u32,
            size: rng.below(6) as u32,
        },
        3 => {
            let z = term(rng, leaves, depth - 1);
            SymExpr::Ite {
                cond: b(z),
                t: b(x),
                f: b(y),
            }
        }
        4 => {
            let z = term(rng, leaves, depth - 1);
            SymExpr::ArrayStore {
                array: b(x),
                index: b(y),
                value: b(z),
            }
        }
        5 => SymExpr::FSqrt(b(x)),
        6 => SymExpr::FMul(b(x), b(y)),
        _ => two(rng, x, y),
    }
}

#[test]
fn the_validator_agrees_with_a_reference_model_of_its_rules() {
    let mut rng = Rng(0x7A11_DA7E_0000_0001);
    let leaves = Leaves::new();
    let (mut accepted, mut pure, mut rejected) = (0, 0, 0);
    for case in 0..20_000 {
        let depth = 1 + rng.below(3) as u32;
        let e = term(&mut rng, &leaves, depth);
        let want = model(&e, &mut Vec::new());
        let got_sort = validate_expr(&e);
        assert_eq!(
            got_sort.as_ref().ok(),
            want.as_ref().map(|w| &w.sort),
            "case {case}: {e:?}\nvalidator: {got_sort:?}"
        );
        let mut dag = ValidatedDag::new();
        let mut env = VarSortEnv::new();
        let got = dag.intern_validated(&e, &mut env, ValidationBudget::default());
        match (&want, got) {
            (Some(w), Ok(id)) => {
                let n = dag.node(id);
                assert_eq!(
                    (&n.sort, n.is_pure_bv, n.height),
                    (&w.sort, w.pure, w.height),
                    "case {case}: {e:?}"
                );
                assert_eq!(dag.sort(id), &w.sort);
                accepted += 1;
                pure += usize::from(w.pure);
            }
            (None, Err(_)) => rejected += 1,
            (w, g) => panic!("case {case}: {e:?}\nmodel {w:?}, validator {g:?}"),
        }
    }
    assert!(
        accepted > 3000 && pure > 1000 && rejected > 3000,
        "{accepted} accepted ({pure} pure), {rejected} rejected"
    );
}

fn x(id: u32, w: u32) -> SymExpr {
    SymExpr::Var {
        id,
        name: format!("v{id}"),
        sort: bv(w),
    }
}

/// `x + x` interns three occurrences into two nodes.
#[test]
fn a_dag_reports_its_nodes_and_how_it_built_them() {
    use fission_solver::validate::DagBuildStats;
    let mut dag = ValidatedDag::new();
    assert!(dag.is_empty());
    let mut env = VarSortEnv::new();
    let sum = SymExpr::Add(b(x(7_100_001, 8)), b(x(7_100_001, 8)));
    let id = dag
        .intern_validated(&sum, &mut env, ValidationBudget::default())
        .unwrap();
    assert_eq!(
        (dag.len(), dag.is_empty(), dag.bit_width(id)),
        (2, false, 8)
    );
    assert_eq!(
        dag.stats(),
        DagBuildStats {
            tree_occurrences: 3,
            unique_nodes: 2,
            cache_hits: 1,
            width_inference_visits: 2,
            max_depth_seen: 1,
        }
    );
}

/// The budgets are the largest values allowed.
#[test]
fn validation_budgets_are_inclusive() {
    // Depth 2, five occurrences: (v + (v + 1)).
    let e = SymExpr::Add(
        b(x(7_100_002, 8)),
        b(SymExpr::Add(
            b(x(7_100_002, 8)),
            b(SymExpr::Const { val: 1, size: 8 }),
        )),
    );
    let run = |max_depth, max_expr_visits| {
        let mut dag = ValidatedDag::new();
        let budget = ValidationBudget {
            max_depth,
            max_expr_visits,
            max_unique_nodes: 100,
        };
        dag.intern_validated(&e, &mut VarSortEnv::new(), budget)
            .map(|_| ())
    };
    assert_eq!(run(2, 5), Ok(()));
    assert!(run(1, 5).is_err(), "depth 2 under a limit of 1");
    assert!(run(2, 4).is_err(), "five visits under a limit of 4");
}

/// Sorts nest at most `MAX_EXPR_DEPTH` deep, through either side of an array.
#[test]
fn array_sorts_nest_up_to_the_depth_limit() {
    use fission_solver::validate::MAX_EXPR_DEPTH;
    let nested = |depth: usize, through_domain: bool| {
        let mut sort = bv(8);
        for _ in 0..depth {
            sort = if through_domain {
                Sort::Array {
                    domain: Box::new(sort),
                    range: Box::new(bv(8)),
                }
            } else {
                Sort::Array {
                    domain: Box::new(bv(8)),
                    range: Box::new(sort),
                }
            };
        }
        sort
    };
    for through_domain in [false, true] {
        let mut env = VarSortEnv::new();
        assert!(env
            .try_bind_var(7_100_003, &nested(MAX_EXPR_DEPTH, through_domain))
            .is_ok());
        assert!(
            env.try_bind_var(7_100_004, &nested(MAX_EXPR_DEPTH + 1, through_domain))
                .is_err(),
            "one level past the limit, through the {}",
            if through_domain { "domain" } else { "range" }
        );
    }
}

/// A dag carried over to a second environment brings its bindings along, so
/// the second environment cannot disagree with what the dag already holds.
#[test]
fn a_dag_reused_in_another_environment_keeps_its_variables_sorts() {
    let mut dag = ValidatedDag::new();
    let mut first = VarSortEnv::new();
    dag.intern_validated(&x(7_100_005, 8), &mut first, ValidationBudget::default())
        .unwrap();
    let mut second = VarSortEnv::new();
    second.try_bind_var(7_100_005, &bv(4)).unwrap();
    assert!(
        dag.intern_validated(&x(7_100_006, 8), &mut second, ValidationBudget::default())
            .is_err(),
        "the dag's 8-bit variable meets a 4-bit binding"
    );
    let mut third = VarSortEnv::new();
    dag.intern_validated(&x(7_100_006, 8), &mut third, ValidationBudget::default())
        .unwrap();
    assert_eq!(third.sort_of(7_100_005), Some(&bv(8)), "carried over");
}

#[test]
fn an_environment_reports_and_copies_its_bindings() {
    let mut env = VarSortEnv::new();
    assert!((env.is_empty(), env.len()) == (true, 0));
    let budget = ValidationBudget {
        max_depth: 3,
        max_expr_visits: 4,
        max_unique_nodes: 5,
    };
    env.set_validation_budget(budget);
    assert_eq!(env.validation_budget(), budget);
    env.try_bind_var(7_100_007, &bv(8)).unwrap();
    let mem = Sort::Array {
        domain: Box::new(bv(8)),
        range: Box::new(bv(8)),
    };
    env.try_bind_var(7_100_008, &mem).unwrap();
    assert!((env.is_empty(), env.len()) == (false, 2));
    let copy = env.clone();
    assert_eq!(copy.sort_of(7_100_007), Some(&bv(8)));
    assert_eq!(copy.validation_budget(), budget);
    let summary = copy.into_summary();
    assert!(summary.has_arrays);
    assert_eq!(summary.vars.len(), 2);
    assert_eq!(summary.vars[&7_100_008], mem);
}

/// A wrong first operand is reported before the second is walked: under a
/// visit budget the second operand alone would exceed, the error is the
/// operand's, not the budget's.
#[test]
fn a_wrong_first_operand_is_reported_before_the_second_is_walked() {
    use fission_solver::validate::{validate_expr_with_budget, ValidationError as E};
    let mut big = x(7_300_001, 8);
    for _ in 0..40 {
        big = SymExpr::Add(b(big), b(x(7_300_001, 8)));
    }
    let f32v = SymExpr::Var {
        id: 7_300_002,
        name: "f".into(),
        sort: Sort::Float(32),
    };
    let x8 = x(7_300_003, 8);
    let mem = SymExpr::Var {
        id: 7_300_004,
        name: "mem".into(),
        sort: Sort::Array {
            domain: Box::new(bv(8)),
            range: Box::new(bv(8)),
        },
    };
    let budget = ValidationBudget {
        max_depth: 1000,
        max_expr_visits: 20,
        max_unique_nodes: 1000,
    };
    let err =
        |e: SymExpr| validate_expr_with_budget(&e, &mut VarSortEnv::new(), budget).unwrap_err();
    let big = || b(big.clone());
    assert!(matches!(
        err(SymExpr::Add(b(f32v.clone()), big())),
        E::FloatOperandInBitVectorOp { .. }
    ));
    assert!(matches!(
        err(SymExpr::Shl(b(f32v.clone()), big())),
        E::FloatOperandInBitVectorOp { .. }
    ));
    assert!(matches!(
        err(SymExpr::Ult(b(f32v.clone()), big())),
        E::FloatOperandInBitVectorOp { .. }
    ));
    assert!(matches!(
        err(SymExpr::Slt(b(f32v.clone()), big())),
        E::FloatOperandInBitVectorOp { .. }
    ));
    assert!(matches!(
        err(SymExpr::Concat(b(f32v.clone()), big())),
        E::FloatOperandInBitVectorOp { .. }
    ));
    assert!(matches!(
        err(SymExpr::FAdd(b(x8.clone()), big())),
        E::InvalidFloatOperand { .. }
    ));
    assert!(matches!(
        err(SymExpr::FLt(b(x8.clone()), big())),
        E::InvalidFloatOperand { .. }
    ));
    assert!(matches!(
        err(SymExpr::Ite {
            cond: b(x8.clone()),
            t: big(),
            f: big()
        }),
        E::InvalidIteCondition { .. }
    ));
    assert!(matches!(
        err(SymExpr::ArraySelect {
            array: b(x8.clone()),
            index: big()
        }),
        E::NonArrayTarget {
            op: "ArraySelect",
            ..
        }
    ));
    assert!(matches!(
        err(SymExpr::ArrayStore {
            array: b(x8.clone()),
            index: big(),
            value: big()
        }),
        E::NonArrayTarget {
            op: "ArrayStore",
            ..
        }
    ));
    assert!(matches!(
        err(SymExpr::ArrayStore {
            array: b(mem),
            index: b(x(7_300_005, 4)),
            value: big()
        }),
        E::ArrayIndexSortMismatch {
            op: "ArrayStore",
            ..
        }
    ));
    // The control: a well-formed first operand walks into the budget.
    assert!(matches!(
        err(SymExpr::Add(b(x8), big())),
        E::VisitBudgetExceeded { .. }
    ));
}

#[test]
fn errors_name_the_operation_and_the_offending_widths() {
    use fission_solver::validate::ValidationError as E;
    let f32v = SymExpr::Var {
        id: 7_400_001,
        name: "f".into(),
        sort: Sort::Float(32),
    };
    let f64v = SymExpr::Var {
        id: 7_400_002,
        name: "g".into(),
        sort: Sort::Float(64),
    };
    assert_eq!(
        validate_expr(&SymExpr::Sdiv(b(x(7_400_003, 8)), b(x(7_400_004, 4)))),
        Err(E::MismatchedOperandWidths {
            op: "Sdiv",
            lhs_bits: 8,
            rhs_bits: 4
        })
    );
    assert_eq!(
        validate_expr(&SymExpr::Eq(b(f32v.clone()), b(f64v.clone()))),
        Err(E::MismatchedOperandWidths {
            op: "Eq",
            lhs_bits: 32,
            rhs_bits: 64
        })
    );
    assert_eq!(
        validate_expr(&SymExpr::Neq(b(f32v.clone()), b(x(7_400_005, 64)))),
        Err(E::MismatchedOperandWidths {
            op: "Neq",
            lhs_bits: 32,
            rhs_bits: 64
        })
    );
    assert!(matches!(
        validate_expr(&SymExpr::Eq(b(f32v.clone()), b(x(7_400_006, 32)))),
        Err(E::FloatOperandInBitVectorOp { op: "Eq", .. })
    ));
    assert!(validate_expr(&SymExpr::Eq(b(f64v.clone()), b(f64v))).is_ok());
    let arr = |d: u32, r: Sort| Sort::Array {
        domain: Box::new(bv(d)),
        range: Box::new(r),
    };
    let ite = SymExpr::Ite {
        cond: b(x(7_400_007, 1)),
        t: b(SymExpr::Var {
            id: 7_400_008,
            name: "m".into(),
            sort: arr(8, bv(8)),
        }),
        f: b(SymExpr::Var {
            id: 7_400_009,
            name: "n".into(),
            sort: arr(8, Sort::Float(32)),
        }),
    };
    assert!(matches!(
        validate_expr(&ite),
        Err(E::IncompatibleIteBranches { .. })
    ));
}

/// The unary float operations stay three operations in the dag.
#[test]
fn float_negation_absolute_value_and_root_are_distinct_nodes() {
    use fission_solver::validate::DagOp;
    let f = SymExpr::Var {
        id: 7_400_010,
        name: "f".into(),
        sort: Sort::Float(32),
    };
    let mut dag = ValidatedDag::new();
    let mut env = VarSortEnv::new();
    let mut intern = |e: SymExpr| {
        dag.intern_validated(&e, &mut env, ValidationBudget::default())
            .unwrap()
    };
    let ids = [
        intern(SymExpr::FNeg(b(f.clone()))),
        intern(SymExpr::FAbs(b(f.clone()))),
        intern(SymExpr::FSqrt(b(f.clone()))),
    ];
    assert!(matches!(dag.node(ids[0]).op, DagOp::FNeg(_)));
    assert!(matches!(dag.node(ids[1]).op, DagOp::FAbs(_)));
    assert!(matches!(dag.node(ids[2]).op, DagOp::FSqrt(_)));
}

/// Shapes the random terms reach too rarely to rely on: an impure operand
/// next to a pure one, float `ite`s, and an array read's height.
#[test]
fn purity_float_ites_and_array_reads_by_hand() {
    let mem = SymExpr::Var {
        id: 7_500_001,
        name: "mem".into(),
        sort: Sort::Array {
            domain: Box::new(bv(8)),
            range: Box::new(bv(8)),
        },
    };
    let x8 = x(7_500_002, 8);
    let read = SymExpr::ArraySelect {
        array: b(mem.clone()),
        index: b(x8.clone()),
    };
    let c = x(7_500_003, 1);
    let f = SymExpr::Var {
        id: 7_500_004,
        name: "f".into(),
        sort: Sort::Float(32),
    };
    let info = |e: &SymExpr| {
        let mut dag = ValidatedDag::new();
        let id = dag
            .intern_validated(e, &mut VarSortEnv::new(), ValidationBudget::default())
            .unwrap();
        let n = dag.node(id);
        (n.sort.clone(), n.is_pure_bv, n.height)
    };
    assert_eq!(info(&read), (bv(8), false, 1));
    let nested = SymExpr::ArraySelect {
        array: b(SymExpr::ArrayStore {
            array: b(mem),
            index: b(x8.clone()),
            value: b(read.clone()),
        }),
        index: b(x8.clone()),
    };
    assert_eq!(info(&nested), (bv(8), false, 3));
    for e in [
        SymExpr::Slt(b(read.clone()), b(x8.clone())),
        SymExpr::Slt(b(x8.clone()), b(read.clone())),
        SymExpr::Ult(b(read.clone()), b(x8.clone())),
        SymExpr::Eq(b(x8.clone()), b(read.clone())),
    ] {
        assert_eq!(info(&e), (bv(1), false, 2), "{e:?}");
    }
    assert_eq!(
        info(&SymExpr::Slt(b(x8.clone()), b(x8.clone()))),
        (bv(1), true, 1)
    );
    let ite = |t: SymExpr, e: SymExpr| SymExpr::Ite {
        cond: b(c.clone()),
        t: b(t),
        f: b(e),
    };
    assert_eq!(info(&ite(read.clone(), x8.clone())), (bv(8), false, 2));
    assert_eq!(info(&ite(x8.clone(), read.clone())), (bv(8), false, 2));
    assert_eq!(info(&ite(x8.clone(), x8.clone())), (bv(8), true, 1));
    let pattern = SymExpr::Const {
        val: 0x3f80_0000,
        size: 32,
    };
    assert_eq!(info(&ite(f.clone(), f.clone())).0, Sort::Float(32));
    assert_eq!(info(&ite(f.clone(), pattern.clone())).0, Sort::Float(32));
    assert_eq!(info(&ite(pattern, f.clone())).0, Sort::Float(32));
    assert!(
        validate_expr(&ite(x(7_500_005, 32), f)).is_err(),
        "a variable is not a bit pattern"
    );
}
