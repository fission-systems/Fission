//! Test-only bridge to the structural matcher. The wire format carries
//! inputs only. Expected results and bindings stay in the independent runner.
mod circuits;
use super::{rewrite_dag_op_existing, simplify_expr, DagNodeId, DagOp, ExprDag, Rewrite, Sort};
use crate::ast::SymExpr;
use std::io::{BufRead, Write};

fn leaf(dag: &mut ExprDag, token: &str, size: u32) -> (DagNodeId, SymExpr) {
    let sort = Sort::BitVector(size);
    let (node, expr) = match token {
        "x" | "y" => {
            let expr = SymExpr::new_var(token, size);
            let SymExpr::Var { id, name, .. } = &expr else {
                unreachable!()
            };
            (
                DagOp::Var {
                    id: *id,
                    name: name.clone(),
                    sort: sort.clone(),
                },
                expr,
            )
        }
        _ => {
            let val = token.parse().expect("u64 payload");
            (DagOp::Const { val, size }, SymExpr::Const { val, size })
        }
    };
    (dag.insert(node, sort, true).expect("leaf"), expr)
}

fn operation(
    op: &str,
    left: &(DagNodeId, SymExpr),
    right: &(DagNodeId, SymExpr),
) -> (DagOp, SymExpr) {
    let (a, x) = left;
    let (b, y) = right;
    // Avoid folding constructors. Test both the raw recipe and the
    // materialized public result so another analysis cannot hide a miss.
    macro_rules! pair {
        ($variant:ident) => {
            (
                DagOp::$variant(*a, *b),
                SymExpr::$variant(Box::new(x.clone()), Box::new(y.clone())),
            )
        };
    }
    match op {
        "add" | "budget_add" => pair!(Add),
        "sub" => pair!(Sub),
        "xor" => pair!(Xor),
        "mul" => pair!(Mul),
        "and" => pair!(And),
        "or" => pair!(Or),
        "shl" => pair!(Shl),
        "lshr" => pair!(Lshr),
        "ashr" => pair!(Ashr),
        "eq" => pair!(Eq),
        "neq" => pair!(Neq),
        "ult" => pair!(Ult),
        "ule" => pair!(Ule),
        "slt" => pair!(Slt),
        "sle" => pair!(Sle),
        "sgt" => pair!(Sgt),
        _ => panic!("unknown operation {op}"),
    }
}

fn check_budget_fallback(raw: &SymExpr) {
    use crate::aig::{clone_sym_expr_iterative, AigManager, LoweringBudget, LoweringBudgetKind};

    let mut manager = AigManager::new();
    manager.set_lowering_budget(LoweringBudget {
        max_unique_nodes: 0,
        ..LoweringBudget::default()
    });
    assert!(matches!(
        manager.intern_simplified_root(raw),
        Err(LoweringBudgetKind::UniqueNodes { limit: 0 })
    ));
    assert_eq!(clone_sym_expr_iterative(raw), *raw);
}

type Leaf = (DagNodeId, SymExpr);

fn operands(
    dag: &mut ExprDag,
    (left, wa): (&str, &str),
    (right, wb): (&str, &str),
) -> (Leaf, Leaf) {
    let lhs = leaf(dag, left, wa.parse().expect("left width"));
    let rhs = if left == right && wa == wb {
        lhs.clone()
    } else {
        leaf(dag, right, wb.parse().expect("right width"))
    };
    (lhs, rhs)
}

fn observe(line: &str) -> String {
    let fields: Vec<_> = line.split_ascii_whitespace().collect();
    let [id, op, wa, wb, left, right] = fields.as_slice() else {
        panic!("malformed conformance vector");
    };
    if let Some(name) = op.strip_prefix("circuit.") {
        let (width, value) =
            circuits::observe(name, [wa, wb, left, right].map(|s| s.parse().unwrap()));
        return format!("{id} {op} observation {width} {value}");
    }
    let mut dag = ExprDag::new();
    let (lhs, rhs) = operands(&mut dag, (left, wa), (right, wb));
    let (node, raw) = operation(op, &lhs, &rhs);
    if *op == "budget_add" {
        check_budget_fallback(&raw);
        return format!("{id} pass.intern_failure original {wa} 0");
    }
    let (a, x) = lhs;
    let (b, y) = rhs;
    let Some(hit) = rewrite_dag_op_existing(&dag, &node) else {
        return format!("{id} - miss 0 0");
    };
    let out = simplify_expr(&raw);
    match hit {
        Rewrite::Const { val, size } => {
            assert_eq!(out, SymExpr::Const { val, size }, "case {id}");
            let rule = if matches!(x, SymExpr::Const { .. }) {
                "fold"
            } else {
                assert_eq!(a, b, "unexpected constant recipe at {id}");
                "self"
            };
            format!("{id} {op}.{rule} const {size} {val}")
        }
        Rewrite::Existing(i) if i == a => {
            assert_eq!(out, x, "case {id}");
            format!("{id} {op}.zero_right {left} {wa} 0")
        }
        Rewrite::Existing(i) if i == b => {
            assert_eq!(out, y, "case {id}");
            format!("{id} {op}.zero_left {right} {wb} 0")
        }
        other => panic!("unexpected recipe at {id}: {other:?}"),
    }
}

#[test]
fn masked_identity_and_guard_misses() {
    assert_eq!(observe("1 add 8 8 x 256"), "1 add.zero_right x 8 0");
    assert_eq!(observe("2 add 8 8 x 257"), "2 - miss 0 0");
    assert_eq!(observe("3 add 8 16 x 0"), "3 - miss 0 0");
    assert_eq!(observe("4 xor 8 8 x x"), "4 xor.self const 8 0");
    assert_eq!(observe("5 xor 8 8 x y"), "5 - miss 0 0");
    assert_eq!(observe("6 sub 1 1 0 1"), "6 sub.fold const 1 1");
    assert_eq!(
        observe("7 budget_add 8 8 x 0"),
        "7 pass.intern_failure original 8 0"
    );
}

#[test]
#[ignore = "requires the vector stream from formal/conformance/run.py"]
fn export_vectors() -> std::io::Result<()> {
    use std::fs::File;
    use std::io::{BufReader, BufWriter};

    let dir = std::path::PathBuf::from(std::env::var_os("FISSION_FVI_DIR").expect("vector dir"));
    let input = BufReader::new(File::open(dir.join("input.txt"))?);
    let mut out = BufWriter::new(File::create_new(dir.join("rust.txt"))?);
    let mut count = 0;
    for line in input.lines() {
        writeln!(out, "{}", observe(&line?))?;
        count += 1;
    }
    assert!(count > 0, "empty vector stream");
    out.flush()
}
