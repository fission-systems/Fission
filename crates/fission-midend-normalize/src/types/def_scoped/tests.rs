use super::*;
use std::rc::Rc;

fn int(bits: u32, signed: bool) -> NirType {
    NirType::Int { bits, signed }
}

fn ptr(inner: NirType) -> NirType {
    NirType::Ptr(Box::new(inner))
}

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_owned())
}

fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(name.to_owned()),
        rhs,
    }
}

/// A value of type `ty` that carries no constant: a load through `src`.
fn typed(ty: NirType) -> PreHirExpr {
    PreHirExpr::Load {
        ptr: Box::new(var("mem")),
        ty,
    }
}

fn cond(name: &str) -> PreHirExpr {
    var(name)
}

fn not(expr: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Unary {
        op: PreHirUnaryOp::Not,
        expr: Box::new(expr),
        ty: NirType::Bool,
    }
}

fn if_(c: PreHirExpr, then_body: Vec<PreHirStmt>, else_body: Vec<PreHirStmt>) -> PreHirStmt {
    PreHirStmt::If {
        origin: Default::default(),
        cond: c,
        then_body: Rc::new(then_body),
        else_body: Rc::new(else_body),
    }
}

fn while_(c: PreHirExpr, body: Vec<PreHirStmt>) -> PreHirStmt {
    PreHirStmt::While {
        origin: Default::default(),
        cond: c,
        body: Rc::new(body),
    }
}

fn func(body: Vec<PreHirStmt>) -> PreHirFunction {
    PreHirFunction {
        name: "f".to_owned(),
        body,
        is_64bit: true,
        ..Default::default()
    }
}

fn solve_with(body: Vec<PreHirStmt>, fixed: &HashMap<String, NirType>) -> DefScopedTypes {
    let function = func(body);
    solve_def_scoped_types_with_budget(
        &function.body,
        function.is_64bit,
        fixed,
        STATEMENT_VISIT_BUDGET,
    )
}

fn solve(body: Vec<PreHirStmt>) -> DefScopedTypes {
    solve_with(body, &HashMap::default())
}

fn lattice_samples() -> Vec<TypeLattice> {
    use TypeLattice::*;
    vec![
        Bottom,
        Zero(int(64, false)),
        Zero(int(64, true)),
        Zero(int(32, false)),
        Zero(int(8, false)),
        SignMixed(64),
        SignMixed(32),
        Exact(int(64, false)),
        Exact(int(64, true)),
        Exact(int(32, true)),
        Exact(NirType::Bool),
        Exact(NirType::Float { bits: 64 }),
        Exact(ptr(NirType::Unknown)),
        Exact(ptr(int(8, true))),
        Exact(ptr(int(32, true))),
        PointerMixed,
        Conflict,
    ]
}

/// The solver's result is independent of statement order only if the join
/// is a semilattice operation.
#[test]
fn join_is_commutative_associative_and_idempotent() {
    let samples = lattice_samples();
    for a in &samples {
        assert_eq!(join(a, a, 64), *a, "idempotent: {a:?}");
        for b in &samples {
            assert_eq!(join(a, b, 64), join(b, a, 64), "commutative: {a:?} {b:?}");
            for c in &samples {
                assert_eq!(
                    join(&join(a, b, 64), c, 64),
                    join(a, &join(b, c, 64), 64),
                    "associative: {a:?} {b:?} {c:?}"
                );
            }
        }
    }
}

/// Every chain the join can climb fits the declared height, which bounds the
/// worklist.
#[test]
fn join_chains_fit_the_lattice_height() {
    let samples = lattice_samples();
    let leq = |a: &TypeLattice, b: &TypeLattice| join(a, b, 64) == *b;
    // Longest strictly increasing chain, by DP over the finite sample set.
    let mut longest = vec![0usize; samples.len()];
    for _ in 0..samples.len() {
        for (i, a) in samples.iter().enumerate() {
            for (j, b) in samples.iter().enumerate() {
                if a != b && leq(a, b) {
                    longest[j] = longest[j].max(longest[i] + 1);
                }
            }
        }
    }
    let height = longest.into_iter().max().unwrap_or(0);
    assert!(height <= LATTICE_HEIGHT, "height {height}");
}

/// The issue's witness: an unknown binding assigned differently typed values
/// in the two arms of an `if`. Swapping the arms and negating the condition
/// leaves the set of reaching values unchanged, so the evidence must be too.
#[test]
fn equivalent_branch_arms_give_the_same_evidence() {
    let then_first = solve(vec![if_(
        cond("c"),
        vec![assign("x", typed(int(32, true)))],
        vec![assign("x", typed(int(32, false)))],
    )]);
    let else_first = solve(vec![if_(
        not(cond("c")),
        vec![assign("x", typed(int(32, false)))],
        vec![assign("x", typed(int(32, true)))],
    )]);
    assert_eq!(then_first.binding("x"), else_first.binding("x"));
    assert_eq!(
        then_first.binding("x"),
        &TypeLattice::SignMixed(32),
        "definitions of both signednesses leave the signedness to uses"
    );
    assert_eq!(then_first.binding("x").resolved_type(), None);
}

#[test]
fn pointer_and_integer_definitions_conflict_explicitly() {
    let result = solve(vec![if_(
        cond("c"),
        vec![assign("x", typed(ptr(int(8, true))))],
        vec![assign("x", typed(int(64, false)))],
    )]);
    assert_eq!(result.binding("x"), &TypeLattice::Conflict);
    assert_eq!(result.conflict("x"), Some(TypeConflict::PointerInteger));
    assert_eq!(result.binding("x").resolved_type(), None);
}

#[test]
fn null_constant_joins_a_pointer() {
    let result = solve(vec![
        assign("p", PreHirExpr::Const(0, int(64, false))),
        if_(
            cond("c"),
            vec![assign("p", typed(ptr(int(8, true))))],
            vec![],
        ),
    ]);
    assert_eq!(result.binding("p"), &TypeLattice::Exact(ptr(int(8, true))));
}

/// Zero is a value of every scalar type: a zero of another width does not
/// conflict with a pointer, a wider integer or a bool.
#[test]
fn zero_takes_the_type_of_any_other_definition() {
    let pointer = solve(vec![
        assign("p", PreHirExpr::Const(0, int(32, false))),
        assign("p", typed(ptr(int(8, true)))),
    ]);
    assert_eq!(pointer.binding("p"), &TypeLattice::Exact(ptr(int(8, true))));
    // `for (i = 0; ...; i++)` with a 32-bit zero and a 64-bit increment.
    let counter = solve(vec![
        assign("i", PreHirExpr::Const(0, int(32, true))),
        while_(
            cond("c"),
            vec![assign(
                "i",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(var("i")),
                    rhs: Box::new(PreHirExpr::Const(1, int(64, true))),
                    ty: int(64, true),
                },
            )],
        ),
    ]);
    assert_eq!(counter.binding("i"), &TypeLattice::Exact(int(64, true)));
    let flag = solve(vec![
        assign("b", PreHirExpr::Const(0, int(8, false))),
        if_(cond("c"), vec![assign("b", typed(NirType::Bool))], vec![]),
    ]);
    assert_eq!(flag.binding("b"), &TypeLattice::Exact(NirType::Bool));
}

/// Integers of one width that disagree only on signedness are reported as
/// such and not resolved here; a width difference is a conflict.
#[test]
fn mixed_signedness_is_left_to_uses() {
    let mixed = solve(vec![
        assign("x", typed(int(32, true))),
        assign("x", typed(int(32, false))),
    ]);
    assert_eq!(mixed.binding("x"), &TypeLattice::SignMixed(32));
    assert_eq!(mixed.conflict("x"), None);
    let wider = solve(vec![
        assign("x", typed(int(32, true))),
        assign("x", typed(int(32, false))),
        assign("x", typed(int(64, false))),
    ]);
    assert_eq!(wider.conflict("x"), Some(TypeConflict::Width));
}

/// `x = y` reads the definition of `y` that reaches the copy, not a later
/// redefinition of the carrier.
#[test]
fn copy_reads_the_definition_reaching_it() {
    let result = solve(vec![
        assign("y", typed(ptr(int(8, true)))),
        assign("x", var("y")),
        assign("y", typed(int(64, false))),
    ]);
    assert_eq!(result.binding("x"), &TypeLattice::Exact(ptr(int(8, true))));
    assert_eq!(result.binding("y"), &TypeLattice::Conflict);
    assert_eq!(result.conflict("y"), Some(TypeConflict::PointerInteger));
}

/// A loop-carried copy sees the definition from the previous iteration.
#[test]
fn loop_carried_copy_joins_entry_and_back_edge_values() {
    let result = solve(vec![
        assign("a", PreHirExpr::Const(0, int(64, false))),
        while_(
            cond("c"),
            vec![
                assign("b", var("a")),
                assign("a", typed(ptr(int(32, true)))),
            ],
        ),
    ]);
    assert_eq!(result.binding("b"), &TypeLattice::Exact(ptr(int(32, true))));
}

/// Without the back edge the same copy only sees the entry value.
#[test]
fn straight_line_copy_does_not_see_a_later_definition() {
    let result = solve(vec![
        assign("a", PreHirExpr::Const(0, int(64, false))),
        assign("b", var("a")),
        assign("a", typed(ptr(int(32, true)))),
    ]);
    assert_eq!(result.binding("b"), &TypeLattice::Zero(int(64, false)));
}

/// A definition on a path that returns does not reach a later copy.
#[test]
fn definition_on_a_returning_path_does_not_reach_the_copy() {
    let result = solve(vec![
        assign("y", typed(ptr(int(8, true)))),
        if_(
            cond("c"),
            vec![
                assign("y", typed(int(64, false))),
                PreHirStmt::Return(Some(var("y")), Default::default()),
            ],
            vec![],
        ),
        assign("x", var("y")),
    ]);
    assert_eq!(result.binding("x"), &TypeLattice::Exact(ptr(int(8, true))));
}

/// `break` carries its state to the loop exit, not to the head.
#[test]
fn break_state_reaches_the_loop_exit() {
    let result = solve(vec![
        assign("y", typed(ptr(int(8, true)))),
        while_(
            cond("c"),
            vec![if_(
                cond("d"),
                vec![assign("y", typed(int(64, false))), PreHirStmt::Break],
                vec![],
            )],
        ),
        assign("x", var("y")),
    ]);
    assert_eq!(result.binding("x"), &TypeLattice::Conflict);
    assert_eq!(result.conflict("x"), Some(TypeConflict::PointerInteger));
}

/// A label has unknown predecessors: every definition may reach it.
#[test]
fn label_is_reached_by_every_definition() {
    let result = solve(vec![
        assign("y", typed(ptr(int(8, true)))),
        PreHirStmt::Label("L".to_owned()),
        assign("x", var("y")),
        assign("y", typed(int(64, false))),
        PreHirStmt::Goto("L".to_owned()),
    ]);
    assert_eq!(result.binding("x"), &TypeLattice::Conflict);
    assert_eq!(result.conflict("x"), Some(TypeConflict::PointerInteger));
    let straight = solve(vec![
        assign("y", typed(ptr(int(8, true)))),
        assign("x", var("y")),
        assign("y", typed(int(64, false))),
    ]);
    assert_eq!(
        straight.binding("x"),
        &TypeLattice::Exact(ptr(int(8, true)))
    );
}

/// A copy from a binding whose type is already decided reads that type.
#[test]
fn copy_from_a_fixed_binding_reads_its_declared_type() {
    let mut fixed = HashMap::default();
    fixed.insert("arg".to_owned(), ptr(int(8, true)));
    let result = solve_with(
        vec![
            assign("arg", typed(int(64, false))),
            assign("x", var("arg")),
        ],
        &fixed,
    );
    assert_eq!(result.binding("x"), &TypeLattice::Exact(ptr(int(8, true))));
}

/// `a = b; b = a` has no typed source: both stay without evidence, and the
/// solver terminates.
#[test]
fn copy_cycle_without_a_seed_stays_bottom() {
    let result = solve(vec![while_(
        cond("c"),
        vec![assign("a", var("b")), assign("b", var("a"))],
    )]);
    assert_eq!(result.binding("a"), &TypeLattice::Bottom);
    assert_eq!(result.binding("b"), &TypeLattice::Bottom);
    assert!(!result.exhausted);
}

/// A seeded copy cycle converges to the seed.
#[test]
fn seeded_copy_cycle_converges() {
    let result = solve(vec![
        assign("a", typed(int(32, true))),
        while_(
            cond("c"),
            vec![assign("b", var("a")), assign("a", var("b"))],
        ),
    ]);
    assert_eq!(result.binding("a"), &TypeLattice::Exact(int(32, true)));
    assert_eq!(result.binding("b"), &TypeLattice::Exact(int(32, true)));
}

/// Scalar arithmetic on a pointer value does not make the result a pointer
/// (#1492): the definition's own operation type is the evidence.
#[test]
fn shift_of_a_pointer_is_not_a_pointer() {
    let result = solve(vec![
        assign("p", typed(ptr(int(8, true)))),
        assign(
            "x",
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Shr,
                lhs: Box::new(var("p")),
                rhs: Box::new(PreHirExpr::Const(3, int(64, false))),
                ty: int(64, false),
            },
        ),
    ]);
    assert_eq!(result.binding("x"), &TypeLattice::Exact(int(64, false)));
}

/// Statement order inside a switch, and the order of its cases, do not
/// change the joined evidence.
#[test]
fn switch_case_order_does_not_change_evidence() {
    let case = |ty: NirType| PreHirSwitchCase {
        values: vec![0],
        body: Rc::new(vec![assign("x", typed(ty)), PreHirStmt::Break]),
    };
    let a = solve(vec![PreHirStmt::Switch {
        origin: Default::default(),
        expr: var("s"),
        cases: vec![case(int(16, false)), case(int(16, true))],
        default: Rc::new(vec![]),
    }]);
    let b = solve(vec![PreHirStmt::Switch {
        origin: Default::default(),
        expr: var("s"),
        cases: vec![case(int(16, true)), case(int(16, false))],
        default: Rc::new(vec![]),
    }]);
    assert_eq!(a.binding("x"), b.binding("x"));
    assert_eq!(a.binding("x"), &TypeLattice::SignMixed(16));
}

/// `continue` inside a `switch` belongs to the enclosing loop: its state
/// reaches the loop head, and from there the copy at the top of the body.
#[test]
fn continue_inside_switch_reaches_the_loop_head() {
    let result = solve(vec![
        assign("y", typed(int(64, true))),
        while_(
            cond("c"),
            vec![
                assign("x", var("y")),
                PreHirStmt::Switch {
                    origin: Default::default(),
                    expr: var("s"),
                    cases: vec![PreHirSwitchCase {
                        values: vec![1],
                        body: Rc::new(vec![
                            assign("y", typed(ptr(int(8, true)))),
                            PreHirStmt::Continue,
                        ]),
                    }],
                    default: Rc::new(vec![PreHirStmt::Return(None, Default::default())]),
                },
            ],
        ),
    ]);
    assert_eq!(result.binding("x"), &TypeLattice::Conflict);
    assert_eq!(result.conflict("x"), Some(TypeConflict::PointerInteger));
}

/// The walk is bounded; past the bound nothing is published.
#[test]
fn exhausted_walk_publishes_nothing() {
    let body = vec![
        assign("y", typed(int(64, true))),
        while_(cond("c"), vec![assign("x", var("y"))]),
    ];
    let result = solve_def_scoped_types_with_budget(&body, true, &HashMap::default(), 2);
    assert!(result.exhausted);
    assert_eq!(result.binding("x"), &TypeLattice::Bottom);
}

/// Same input, same output, independent of hash seeds or map order.
#[test]
fn result_is_deterministic() {
    let body = vec![
        assign("a", typed(int(32, true))),
        while_(
            cond("c"),
            vec![
                assign("b", var("a")),
                if_(cond("d"), vec![assign("a", var("b"))], vec![]),
            ],
        ),
    ];
    let first: Vec<_> = solve(body.clone())
        .bindings()
        .map(|(n, v)| (n.clone(), v.clone()))
        .collect();
    for _ in 0..8 {
        let again: Vec<_> = solve(body.clone())
            .bindings()
            .map(|(n, v)| (n.clone(), v.clone()))
            .collect();
        assert_eq!(first, again);
    }
}

/// The reported conflict kind depends on the set of definitions, not on the
/// order the join met them in.
#[test]
fn conflict_kind_is_independent_of_definition_order() {
    let defs = [
        typed(int(64, false)),
        typed(int(32, false)),
        typed(NirType::Float { bits: 32 }),
    ];
    let mut kinds = BTreeSet::new();
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let body = order
            .iter()
            .map(|i| if_(cond("c"), vec![assign("x", defs[*i].clone())], vec![]))
            .collect();
        let result = solve(body);
        assert_eq!(result.binding("x"), &TypeLattice::Conflict);
        kinds.insert(result.conflict("x"));
    }
    assert_eq!(kinds, BTreeSet::from([Some(TypeConflict::Class)]));
}

/// Integer definitions of different widths are a width conflict.
#[test]
fn integer_widths_conflict_as_width() {
    let result = solve(vec![
        assign("x", typed(int(32, true))),
        assign("x", typed(int(64, true))),
    ]);
    assert_eq!(result.conflict("x"), Some(TypeConflict::Width));
}

/// A copy that merges conflicting reaching values is classified by them.
#[test]
fn copy_merging_conflicting_values_names_their_conflict() {
    let result = solve(vec![
        if_(
            cond("c"),
            vec![assign("y", typed(ptr(int(8, true))))],
            vec![assign("y", typed(int(64, false)))],
        ),
        assign("x", var("y")),
        assign("z", var("x")),
    ]);
    assert_eq!(result.binding("x"), &TypeLattice::Conflict);
    assert_eq!(result.conflict("y"), Some(TypeConflict::PointerInteger));
    assert_eq!(result.conflict("x"), Some(TypeConflict::PointerInteger));
    // `z` copies a value that is itself a conflict: reported as inherited.
    assert_eq!(result.conflict("z"), Some(TypeConflict::Inherited));
}

/// `cursor = cursor + k` keeps the carrier's type: an integer induction
/// displacement stepped by a constant is not a pointer.
#[test]
fn pointer_offset_keeps_its_base_type() {
    let step = |name: &str| PreHirExpr::PtrOffset {
        base: Box::new(var(name)),
        offset: -4,
    };
    let result = solve(vec![
        assign("i", typed(int(64, false))),
        while_(cond("c"), vec![assign("i", step("i"))]),
        assign("p", typed(ptr(int(32, true)))),
        assign("q", step("p")),
    ]);
    assert_eq!(result.binding("i"), &TypeLattice::Exact(int(64, false)));
    assert_eq!(result.binding("q"), &TypeLattice::Exact(ptr(int(32, true))));
}

fn ret(expr: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Return(Some(expr), Default::default())
}

/// A `return x` reads the definitions of `x` that reach it, not every
/// definition of `x` and not the first one.
#[test]
fn return_site_reads_only_reaching_definitions() {
    let result = solve(vec![
        assign("x", typed(ptr(int(32, true)))),
        assign("x", typed(int(64, false))),
        ret(var("x")),
    ]);
    assert_eq!(result.return_sites(), &[TypeLattice::Exact(int(64, false))]);
}

#[test]
fn return_site_arm_permutation_is_order_independent() {
    let then_first = solve(vec![
        if_(
            cond("c"),
            vec![assign("x", typed(ptr(int(8, true))))],
            vec![assign("x", typed(int(64, false)))],
        ),
        ret(var("x")),
    ]);
    let else_first = solve(vec![
        if_(
            not(cond("c")),
            vec![assign("x", typed(int(64, false)))],
            vec![assign("x", typed(ptr(int(8, true))))],
        ),
        ret(var("x")),
    ]);
    assert_eq!(then_first.return_sites(), else_first.return_sites());
    assert_eq!(then_first.return_sites(), &[TypeLattice::Conflict]);
}

/// A definition later in a loop body reaches a return earlier in the body on
/// the next iteration.
#[test]
fn return_site_in_loop_sees_loop_carried_definition() {
    let result = solve(vec![
        assign("x", typed(int(32, true))),
        while_(
            cond("c"),
            vec![
                if_(cond("d"), vec![ret(var("x"))], vec![]),
                assign("x", typed(ptr(int(8, false)))),
            ],
        ),
    ]);
    assert_eq!(result.return_sites(), &[TypeLattice::Conflict]);
}

#[test]
fn return_site_after_label_sees_every_definition() {
    let result = solve(vec![
        assign("x", typed(int(32, true))),
        PreHirStmt::Goto("L".to_owned()),
        assign("x", typed(ptr(int(8, true)))),
        PreHirStmt::Label("L".to_owned()),
        ret(var("x")),
    ]);
    assert_eq!(result.return_sites(), &[TypeLattice::Conflict]);
}

/// A returned variable whose type is decided reads that type.
#[test]
fn return_site_reads_fixed_type() {
    let mut fixed = HashMap::default();
    fixed.insert("x".to_owned(), int(32, true));
    let result = solve_with(
        vec![assign("x", typed(ptr(int(8, true)))), ret(var("x"))],
        &fixed,
    );
    assert_eq!(result.return_sites(), &[TypeLattice::Exact(int(32, true))]);
}

/// Return sites are not bindings: they change no binding's evidence.
#[test]
fn return_sites_do_not_change_binding_evidence() {
    let body = |returned: PreHirExpr| {
        vec![
            assign("y", typed(ptr(int(8, true)))),
            if_(
                cond("c"),
                vec![assign("x", var("y")), ret(returned.clone())],
                vec![assign("x", typed(int(64, false)))],
            ),
            ret(returned),
        ]
    };
    let with_var = solve(body(var("x")));
    let with_typed = solve(body(typed(int(32, true))));
    let a: Vec<_> = with_var.bindings().collect();
    let b: Vec<_> = with_typed.bindings().collect();
    assert_eq!(a, b);
    assert_eq!(with_var.return_sites().len(), 2);
    assert!(with_typed.return_sites().is_empty());
}

#[test]
fn exhausted_publishes_no_return_sites() {
    let body = vec![
        assign("x", typed(int(64, false))),
        assign("y", var("x")),
        ret(var("x")),
    ];
    let result = solve_def_scoped_types_with_budget(&body, true, &HashMap::default(), 1);
    assert!(result.exhausted);
    assert!(result.return_sites().is_empty());
}

/// `for_each_copy_return` visits exactly the returns `return_sites` indexes,
/// in the same order.
#[test]
fn copy_returns_line_up_with_return_sites() {
    let body = vec![
        assign("x", typed(int(64, false))),
        if_(
            cond("c"),
            vec![ret(typed(int(32, true)))],
            vec![ret(var("x"))],
        ),
        ret(var("x")),
    ];
    let result = solve(body.clone());
    let mut visited = 0;
    for_each_copy_return(&body, &mut |stmt| {
        assert!(matches!(
            stmt,
            PreHirStmt::Return(Some(PreHirExpr::Var(_)), _)
        ));
        visited += 1;
    });
    assert_eq!(visited, result.return_sites().len());
    assert_eq!(visited, 2);
}
