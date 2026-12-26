//! The parameter roles the promotion collects are the ones the demotion uses
//! when nothing they read has moved in between, and only then; the address
//! contributors kept for a function's pointer parameters are the ones of the
//! parameters asked about. Beside that, the rules of the classification its
//! shortcuts must not move: what makes a parameter scalar, and which bindings
//! keep a scalar role.

use super::*;
use std::rc::Rc;

/// xorshift64*: one fixed sequence per seed, so a failure names its seed.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn pick<T: Clone>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())].clone()
    }
}

fn uint(bits: u32) -> NirType {
    NirType::Int {
        bits,
        signed: false,
    }
}

fn ptr(pointee: NirType) -> NirType {
    NirType::Ptr(Box::new(pointee))
}

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_owned())
}

fn binary(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr, ty: NirType) -> PreHirExpr {
    PreHirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty,
    }
}

fn cast(ty: NirType, expr: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Cast {
        ty,
        expr: Box::new(expr),
    }
}

fn load(address: PreHirExpr, ty: NirType) -> PreHirExpr {
    PreHirExpr::Load {
        ptr: Box::new(address),
        ty,
    }
}

fn assign(lhs: &str, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        lhs: PreHirLValue::Var(lhs.to_owned()),
        rhs,
        origin: Default::default(),
    }
}

fn binding(name: &str, ty: NirType, origin: NirBindingOrigin) -> PreHirBinding {
    PreHirBinding {
        name: name.to_owned(),
        ty,
        surface_type_name: None,
        origin: Some(origin),
        initializer: None,
    }
}

const PARAMS: [&str; 3] = ["p0", "p1", "p2"];
const LOCALS: [&str; 4] = ["l0", "l1", "l2", "l3"];

fn any_name(rng: &mut Rng) -> &'static str {
    if rng.below(2) == 0 {
        rng.pick(&PARAMS)
    } else {
        rng.pick(&LOCALS)
    }
}

/// A value: mostly a binding, sometimes one behind an integer cast, sometimes
/// a constant.
fn operand(rng: &mut Rng) -> PreHirExpr {
    match rng.below(8) {
        0 => PreHirExpr::Const(8 << rng.below(3), uint(64)),
        1 => cast(uint(64), var(any_name(rng))),
        _ => var(any_name(rng)),
    }
}

fn sum(rng: &mut Rng) -> PreHirExpr {
    binary(PreHirBinaryOp::Add, operand(rng), operand(rng), uint(64))
}

/// An address: a binding, a sum, or either behind a pointer cast.
fn address(rng: &mut Rng) -> PreHirExpr {
    match rng.below(4) {
        0 => var(any_name(rng)),
        1 => sum(rng),
        2 => cast(ptr(uint(8)), sum(rng)),
        _ => cast(ptr(uint(32)), var(any_name(rng))),
    }
}

fn statement(rng: &mut Rng, depth: usize) -> PreHirStmt {
    let target = rng.pick(&LOCALS);
    match rng.below(if depth == 0 { 12 } else { 10 }) {
        0 => assign(target, var(any_name(rng))),
        1 => assign(target, cast(ptr(uint(8)), var(any_name(rng)))),
        2 => assign(target, sum(rng)),
        3 | 4 => assign(target, load(address(rng), uint(32))),
        5 => PreHirStmt::Assign {
            lhs: PreHirLValue::Deref {
                ptr: Box::new(address(rng)),
                ty: uint(8),
            },
            rhs: operand(rng),
            origin: Default::default(),
        },
        6 => {
            let op = rng.pick(&[
                PreHirBinaryOp::Shl,
                PreHirBinaryOp::Shr,
                PreHirBinaryOp::Div,
            ]);
            assign(target, binary(op, operand(rng), operand(rng), uint(64)))
        }
        7 => assign(
            target,
            PreHirExpr::PtrOffset {
                base: Box::new(var(any_name(rng))),
                offset: 4,
            },
        ),
        8 => PreHirStmt::Return(Some(sum(rng)), Default::default()),
        9 => PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: "callee".to_owned(),
                args: vec![operand(rng), load(address(rng), uint(8))],
                ty: NirType::Unknown,
            },
            Default::default(),
        ),
        10 => PreHirStmt::If {
            cond: binary(
                rng.pick(&[PreHirBinaryOp::Lt, PreHirBinaryOp::SGe]),
                operand(rng),
                operand(rng),
                NirType::Bool,
            ),
            then_body: Rc::new(vec![statement(rng, depth + 1)]),
            else_body: Rc::new(if rng.below(2) == 0 {
                vec![statement(rng, depth + 1)]
            } else {
                Vec::new()
            }),
            origin: Default::default(),
        },
        _ => PreHirStmt::While {
            cond: binary(
                PreHirBinaryOp::Ne,
                operand(rng),
                operand(rng),
                NirType::Bool,
            ),
            body: Rc::new(vec![statement(rng, depth + 1), statement(rng, depth + 1)]),
            origin: Default::default(),
        },
    }
}

/// A function over three parameters and four locals of mixed types whose
/// body dereferences, adds, shifts, compares and copies them.
fn generated_function(seed: u64) -> PreHirFunction {
    let mut rng = Rng::new(seed);
    let param_types = [
        NirType::Unknown,
        uint(64),
        uint(64),
        uint(32),
        ptr(uint(8)),
        ptr(uint(32)),
    ];
    let local_types = [NirType::Unknown, uint(64), uint(32), ptr(uint(8))];
    let params = PARAMS
        .iter()
        .enumerate()
        .map(|(index, name)| {
            let mut param = binding(
                name,
                rng.pick(&param_types),
                NirBindingOrigin::ParamIndex(index),
            );
            if rng.below(10) == 0 {
                param.surface_type_name = Some("T".to_owned());
            }
            param
        })
        .collect();
    let locals = LOCALS
        .iter()
        .map(|name| binding(name, rng.pick(&local_types), NirBindingOrigin::Temp))
        .collect();
    let body = (0..4 + rng.below(6))
        .map(|_| statement(&mut rng, 0))
        .collect();
    PreHirFunction {
        name: format!("generated_{seed}"),
        params,
        locals,
        body,
        is_64bit: rng.below(8) != 0,
        ..Default::default()
    }
}

fn fresh_demotions(run: impl FnOnce()) -> usize {
    let before = FRESH_DEMOTIONS.get();
    run();
    FRESH_DEMOTIONS.get() - before
}

#[test]
fn the_demotion_uses_the_promotions_roles_only_while_they_hold() {
    let mut classified = 0usize;
    let mut reused = 0usize;
    let mut reuse_demotes = 0usize;
    let mut promotions = 0usize;
    let mut promotion_moves_the_demotion = 0usize;
    let mut stale_facts_move_the_demotion = 0usize;
    for seed in 0..4000u64 {
        let func = generated_function(seed);
        let (defs, dependencies) = definition_facts(&func);

        // What the two halves do one after the other, the demotion from
        // facts of its own.
        let mut after_promotion = func.clone();
        let promotion = promote_address_params(&mut after_promotion, &defs, &dependencies);
        let mut expected = after_promotion.clone();
        let expected_change = match &promotion {
            None => false,
            Some((_, promoted)) => *promoted | demote_pointer_offset_params(&mut expected),
        };
        for facts in [BodyFacts::Current, BodyFacts::MayBeStale] {
            let mut subject = func.clone();
            let mut changed = false;
            let collected_afresh = fresh_demotions(|| {
                changed = apply_address_contributor_param_pointer_types(
                    &mut subject,
                    &defs,
                    &dependencies,
                    facts,
                );
            });
            assert_eq!(
                (changed, &subject),
                (expected_change, &expected),
                "seed {seed} {facts:?}"
            );
            // The roles are collected a second time exactly when something
            // they read may have moved.
            let moved = match &promotion {
                None => false,
                Some((_, promoted)) => *promoted || facts == BodyFacts::MayBeStale,
            };
            assert_eq!(
                collected_afresh,
                usize::from(moved),
                "seed {seed} {facts:?}"
            );
        }
        let Some((roles, promoted)) = promotion else {
            continue;
        };
        classified += 1;
        let mut with_the_promotions_roles = after_promotion.clone();
        demote_scalar_params(&mut with_the_promotions_roles, &roles.scalar_params);
        if promoted {
            promotions += 1;
            promotion_moves_the_demotion += usize::from(with_the_promotions_roles != expected);
        } else {
            reused += 1;
            assert_eq!(with_the_promotions_roles, expected, "seed {seed}");
            reuse_demotes += usize::from(expected != after_promotion);
        }

        // Facts of another body are not this body's: the demotion still
        // classifies the function it is given.
        let (stale_defs, stale_dependencies) =
            definition_facts(&generated_function(seed + 1_000_000));
        let mut after_promotion = func.clone();
        let (stale_roles, promoted) =
            promote_address_params(&mut after_promotion, &stale_defs, &stale_dependencies)
                .expect("the function has a parameter to classify");
        let mut expected = after_promotion.clone();
        let demoted = demote_pointer_offset_params(&mut expected);
        let mut subject = func.clone();
        let changed = apply_address_contributor_param_pointer_types(
            &mut subject,
            &stale_defs,
            &stale_dependencies,
            BodyFacts::MayBeStale,
        );
        assert_eq!(
            (changed, &subject),
            (promoted | demoted, &expected),
            "seed {seed}, facts of another body"
        );
        if !promoted {
            let mut with_stale_roles = after_promotion.clone();
            demote_scalar_params(&mut with_stale_roles, &stale_roles.scalar_params);
            stale_facts_move_the_demotion += usize::from(with_stale_roles != expected);
        }
    }
    assert!(
        (2000..4000).contains(&classified)
            && reused > 900
            && reuse_demotes > 300
            && promotions > 1000
            && promotion_moves_the_demotion > 100
            && stale_facts_move_the_demotion > 80,
        "the generated functions no longer exercise the paths: classified {classified}, \
         reused {reused}, reuse_demotes {reuse_demotes}, promotions {promotions}, \
         promotion_moves_the_demotion {promotion_moves_the_demotion}, \
         stale_facts_move_the_demotion {stale_facts_move_the_demotion}"
    );
}

/// `x = z` with `z` declared `= 0` and never written: the pass rewrites the
/// copy to `x = 0`, so the definition of `x` it collected at its start (an
/// alias of `z`) is not the body's any more when the parameters are
/// classified.
fn copy_of_a_zero_alias() -> PreHirFunction {
    let mut zero = binding("z", uint(64), NirBindingOrigin::Temp);
    zero.initializer = Some(PreHirExpr::Const(0, uint(64)));
    PreHirFunction {
        name: "copy_of_a_zero_alias".to_owned(),
        params: vec![binding("p0", uint(64), NirBindingOrigin::ParamIndex(0))],
        locals: vec![
            zero,
            binding("x", uint(64), NirBindingOrigin::Temp),
            binding("v", uint(32), NirBindingOrigin::Temp),
        ],
        body: vec![
            assign("x", var("z")),
            assign(
                "v",
                load(
                    binary(PreHirBinaryOp::Add, var("p0"), var("x"), uint(64)),
                    uint(32),
                ),
            ),
            PreHirStmt::Return(Some(var("v")), Default::default()),
        ],
        return_type: uint(32),
        is_64bit: true,
        ..Default::default()
    }
}

#[test]
fn a_rewritten_zero_alias_leaves_the_pass_with_stale_definition_facts() {
    let mut func = copy_of_a_zero_alias();
    let collected_at_the_start = definition_facts(&func);
    let mut collected_afresh = 0;
    let fresh = fresh_demotions(|| {
        collected_afresh = usize::from(super::apply_type_inference_pass(&mut func));
    });
    assert_eq!(collected_afresh, 1, "the pass rewrote the copy");
    assert_eq!(
        func.body[0],
        assign("x", PreHirExpr::Const(0, uint(64))),
        "the copy of the zero alias is the constant"
    );
    assert_ne!(
        definition_facts(&func),
        collected_at_the_start,
        "the rewrite moved the definition facts"
    );
    assert_eq!(
        fresh, 1,
        "facts collected before the rewrite are not used for the demotion"
    );
}

#[test]
fn a_pass_that_rewrites_nothing_classifies_the_parameters_once() {
    let mut func = copy_of_a_zero_alias();
    func.locals[0].initializer = None;
    let collected_at_the_start = definition_facts(&func);
    let body = func.body.clone();
    let fresh = fresh_demotions(|| {
        super::apply_type_inference_pass(&mut func);
    });
    assert_eq!(func.body, body);
    assert_eq!(definition_facts(&func), collected_at_the_start);
    // `p0` is the address base of the load: it is promoted, which is a type
    // the demotion has to read again. The second pass promotes nothing.
    assert!(matches!(func.params[0].ty, NirType::Ptr(_)));
    assert_eq!(fresh, 1);
    let fresh = fresh_demotions(|| {
        super::apply_type_inference_pass(&mut func);
    });
    assert_eq!(fresh, 0, "nothing the roles read moved in the second pass");
}

/// `return (ulong)v` in a function declared to return 32 bits, after
/// `v = *p0` through a parameter that is a pointer already.
fn widened_return_of_a_load() -> PreHirFunction {
    PreHirFunction {
        name: "widened_return_of_a_load".to_owned(),
        params: vec![binding(
            "p0",
            ptr(uint(32)),
            NirBindingOrigin::ParamIndex(0),
        )],
        locals: vec![binding("v", uint(32), NirBindingOrigin::Temp)],
        body: vec![
            assign("v", load(var("p0"), uint(32))),
            PreHirStmt::Return(Some(cast(uint(64), var("v"))), Default::default()),
        ],
        return_type: uint(32),
        is_64bit: true,
        ..Default::default()
    }
}

#[test]
fn a_stripped_return_cast_leaves_the_definition_facts_current() {
    let mut func = widened_return_of_a_load();
    let collected_at_the_start = definition_facts(&func);
    let fresh = fresh_demotions(|| {
        super::apply_type_inference_pass(&mut func);
    });
    // The pass rewrote a statement, and it is one no definition fact reads.
    assert_eq!(
        func.body[1],
        PreHirStmt::Return(Some(var("v")), Default::default()),
        "the pass stripped the cast"
    );
    assert_eq!(func.body[0], widened_return_of_a_load().body[0]);
    assert_eq!(definition_facts(&func), collected_at_the_start);
    assert_eq!(func.params[0].ty, ptr(uint(32)));
    assert_eq!(fresh, 0, "the parameters are classified once");
}

/// `v = *p0` beside `if (4096 < p0) return v`, and when `shifted` also
/// `w = p0 >> 3`.
fn dereferenced_and_compared_parameter(param_ty: NirType, shifted: bool) -> PreHirFunction {
    let mut body = vec![
        assign("v", load(var("p0"), uint(32))),
        PreHirStmt::If {
            cond: binary(
                PreHirBinaryOp::Lt,
                PreHirExpr::Const(4096, uint(64)),
                var("p0"),
                NirType::Bool,
            ),
            then_body: Rc::new(vec![PreHirStmt::Return(Some(var("v")), Default::default())]),
            else_body: Rc::new(Vec::new()),
            origin: Default::default(),
        },
    ];
    if shifted {
        body.push(assign(
            "w",
            binary(
                PreHirBinaryOp::Shr,
                var("p0"),
                PreHirExpr::Const(3, uint(64)),
                uint(64),
            ),
        ));
    }
    body.push(PreHirStmt::Return(Some(var("v")), Default::default()));
    PreHirFunction {
        name: "dereferenced_and_compared_parameter".to_owned(),
        params: vec![binding("p0", param_ty, NirBindingOrigin::ParamIndex(0))],
        locals: vec![
            binding("v", uint(32), NirBindingOrigin::Temp),
            binding("w", uint(64), NirBindingOrigin::Temp),
        ],
        body,
        return_type: uint(32),
        is_64bit: true,
        ..Default::default()
    }
}

fn classified_parameter_type(mut func: PreHirFunction) -> NirType {
    let (defs, dependencies) = definition_facts(&func);
    apply_address_contributor_param_pointer_types(
        &mut func,
        &defs,
        &dependencies,
        BodyFacts::Current,
    );
    func.params[0].ty.clone()
}

#[test]
fn address_evidence_outranks_a_comparison_but_not_a_shift() {
    // Ordered against an integer and dereferenced: a pointer, whether it has
    // to become one or only has to stay one.
    assert_eq!(
        classified_parameter_type(dereferenced_and_compared_parameter(uint(64), false)),
        ptr(uint(32))
    );
    assert_eq!(
        classified_parameter_type(dereferenced_and_compared_parameter(ptr(uint(8)), false)),
        ptr(uint(8))
    );
    // Shifted as well: an integer, whatever it was before.
    assert_eq!(
        classified_parameter_type(dereferenced_and_compared_parameter(uint(64), true)),
        uint(64)
    );
    assert_eq!(
        classified_parameter_type(dereferenced_and_compared_parameter(ptr(uint(8)), true)),
        uint(64)
    );
}

/// `i = -n; i = i - 1; j = i; k = k - 1`, and when `dereferenced` also
/// `v = *i`.
fn negated_counter(dereferenced: bool) -> PreHirFunction {
    let step_down = |name: &str| {
        assign(
            name,
            binary(
                PreHirBinaryOp::Sub,
                var(name),
                PreHirExpr::Const(1, uint(64)),
                uint(64),
            ),
        )
    };
    let mut body = vec![
        assign(
            "i",
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Neg,
                expr: Box::new(var("n")),
                ty: uint(64),
            },
        ),
        step_down("i"),
        assign("j", var("i")),
        step_down("k"),
    ];
    if dereferenced {
        body.push(assign("v", load(var("i"), uint(32))));
    }
    PreHirFunction {
        name: "negated_counter".to_owned(),
        params: vec![binding("n", uint(64), NirBindingOrigin::ParamIndex(0))],
        locals: ["i", "j", "k", "v"]
            .iter()
            .map(|name| binding(name, uint(64), NirBindingOrigin::Temp))
            .collect(),
        body,
        is_64bit: true,
        ..Default::default()
    }
}

#[test]
fn a_negated_counter_stepped_downwards_keeps_a_scalar_role() {
    let evidence = scalar_induction_evidence(&negated_counter(false));
    assert!(evidence.preserves_scalar_role("i"));
    assert!(evidence.preserves_scalar_role("j"), "a copy keeps the role");
    assert!(
        !evidence.preserves_scalar_role("k"),
        "stepped, never negated"
    );
    assert!(!evidence.preserves_scalar_role("n"));

    let evidence = scalar_induction_evidence(&negated_counter(true));
    assert!(
        !evidence.preserves_scalar_role("i"),
        "an address use ends the role"
    );
    assert!(evidence.preserves_scalar_role("j"));

    // Without a negated and stepped binding there is nothing to keep.
    let evidence = scalar_induction_evidence(&widened_return_of_a_load());
    for name in ["p0", "v"] {
        assert!(!evidence.preserves_scalar_role(name), "{name}");
    }
}

/// `i = -n; i = i - 1; i = p0 + 8; q = i; v = *q`: a register that counts
/// down on one path and holds an address inside the pointer parameter on
/// another, dereferenced through a copy.
fn counter_register_holding_an_address() -> PreHirFunction {
    let word = |value: i64| PreHirExpr::Const(value, uint(64));
    PreHirFunction {
        name: "counter_register_holding_an_address".to_owned(),
        params: vec![
            binding("p0", ptr(uint(32)), NirBindingOrigin::ParamIndex(0)),
            binding("n", uint(64), NirBindingOrigin::ParamIndex(1)),
        ],
        locals: ["i", "q", "v"]
            .iter()
            .map(|name| binding(name, uint(64), NirBindingOrigin::Temp))
            .collect(),
        body: vec![
            assign(
                "i",
                PreHirExpr::Unary {
                    op: PreHirUnaryOp::Neg,
                    expr: Box::new(var("n")),
                    ty: uint(64),
                },
            ),
            assign(
                "i",
                binary(PreHirBinaryOp::Sub, var("i"), word(1), uint(64)),
            ),
            assign(
                "i",
                binary(PreHirBinaryOp::Add, var("p0"), word(8), uint(64)),
            ),
            assign("q", var("i")),
            assign("v", load(var("q"), uint(32))),
        ],
        is_64bit: true,
        ..Default::default()
    }
}

#[test]
fn address_provenance_types_the_locals_that_keep_no_scalar_role() {
    let func = counter_register_holding_an_address();
    let dependencies = DefinitionDependencyMap::build(&func.body);
    // The dereferenced copy, the register it copies and the parameter are
    // all on the path the address came by.
    let contributors = dependencies.address_contributors(&func.body, &pointer_param_roots(&func));
    let mut on_the_path: Vec<&str> = contributors.keys().map(String::as_str).collect();
    on_the_path.sort_unstable();
    assert_eq!(on_the_path, ["i", "p0", "q"]);

    let scalar_induction = scalar_induction_evidence(&func);
    assert!(scalar_induction.preserves_scalar_role("i"));
    assert!(!scalar_induction.preserves_scalar_role("q"), "dereferenced");
    // Of the three, the parameter is no local and the counter keeps its role.
    assert_eq!(
        transitive_address_pointer_locals_with_evidence(&func, &dependencies, &scalar_induction),
        HashMap::from_iter([("q".to_owned(), ptr(uint(32)))])
    );
}

fn contributor_walks(run: impl FnOnce()) -> usize {
    let before = CONTRIBUTOR_WALKS.get();
    run();
    CONTRIBUTOR_WALKS.get() - before
}

#[test]
fn kept_address_contributors_are_those_of_the_pointer_parameters_asked_about() {
    let mut walked = 0usize;
    let mut kept = 0usize;
    let mut answers_with_a_local = 0usize;
    let mut answers_that_moved = 0usize;
    for seed in 0..3000u64 {
        let func = generated_function(seed);
        let dependencies = DefinitionDependencyMap::build(&func.body);
        let scalar_induction = scalar_induction_evidence(&func);
        // The same body under other parameter types: every type moved to the
        // next parameter (as many pointers, other names), and every
        // parameter's pointer-ness inverted.
        let types: Vec<NirType> = func.params.iter().map(|param| param.ty.clone()).collect();
        let mut rotated = func.clone();
        for (index, param) in rotated.params.iter_mut().enumerate() {
            param.ty = types[(index + 1) % types.len()].clone();
        }
        let mut inverted = func.clone();
        for param in &mut inverted.params {
            param.ty = if matches!(param.ty, NirType::Ptr(_)) {
                uint(64)
            } else {
                ptr(uint(8))
            };
        }

        let mut holder = PointerParamAddressContributors::default();
        let mut asked_before: Option<HashSet<String>> = None;
        let mut previous_answer: Option<HashMap<String, NirType>> = None;
        for variant in [&func, &func, &rotated, &inverted, &inverted, &func] {
            let pointer_params = pointer_param_roots(variant);
            let mut answer = HashMap::default();
            let walks = contributor_walks(|| {
                answer = transitive_address_pointer_locals_among(
                    variant,
                    holder.of(variant, &dependencies),
                    &scalar_induction,
                );
            });
            assert_eq!(
                answer,
                transitive_address_pointer_locals_with_evidence(
                    variant,
                    &dependencies,
                    &scalar_induction
                ),
                "seed {seed}"
            );
            // The body is walked for a set of pointer parameters that is not
            // the one last asked about, and for no other question.
            let new_question =
                !pointer_params.is_empty() && asked_before.as_ref() != Some(&pointer_params);
            assert_eq!(walks, usize::from(new_question), "seed {seed}");
            walked += walks;
            kept += usize::from(!new_question && !pointer_params.is_empty());
            answers_with_a_local += usize::from(!answer.is_empty());
            answers_that_moved += usize::from(
                previous_answer
                    .as_ref()
                    .is_some_and(|previous| *previous != answer),
            );
            previous_answer = Some(answer);
            asked_before = Some(pointer_params);
        }
    }
    assert!(
        walked > 4500 && kept > 2500 && answers_with_a_local > 2000 && answers_that_moved > 1200,
        "the generated functions no longer exercise the holder: walked {walked}, kept {kept}, \
         answers_with_a_local {answers_with_a_local}, answers_that_moved {answers_that_moved}"
    );
}
