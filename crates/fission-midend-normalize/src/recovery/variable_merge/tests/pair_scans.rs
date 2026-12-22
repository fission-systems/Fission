//! The pair scans that read a local by index must merge exactly what the pass
//! by name merges, on functions built to reach every condition of a pair.

use super::super::by_name::apply_variable_merge_pass_by_name;
use super::super::merge_variables;
use super::super::pair_scans::plan_stack_view_merges;
use super::super::variable_reads::collect_read_vars;
use crate::HashSet;
use crate::prelude::*;
use std::rc::Rc;

/// A fixed sequence of numbers: the same functions on every run.
struct Sequence(u64);

impl Sequence {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }
}

fn int(bits: u32, signed: bool) -> NirType {
    NirType::Int { bits, signed }
}

fn local_type(numbers: &mut Sequence) -> NirType {
    match numbers.below(20) {
        0..=13 => int(numbers.pick(&[8, 16, 32, 64]), numbers.chance(50)),
        14..=16 => NirType::Unknown,
        17 => NirType::Bool,
        18 => NirType::Float { bits: 64 },
        _ => NirType::Ptr(Box::new(NirType::Unknown)),
    }
}

/// What a generated function may contain. Without stack bindings and plain
/// copies only the disjoint-range scan has anything to merge.
#[derive(Clone, Copy, PartialEq)]
enum Shape {
    Any,
    RangesOnly,
}

fn local_origin(numbers: &mut Sequence, shape: Shape) -> Option<NirBindingOrigin> {
    let offset = numbers.pick(&[-4, -8, -12, -16, -24, -32]);
    let kinds = if shape == Shape::RangesOnly { 11 } else { 20 };
    match numbers.below(kinds) {
        0..=1 => None,
        2..=8 => Some(NirBindingOrigin::Temp),
        9..=10 => Some(NirBindingOrigin::TempPreserved),
        11..=15 => Some(NirBindingOrigin::StackOffset(offset)),
        16 => Some(NirBindingOrigin::HomeSlot(offset)),
        17..=18 => Some(NirBindingOrigin::DerivedFromStackOffset(offset)),
        _ => Some(NirBindingOrigin::OutgoingArgSlot(offset)),
    }
}

fn local_name(numbers: &mut Sequence, index: usize, earlier: &[PreHirBinding]) -> String {
    match numbers.below(20) {
        // Names a disjoint-range merge may take, at both priorities.
        0..=3 => format!("uVar{index}"),
        4..=5 => format!("iVar{index}"),
        6..=7 => format!("temp_{index}"),
        8 => format!("vVar_{index}"),
        9..=10 => format!("uVar_dp_{index}"),
        11..=12 => format!("slot_{index}"),
        // Names it must leave alone.
        13..=14 => format!("local_{index}"),
        15 => numbers.pick(&["result", "retval"]).to_owned(),
        16 => numbers.pick(&["rax", "ecx", "rsp", "xmm1"]).to_owned(),
        17 => "param_1".to_owned(),
        // A second binding of a name the function already has.
        _ if !earlier.is_empty() => earlier[numbers.below(earlier.len())].name.clone(),
        _ => format!("uVar{index}"),
    }
}

/// Names to read or write around statement `at`: mostly a few neighbours in
/// declaration order, so that most ranges are short and many are disjoint.
fn name_near(numbers: &mut Sequence, names: &[String], at: usize) -> String {
    let index = if numbers.chance(75) {
        (at + numbers.below(5)) % names.len()
    } else {
        numbers.below(names.len())
    };
    names[index].clone()
}

fn value(numbers: &mut Sequence, names: &[String], at: usize, shape: Shape) -> PreHirExpr {
    let var = |numbers: &mut Sequence| PreHirExpr::Var(name_near(numbers, names, at));
    match numbers.below(20) {
        0..=7 => PreHirExpr::Const(numbers.below(200) as i64, int(32, true)),
        8..=11 if shape == Shape::RangesOnly => PreHirExpr::Const(7, int(32, true)),
        8..=11 => var(numbers),
        12..=15 => PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(var(numbers)),
            rhs: Box::new(var(numbers)),
            ty: int(32, true),
        },
        // An address is no read of the name for its live range, but the name
        // still may not merge with what it appears beside.
        16..=17 => PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::AddressOfLocal(name_near(numbers, names, at))),
            rhs: Box::new(var(numbers)),
            ty: int(64, false),
        },
        _ => PreHirExpr::Cast {
            ty: int(numbers.pick(&[16, 32, 64]), numbers.chance(50)),
            expr: Box::new(var(numbers)),
        },
    }
}

fn statements(
    numbers: &mut Sequence,
    names: &[String],
    count: usize,
    depth: usize,
    at: &mut usize,
    shape: Shape,
) -> Vec<PreHirStmt> {
    let mut body = Vec::new();
    for _ in 0..count {
        *at += 1;
        let nested = depth < 3 && numbers.chance(12);
        if !nested {
            body.push(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name_near(numbers, names, *at)),
                rhs: value(numbers, names, *at, shape),
                origin: Default::default(),
            });
            continue;
        }
        let cond = PreHirExpr::Var(name_near(numbers, names, *at));
        let inner = 1 + numbers.below(4);
        let first = Rc::new(statements(numbers, names, inner, depth + 1, at, shape));
        body.push(match numbers.below(3) {
            0 => PreHirStmt::While {
                cond,
                body: first,
                origin: Default::default(),
            },
            1 => PreHirStmt::DoWhile {
                body: first,
                cond,
                origin: Default::default(),
            },
            _ => {
                let inner = numbers.below(3);
                PreHirStmt::If {
                    cond,
                    then_body: first,
                    else_body: Rc::new(statements(numbers, names, inner, depth + 1, at, shape)),
                    origin: Default::default(),
                }
            }
        });
    }
    body
}

fn function(seed: u64, shape: Shape) -> PreHirFunction {
    let mut numbers = Sequence(seed);
    let mut locals: Vec<PreHirBinding> = Vec::new();
    for index in 0..6 + numbers.below(30) {
        let ty = local_type(&mut numbers);
        locals.push(PreHirBinding {
            name: local_name(&mut numbers, index, &locals),
            initializer: numbers.chance(4).then(|| PreHirExpr::Const(0, ty.clone())),
            ty,
            surface_type_name: None,
            origin: local_origin(&mut numbers, shape),
        });
    }
    // Sometimes a parameter has the name of a local: the local then stays out
    // of every merge, whatever its name would allow.
    let shared = locals[numbers.below(locals.len())].name.clone();
    let params: Vec<PreHirBinding> = ["param_1", "param_2", shared.as_str()]
        [numbers.below(3)..2 + numbers.below(2)]
        .iter()
        .map(|name| PreHirBinding {
            name: (*name).to_owned(),
            ty: int(64, false),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        })
        .collect();
    let names: Vec<String> = locals
        .iter()
        .chain(&params)
        .map(|binding| binding.name.clone())
        .collect();
    let count = 8 + numbers.below(50);
    let mut body = statements(&mut numbers, &names, count, 0, &mut 0, shape);
    body.push(PreHirStmt::Return(
        Some(PreHirExpr::Var(names[0].clone())),
        Default::default(),
    ));
    PreHirFunction {
        name: format!("generated_{seed}"),
        params,
        locals,
        body,
        ..Default::default()
    }
}

#[test]
fn the_indexed_pair_scans_merge_what_the_pass_by_name_merges() {
    const CASES: u64 = 1_500;
    let mut changed_cases = 0;
    let mut stack_view_merges = 0;
    let mut stack_view_chains = 0;
    let mut removed_locals = 0;
    let mut retyped_survivors = 0;
    let mut duplicate_name_cases = 0;
    let mut range_merges = 0;

    for seed in 0..CASES {
        let shape = if seed % 3 == 0 {
            Shape::RangesOnly
        } else {
            Shape::Any
        };
        let original = function(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x5eed, shape);
        let mut by_name = original.clone();
        let changed_by_name = apply_variable_merge_pass_by_name(&mut by_name);
        let mut indexed = original.clone();
        let changed_indexed = merge_variables(&mut indexed);

        assert_eq!(
            changed_indexed, changed_by_name,
            "case {seed}: one pass reports a change the other does not\n{original:#?}"
        );
        assert_eq!(
            indexed, by_name,
            "case {seed}: the two passes leave different functions\n{original:#?}"
        );

        changed_cases += usize::from(changed_by_name);
        let removed = original.locals.len() - by_name.locals.len();
        removed_locals += removed;
        if shape == Shape::RangesOnly {
            range_merges += removed;
        }
        retyped_survivors += by_name
            .locals
            .iter()
            .filter(|local| {
                original
                    .locals
                    .iter()
                    .find(|before| before.name == local.name)
                    .is_some_and(|before| before.ty != local.ty)
            })
            .count();
        let distinct: HashSet<&str> = original
            .locals
            .iter()
            .map(|local| local.name.as_str())
            .collect();
        duplicate_name_cases += usize::from(distinct.len() < original.locals.len());

        let param_names: HashSet<String> = original
            .params
            .iter()
            .map(|param| param.name.clone())
            .collect();
        let stack_views = plan_stack_view_merges(
            &original.locals,
            &param_names,
            &collect_read_vars(&original.body),
        );
        stack_view_merges += stack_views.renames.len();
        // One binding folded into two survivors, or a survivor that took two
        // views: the turns in which a merged or widened local is read again.
        let mut seen = HashSet::default();
        stack_view_chains += usize::from(
            stack_views
                .renames
                .iter()
                .any(|(from, to)| !seen.insert(from.as_str()) | !seen.insert(to.as_str())),
        );
    }

    // What the generator must keep producing for the comparison to mean
    // anything. Each floor is about half of what these seeds produce.
    assert!(changed_cases >= 600, "{changed_cases} of {CASES} changed");
    assert!(
        stack_view_merges >= 2_000,
        "{stack_view_merges} stack views"
    );
    assert!(
        stack_view_chains >= 300,
        "{stack_view_chains} chained views"
    );
    assert!(removed_locals >= 3_800, "{removed_locals} locals merged");
    assert!(retyped_survivors >= 1_100, "{retyped_survivors} retyped");
    assert!(
        duplicate_name_cases >= 650,
        "{duplicate_name_cases} with a repeated name"
    );
    assert!(range_merges >= 550, "{range_merges} disjoint-range merges");
}

/// A temporary merges into a stack binding and the stack binding survives;
/// a binding of another slot then stays apart from it.
#[test]
fn a_stack_binding_that_took_a_temporary_stays_apart_from_another_slot() {
    let ty = int(32, true);
    let local = |name: &str, origin| PreHirBinding {
        name: name.to_owned(),
        ty: ty.clone(),
        surface_type_name: None,
        origin: Some(origin),
        initializer: None,
    };
    let assign = |name: &str, value| PreHirStmt::Assign {
        lhs: PreHirLValue::Var(name.to_owned()),
        rhs: PreHirExpr::Const(value, ty.clone()),
        origin: Default::default(),
    };
    let original = PreHirFunction {
        name: "slots".to_owned(),
        locals: vec![
            local("uVar1", NirBindingOrigin::Temp),
            local("uVar2", NirBindingOrigin::StackOffset(-8)),
            local("uVar3", NirBindingOrigin::StackOffset(-16)),
        ],
        body: vec![assign("uVar1", 1), assign("uVar2", 2), assign("uVar3", 3)],
        ..Default::default()
    };

    let mut by_name = original.clone();
    assert!(apply_variable_merge_pass_by_name(&mut by_name));
    let mut indexed = original.clone();
    assert!(merge_variables(&mut indexed));

    assert_eq!(indexed, by_name);
    let names: Vec<&str> = indexed
        .locals
        .iter()
        .map(|local| local.name.as_str())
        .collect();
    assert_eq!(
        names,
        ["uVar2", "uVar3"],
        "the temporary joins the first slot and the second slot stays its own"
    );
}
