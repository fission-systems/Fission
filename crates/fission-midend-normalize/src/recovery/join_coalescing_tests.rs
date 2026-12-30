//! `collect_join_renames` must choose exactly the renames that the walking
//! implementation it replaced chooses. That implementation is kept here as the
//! reference and both run on generated bodies.

use super::phi_recovery::{collect_join_renames, last_assigns};
use crate::analysis::defuse::DefUseMap;
use crate::prelude::*;
use crate::{HashMap, HashSet};

/// The rename collection `JoinIndex` replaced: the same conditions, each
/// answered by walking the statements it is about.
fn reference_renames(
    stmts: &[PreHirStmt],
    temp_names: &HashSet<String>,
    var_types: &HashMap<String, NirType>,
    map: &DefUseMap,
    rename_map: &mut HashMap<String, String>,
) {
    for (idx, stmt) in stmts.iter().enumerate() {
        match stmt {
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } if !then_body.is_empty() && !else_body.is_empty() => {
                // Find the last assignments in each branch.
                let then_assigns = last_assigns(then_body, temp_names, var_types);
                let else_assigns = last_assigns(else_body, temp_names, var_types);

                let mut matched_then: HashSet<String> = HashSet::default();
                let mut matched_else: HashSet<String> = HashSet::default();

                // For each (then_var, else_var) pair where both are pure temps
                // with the exact same NirType and else_var only ever appears in the
                // else-branch after this point (not used independently elsewhere),
                // coalesce 1-to-1: rename else_var → then_var.
                for (then_var, then_ty) in &then_assigns {
                    if matched_then.contains(then_var) {
                        continue;
                    }
                    for (else_var, else_ty) in &else_assigns {
                        if matched_else.contains(else_var) {
                            continue;
                        }
                        if then_var == else_var {
                            continue;
                        }
                        if then_ty != else_ty || *then_ty == NirType::Unknown {
                            continue;
                        }
                        if rename_map.contains_key(else_var)
                            || rename_map.values().any(|v| v == else_var)
                        {
                            continue;
                        }
                        let else_uses_total =
                            map.use_count.get(else_var.as_str()).copied().unwrap_or(0);
                        let else_uses_after = count_uses_after(stmts, idx + 1, else_var);
                        let else_uses_in_branch = else_uses_total.saturating_sub(else_uses_after);
                        let then_defs_in_branch = count_defs_in_stmts(then_body, then_var);
                        let then_defs_total =
                            map.def_count.get(then_var.as_str()).copied().unwrap_or(0);
                        let then_defined_outside = then_defs_total > then_defs_in_branch;
                        let then_used_in_else = else_body
                            .iter()
                            .any(|s| count_uses_in_stmt_flat(s, then_var) > 0);
                        let else_defs_in_branch = count_defs_in_stmts(else_body, else_var);
                        let else_defs_total =
                            map.def_count.get(else_var.as_str()).copied().unwrap_or(0);
                        let else_defined_outside = else_defs_total > else_defs_in_branch;
                        if else_uses_after > 0
                            && else_uses_in_branch == 0
                            && !then_defined_outside
                            && !then_used_in_else
                            && !else_defined_outside
                        {
                            rename_map.insert(else_var.clone(), then_var.clone());
                            matched_then.insert(then_var.clone());
                            matched_else.insert(else_var.clone());
                            break;
                        }
                    }
                }

                // Recurse into branches.
                reference_renames(then_body, temp_names, var_types, map, rename_map);
                reference_renames(else_body, temp_names, var_types, map, rename_map);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                reference_renames(then_body, temp_names, var_types, map, rename_map);
                reference_renames(else_body, temp_names, var_types, map, rename_map);
            }
            PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                reference_renames(body, temp_names, var_types, map, rename_map);
            }
            PreHirStmt::For { init: _, body, .. } => {
                reference_renames(body, temp_names, var_types, map, rename_map);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    reference_renames(&case.body, temp_names, var_types, map, rename_map);
                }
                reference_renames(default, temp_names, var_types, map, rename_map);
            }
            _ => {}
        }
    }
}

/// Count uses of `name` in stmts[start_idx..].
fn count_uses_after(stmts: &[PreHirStmt], start_idx: usize, name: &str) -> usize {
    stmts[start_idx.min(stmts.len())..]
        .iter()
        .map(|s| count_uses_in_stmt_flat(s, name))
        .sum()
}

fn count_defs_in_stmts(stmts: &[PreHirStmt], name: &str) -> usize {
    fn in_stmt(stmt: &PreHirStmt, name: &str) -> usize {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(lhs),
                ..
            } => usize::from(lhs.as_str() == name),
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => count_defs_in_stmts(body, name),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => count_defs_in_stmts(then_body, name) + count_defs_in_stmts(else_body, name),
            PreHirStmt::For {
                init, update, body, ..
            } => {
                init.as_deref().map_or(0, |s| in_stmt(s, name))
                    + update.as_deref().map_or(0, |s| in_stmt(s, name))
                    + count_defs_in_stmts(body, name)
            }
            PreHirStmt::Switch { cases, default, .. } => {
                cases
                    .iter()
                    .map(|c| count_defs_in_stmts(&c.body, name))
                    .sum::<usize>()
                    + count_defs_in_stmts(default, name)
            }
            _ => 0,
        }
    }
    stmts.iter().map(|s| in_stmt(s, name)).sum()
}

fn count_uses_in_lvalue_flat(lhs: &PreHirLValue, name: &str) -> usize {
    match lhs {
        PreHirLValue::Var(_) => 0,
        PreHirLValue::Deref { ptr, .. } => count_var_in_expr(ptr, name),
        PreHirLValue::Index { base, index, .. } => {
            count_var_in_expr(base, name) + count_var_in_expr(index, name)
        }
        PreHirLValue::FieldAccess { base, .. } => count_var_in_expr(base, name),
    }
}

fn count_uses_in_stmt_flat(stmt: &PreHirStmt, name: &str) -> usize {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            count_uses_in_lvalue_flat(lhs, name) + count_var_in_expr(rhs, name)
        }
        PreHirStmt::Expr(expr, _)
        | PreHirStmt::Return(Some(expr), _)
        | PreHirStmt::VaStart { va_list: expr, .. } => count_var_in_expr(expr, name),
        PreHirStmt::Block(body) => body.iter().map(|s| count_uses_in_stmt_flat(s, name)).sum(),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            count_var_in_expr(cond, name)
                + then_body
                    .iter()
                    .map(|s| count_uses_in_stmt_flat(s, name))
                    .sum::<usize>()
                + else_body
                    .iter()
                    .map(|s| count_uses_in_stmt_flat(s, name))
                    .sum::<usize>()
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            count_var_in_expr(cond, name)
                + body
                    .iter()
                    .map(|s| count_uses_in_stmt_flat(s, name))
                    .sum::<usize>()
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref()
                .map_or(0, |s| count_uses_in_stmt_flat(s, name))
                + cond.as_ref().map_or(0, |e| count_var_in_expr(e, name))
                + update
                    .as_deref()
                    .map_or(0, |s| count_uses_in_stmt_flat(s, name))
                + body
                    .iter()
                    .map(|s| count_uses_in_stmt_flat(s, name))
                    .sum::<usize>()
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            count_var_in_expr(expr, name)
                + cases
                    .iter()
                    .flat_map(|c| c.body.iter())
                    .map(|s| count_uses_in_stmt_flat(s, name))
                    .sum::<usize>()
                + default
                    .iter()
                    .map(|s| count_uses_in_stmt_flat(s, name))
                    .sum::<usize>()
        }
        _ => 0,
    }
}

fn count_var_in_expr(expr: &PreHirExpr, name: &str) -> usize {
    match expr {
        PreHirExpr::Var(n) | PreHirExpr::AddressOfGlobal(n) | PreHirExpr::AddressOfLocal(n) => {
            usize::from(n.as_str() == name)
        }
        PreHirExpr::Const(_, _) => 0,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => count_var_in_expr(expr, name),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            count_var_in_expr(lhs, name) + count_var_in_expr(rhs, name)
        }
        PreHirExpr::Call { args, .. } => args.iter().map(|a| count_var_in_expr(a, name)).sum(),
        PreHirExpr::Index { base, index, .. } => {
            count_var_in_expr(base, name) + count_var_in_expr(index, name)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            count_var_in_expr(cond, name)
                + count_var_in_expr(then_expr, name)
                + count_var_in_expr(else_expr, name)
        }
    }
}

// ── Generated bodies ─────────────────────────────────────────────────────────

struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

const TEMPS: usize = 24;

fn temp(rng: &mut Rng) -> String {
    format!("t{}", rng.below(TEMPS))
}

/// Mostly temps, sometimes a constant or the parameter `p`, which is not a temp.
fn leaf(rng: &mut Rng) -> PreHirExpr {
    match rng.below(8) {
        0 => PreHirExpr::Const(1, int(32)),
        1 => PreHirExpr::Var("p".to_string()),
        2 => PreHirExpr::AddressOfLocal(temp(rng)),
        3 => PreHirExpr::AddressOfGlobal(temp(rng)),
        _ => PreHirExpr::Var(temp(rng)),
    }
}

/// `inner` as one child of some expression kind, so that a rename decision can
/// depend on every child position the index walks.
fn nest(rng: &mut Rng, inner: PreHirExpr) -> PreHirExpr {
    let inner = Box::new(inner);
    let ty = int(32);
    match rng.below(14) {
        0 => PreHirExpr::Cast { ty, expr: inner },
        1 => PreHirExpr::Unary {
            op: PreHirUnaryOp::Neg,
            expr: inner,
            ty,
        },
        2 => PreHirExpr::Load { ptr: inner, ty },
        3 => PreHirExpr::PtrOffset {
            base: inner,
            offset: 4,
        },
        4 => PreHirExpr::AggregateCopy {
            src: inner,
            size: 8,
        },
        5 => PreHirExpr::FieldAccess {
            base: inner,
            field_name: "f".to_string(),
            offset: 0,
            ty,
        },
        side @ (6 | 7) => {
            let other = Box::new(leaf(rng));
            let (lhs, rhs) = if side == 6 {
                (inner, other)
            } else {
                (other, inner)
            };
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs,
                rhs,
                ty,
            }
        }
        8 => PreHirExpr::Call {
            origin: None,
            target: "callee".to_string(),
            args: vec![leaf(rng), *inner],
            ty,
        },
        side @ (9 | 10) => {
            let other = Box::new(leaf(rng));
            let (base, index) = if side == 9 {
                (inner, other)
            } else {
                (other, inner)
            };
            PreHirExpr::Index {
                base,
                index,
                elem_ty: ty,
            }
        }
        side => {
            let mut children = [leaf(rng), leaf(rng), leaf(rng)];
            children[side - 11] = *inner;
            let [cond, then_expr, else_expr] = children.map(Box::new);
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ty,
            }
        }
    }
}

fn operand(rng: &mut Rng) -> PreHirExpr {
    let mut expr = leaf(rng);
    while rng.below(4) == 0 {
        expr = nest(rng, expr);
    }
    expr
}

fn assign(name: String, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(name),
        rhs,
    }
}

fn store(lhs: PreHirLValue, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs,
        rhs,
    }
}

/// A statement that reads `value`, one for each place a statement or an lvalue
/// holds an expression.
fn read(rng: &mut Rng, value: PreHirExpr) -> PreHirStmt {
    let ty = int(32);
    match rng.below(8) {
        0 => PreHirStmt::Expr(value, Default::default()),
        1 => PreHirStmt::Return(Some(value), Default::default()),
        2 => PreHirStmt::VaStart {
            va_list: value,
            last_named_param: "p".to_string(),
        },
        3 => store(
            PreHirLValue::Deref {
                ptr: Box::new(value),
                ty,
            },
            leaf(rng),
        ),
        side @ (4 | 5) => {
            let other = leaf(rng);
            let (base, index) = if side == 4 {
                (value, other)
            } else {
                (other, value)
            };
            store(
                PreHirLValue::Index {
                    base: Box::new(base),
                    index: Box::new(index),
                    elem_ty: ty,
                },
                leaf(rng),
            )
        }
        6 => store(
            PreHirLValue::FieldAccess {
                base: Box::new(value),
                field_name: "f".to_string(),
                offset: 0,
                ty,
            },
            leaf(rng),
        ),
        _ => assign(temp(rng), value),
    }
}

fn simple(rng: &mut Rng) -> PreHirStmt {
    match rng.below(6) {
        0..=2 => {
            let value = operand(rng);
            read(rng, value)
        }
        3 => PreHirStmt::Break,
        _ => {
            let name = temp(rng);
            assign(name, operand(rng))
        }
    }
}

fn body(rng: &mut Rng, depth: usize) -> Vec<PreHirStmt> {
    let mut out = Vec::new();
    for _ in 0..rng.below(4) {
        if depth >= 4 || rng.below(3) != 0 {
            out.push(simple(rng));
            continue;
        }
        match rng.below(8) {
            0 => out.push(PreHirStmt::Block(body(rng, depth + 1).into())),
            1 => out.push(PreHirStmt::While {
                origin: Default::default(),
                cond: operand(rng),
                body: body(rng, depth + 1).into(),
            }),
            2 => out.push(PreHirStmt::DoWhile {
                origin: Default::default(),
                body: body(rng, depth + 1).into(),
                cond: operand(rng),
            }),
            3 => out.push(PreHirStmt::For {
                origin: Default::default(),
                init: Some(Box::new(simple(rng))),
                cond: Some(operand(rng)),
                update: Some(Box::new(simple(rng))),
                body: body(rng, depth + 1).into(),
            }),
            4 => out.push(PreHirStmt::Switch {
                origin: Default::default(),
                expr: operand(rng),
                cases: vec![PreHirSwitchCase {
                    values: vec![1],
                    body: body(rng, depth + 1).into(),
                }],
                default: body(rng, depth + 1).into(),
            }),
            // An `if` whose arms end in assignments, often to two different
            // temps of which the else one is then read: the shape that joins.
            _ => {
                let mut then_body = body(rng, depth + 1);
                let mut else_body = body(rng, depth + 1);
                let mut read_after = Vec::new();
                for _ in 0..rng.below(4) {
                    then_body.push(assign(temp(rng), operand(rng)));
                    let joined = temp(rng);
                    else_body.push(assign(joined.clone(), operand(rng)));
                    read_after.push(joined);
                }
                out.push(PreHirStmt::If {
                    origin: Default::default(),
                    cond: operand(rng),
                    then_body: then_body.into(),
                    else_body: else_body.into(),
                });
                for name in read_after {
                    let mut value = PreHirExpr::Var(name);
                    while rng.below(2) == 0 {
                        value = nest(rng, value);
                    }
                    out.push(read(rng, value));
                }
            }
        }
    }
    out
}

fn int(bits: u32) -> NirType {
    NirType::Int {
        bits,
        signed: false,
    }
}

#[test]
fn indexed_join_renames_match_the_walking_reference() {
    let temp_names: HashSet<String> = (0..TEMPS).map(|i| format!("t{i}")).collect();
    let var_types: HashMap<String, NirType> = (0..TEMPS)
        .map(|i| {
            let ty = match i % 7 {
                5 => int(64),
                6 => NirType::Unknown,
                _ => int(32),
            };
            (format!("t{i}"), ty)
        })
        .collect();

    let mut renames = 0;
    let mut bodies_with_several_renames = 0;
    for seed in 0..20_000_u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let stmts = body(&mut rng, 0);
        let map = DefUseMap::build(&stmts);
        let mut expected = HashMap::default();
        reference_renames(&stmts, &temp_names, &var_types, &map, &mut expected);
        let mut actual = HashMap::default();
        collect_join_renames(&stmts, &temp_names, &var_types, &map, &mut actual);
        assert_eq!(actual, expected, "seed {seed}: {stmts:#?}");
        renames += expected.len();
        bodies_with_several_renames += usize::from(expected.len() > 1);
    }
    // The generator is only a test if it reaches the matching.
    assert!(renames > 1_000, "renames: {renames}");
    assert!(
        bodies_with_several_renames > 100,
        "{bodies_with_several_renames}"
    );
}
