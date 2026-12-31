use super::super::utils::{expr_mentions_var, stmt_assigns_var};
use crate::idioms::count_var_definitions;
use crate::prelude::*;

/// Hoist pure `v = param_N` copies above their first use when a prior pass
/// left a use-before-def (observed after cmov/flag recovery on x86-32 clamp).
///
/// Only applies to straight-line runs of one statement list, and only while no
/// other assignment of `v` can reach the earlier use: the use would lose that
/// value, and so would every read after the copy's old position. An assignment
/// can reach the use when it stands before the copy, at any depth, or when a
/// loop or a `goto` leads back from it. A `v` that is a parameter itself has
/// the value the function was called with there, so its copy never moves.
///
/// The copy moves only when the statements it crosses are straight-line for
/// it: no label among them (a `goto` into that range reaches the copy's old
/// position without passing its new one, and would lose the definition) and
/// no write of the parameter (the copy would read the parameter's earlier
/// value).
///
/// A parameter is never such a `v`: a read above its assignment is no use
/// before the definition, it reads what the caller passed.
pub fn hoist_param_alias_copies_before_first_use(stmts: &mut Vec<PreHirStmt>) -> bool {
    let mut assignments = HashMap::default();
    count_assignments(stmts, &mut assignments);
    hoist_in_list(stmts, &assignments, &mut EarlierText::default(), false)
}

/// What stands before a statement in the text of the function.
#[derive(Default)]
struct EarlierText {
    assigned: HashSet<String>,
    /// A `goto` can lead back to a label.
    has_label: bool,
}

/// `assignments` counts the whole function. `earlier` describes the text before
/// this list, and the list's own text is added to it.
fn hoist_in_list(
    stmts: &mut Vec<PreHirStmt>,
    assignments: &HashMap<String, usize>,
    earlier: &mut EarlierText,
    in_loop: bool,
) -> bool {
    let mut changed = false;
    let mut i = 0usize;
    while i < stmts.len() {
        let (name, param) = match &stmts[i] {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs: PreHirExpr::Var(param),
                ..
            } if param.starts_with("param_") && !name.starts_with("param_") => {
                (name.clone(), param.clone())
            }
            _ => {
                i += 1;
                continue;
            }
        };
        // Only hoist when this is the sole top-level def of `name`.
        let def_count = stmts
            .iter()
            .filter(|s| {
                matches!(
                    s,
                    PreHirStmt::Assign {
                        lhs: PreHirLValue::Var(n),
                        ..
                    } if n == &name
                )
            })
            .count();
        let comes_back = in_loop || earlier.has_label || contains_label(&stmts[..i]);
        let reaches_the_use = earlier.assigned.contains(&name)
            || count_var_definitions(&stmts[..i], &name) != 0
            || (comes_back && assignments.get(&name) != Some(&1));
        if def_count != 1 || reaches_the_use {
            i += 1;
            continue;
        }
        if let Some(first_use) = first_top_level_use_index_of_var(stmts, &name) {
            if first_use < i
                && !contains_label(&stmts[first_use..i])
                && !stmts[first_use..i]
                    .iter()
                    .any(|stmt| stmt_assigns_var(stmt, &param))
            {
                let stmt = stmts.remove(i);
                stmts.insert(first_use, stmt);
                changed = true;
                // Restart so chained hoists are ordered correctly.
                i = 0;
                continue;
            }
        }
        i += 1;
    }
    // Recurse into structured bodies, in the order of the text.
    for stmt in stmts.iter_mut() {
        let mut nested = |body: &mut std::rc::Rc<Vec<PreHirStmt>>, in_loop: bool| {
            changed |= hoist_in_list(std::rc::Rc::make_mut(body), assignments, earlier, in_loop);
        };
        match stmt {
            PreHirStmt::Block(body) => nested(body, in_loop),
            PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                nested(body, true);
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                nested(body, true);
                earlier.assigned.extend(
                    init.iter()
                        .chain(update.iter())
                        .filter_map(|stmt| assigned_var(stmt).cloned()),
                );
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                nested(then_body, in_loop);
                nested(else_body, in_loop);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    nested(&mut case.body, in_loop);
                }
                nested(default, in_loop);
            }
            PreHirStmt::Label(_) => earlier.has_label = true,
            other => earlier.assigned.extend(assigned_var(other).cloned()),
        }
    }
    changed
}

fn assigned_var(stmt: &PreHirStmt) -> Option<&String> {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            ..
        } => Some(name),
        _ => None,
    }
}

/// How often each variable is assigned in `stmts`, at any depth.
fn count_assignments(stmts: &[PreHirStmt], counts: &mut HashMap<String, usize>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } => *counts.entry(name.clone()).or_default() += 1,
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => count_assignments(body, counts),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                count_assignments(then_body, counts);
                count_assignments(else_body, counts);
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                for stmt in init.iter().chain(update) {
                    count_assignments(std::slice::from_ref(stmt), counts);
                }
                count_assignments(body, counts);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    count_assignments(&case.body, counts);
                }
                count_assignments(default, counts);
            }
            _ => {}
        }
    }
}

fn contains_label(stmts: &[PreHirStmt]) -> bool {
    stmts.iter().any(|stmt| match stmt {
        PreHirStmt::Label(_) => true,
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => contains_label(body),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => contains_label(then_body) || contains_label(else_body),
        PreHirStmt::For {
            init, update, body, ..
        } => {
            init.as_deref()
                .is_some_and(|stmt| contains_label(std::slice::from_ref(stmt)))
                || update
                    .as_deref()
                    .is_some_and(|stmt| contains_label(std::slice::from_ref(stmt)))
                || contains_label(body)
        }
        PreHirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|case| contains_label(&case.body)) || contains_label(default)
        }
        _ => false,
    })
}

fn first_top_level_use_index_of_var(stmts: &[PreHirStmt], name: &str) -> Option<usize> {
    for (idx, stmt) in stmts.iter().enumerate() {
        if stmt_uses_var(stmt, name) {
            return Some(idx);
        }
    }
    None
}

fn stmt_uses_var(stmt: &PreHirStmt, name: &str) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            lvalue_uses_var(lhs, name) || expr_mentions_var(rhs, name)
        }
        PreHirStmt::Expr(expr, _)
        | PreHirStmt::Return(Some(expr), _)
        | PreHirStmt::VaStart { va_list: expr, .. } => expr_mentions_var(expr, name),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_mentions_var(cond, name)
                || then_body.iter().any(|s| stmt_uses_var(s, name))
                || else_body.iter().any(|s| stmt_uses_var(s, name))
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => body.iter().any(|s| stmt_uses_var(s, name)),
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_ref().is_some_and(|s| stmt_uses_var(s, name))
                || cond.as_ref().is_some_and(|c| expr_mentions_var(c, name))
                || update.as_ref().is_some_and(|s| stmt_uses_var(s, name))
                || body.iter().any(|s| stmt_uses_var(s, name))
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            expr_mentions_var(expr, name)
                || cases
                    .iter()
                    .any(|c| c.body.iter().any(|s| stmt_uses_var(s, name)))
                || default.iter().any(|s| stmt_uses_var(s, name))
        }
        PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Return(None, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => false,
    }
}

fn lvalue_uses_var(lhs: &PreHirLValue, name: &str) -> bool {
    match lhs {
        PreHirLValue::Var(_) => false, // definition, not a use
        PreHirLValue::Deref { ptr, .. } => expr_mentions_var(ptr, name),
        PreHirLValue::Index { base, index, .. } => {
            expr_mentions_var(base, name) || expr_mentions_var(index, name)
        }
        PreHirLValue::FieldAccess { base, .. } => expr_mentions_var(base, name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int() -> NirType {
        NirType::Int {
            bits: 64,
            signed: false,
        }
    }

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.into())
    }

    fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.into()),
            rhs,
        }
    }

    fn ret(name: &str) -> PreHirStmt {
        PreHirStmt::Return(Some(var(name)), Default::default())
    }

    /// The pass's own case: a use that precedes the only copy moves the copy.
    #[test]
    fn a_copy_after_its_first_use_moves_above_it() {
        let mut body = vec![
            assign("x", var("alias")),
            assign("alias", var("param_1")),
            ret("x"),
        ];
        assert!(hoist_param_alias_copies_before_first_use(&mut body));
        assert_eq!(body[0], assign("alias", var("param_1")));
    }

    /// `v = b + 1; b = a; return v;`: `v` is computed from the value `b` was
    /// passed.
    #[test]
    fn an_assignment_of_a_parameter_stays_below_a_read_of_what_was_passed() {
        let mut stmts = vec![
            assign(
                "v",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(var("param_2")),
                    rhs: Box::new(PreHirExpr::Const(1, int())),
                    ty: int(),
                },
            ),
            assign("param_2", var("param_1")),
            ret("v"),
        ];
        let before = stmts.clone();
        assert!(!hoist_param_alias_copies_before_first_use(&mut stmts));
        assert_eq!(stmts, before);
    }

    /// musl `memchr`: the copy sits at a label a loop jumps to, after the loop
    /// advanced the parameter. Moved above the label, the jump reached the
    /// read of `alias` with no copy on its path and the stale value of the
    /// parameter on the other.
    #[test]
    fn a_copy_is_not_moved_across_a_label_or_a_write_of_its_parameter() {
        let advance = assign(
            "param_1",
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(var("param_1")),
                rhs: Box::new(PreHirExpr::Const(8, int())),
                ty: int(),
            },
        );
        for body in [
            vec![
                assign("x", var("alias")),
                PreHirStmt::Label("shared".into()),
                assign("alias", var("param_1")),
                ret("alias"),
            ],
            vec![
                assign("x", var("alias")),
                advance.clone(),
                assign("alias", var("param_1")),
                ret("alias"),
            ],
        ] {
            let mut hoisted = body.clone();
            assert!(
                !hoist_param_alias_copies_before_first_use(&mut hoisted),
                "moved: {hoisted:?}"
            );
            assert_eq!(hoisted, body);
        }
    }

    /// `x = b; b = a;` on entry to `f(a, b)`: the read is of the argument the
    /// caller passed, not of a variable nothing has assigned yet.
    #[test]
    fn a_copy_into_another_parameter_is_not_moved_above_a_read_of_it() {
        let body = vec![
            assign("x", var("param_2")),
            assign("param_2", var("param_1")),
            ret("x"),
        ];
        let mut hoisted = body.clone();
        assert!(!hoist_param_alias_copies_before_first_use(&mut hoisted));
        assert_eq!(hoisted, body);
    }

    fn when(then_body: Vec<PreHirStmt>) -> PreHirStmt {
        PreHirStmt::If {
            origin: Default::default(),
            cond: var("flag"),
            then_body: std::rc::Rc::new(then_body),
            else_body: Default::default(),
        }
    }

    /// `if (flag) v = y; x = v; v = param_1;`: `x` gets `y` when the flag is
    /// set. Moved above the read, the copy overwrote it.
    #[test]
    fn a_copy_is_not_moved_above_a_read_of_a_nested_assignment() {
        let body = vec![
            when(vec![assign("alias", var("y"))]),
            assign("x", var("alias")),
            assign("alias", var("param_1")),
            ret("x"),
        ];
        let mut hoisted = body.clone();
        assert!(!hoist_param_alias_copies_before_first_use(&mut hoisted));
        assert_eq!(hoisted, body);
    }

    /// The read in the arm sees the assignment before the `if`, which is not
    /// in the arm's own statement list.
    #[test]
    fn a_copy_is_not_moved_above_a_read_of_an_outer_assignment() {
        let body = vec![
            assign("alias", var("y")),
            when(vec![
                assign("x", var("alias")),
                assign("alias", var("param_1")),
            ]),
            ret("x"),
        ];
        let mut hoisted = body.clone();
        assert!(!hoist_param_alias_copies_before_first_use(&mut hoisted));
        assert_eq!(hoisted, body);
    }

    /// In a loop, an assignment after the copy reaches the read on the next
    /// turn; without one it reaches nothing the copy crosses.
    #[test]
    fn a_later_assignment_blocks_the_move_only_where_control_comes_back() {
        let run = vec![
            assign("x", var("alias")),
            assign("alias", var("param_1")),
            when(vec![assign("alias", var("y"))]),
        ];
        let mut looped = vec![PreHirStmt::While {
            cond: var("flag"),
            body: std::rc::Rc::new(run.clone()),
            origin: Default::default(),
        }];
        let before = looped.clone();
        assert!(!hoist_param_alias_copies_before_first_use(&mut looped));
        assert_eq!(looped, before);

        let mut jumped = run.clone();
        jumped.insert(0, PreHirStmt::Label("again".into()));
        jumped.push(PreHirStmt::Goto("again".into()));
        let before = jumped.clone();
        assert!(!hoist_param_alias_copies_before_first_use(&mut jumped));
        assert_eq!(jumped, before);

        // A label after the copy leads nowhere before it.
        let mut once = run;
        once.push(PreHirStmt::Label("later".into()));
        assert!(hoist_param_alias_copies_before_first_use(&mut once));
        assert_eq!(once[0], assign("alias", var("param_1")));
    }
}
