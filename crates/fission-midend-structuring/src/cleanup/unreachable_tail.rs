//! Dropping statements that control cannot reach.
//!
//! A structured region whose every path returns is still followed by the
//! function's exit block, so a body that has already returned on both arms of
//! its final `if` gets one more `return` after it:
//!
//! ```text
//! if (cond) { return 0; } else { return 1; }
//! return xVar20;                 // <- reachable by nothing
//! ```
//!
//! The variable it names is never assigned, which is what made this visible:
//! the emitted C returns an indeterminate value on a path that does not exist.
//!
//! It is also the single largest source of structural distance from source
//! measured so far. In a CFG that statement is a node with no predecessor, and
//! the benchmark's graph edit distance charges `1 + in-degree + out-degree` to
//! delete a node -- so an isolated one costs exactly 1. Measured over 40
//! functions of `base-passwd/update-passwd` scored against their published
//! source CFGs: 12 matched source exactly, and **9 more were wrong by this and
//! nothing else** -- every one of them one node and zero edges away. Removing
//! it takes that binary from 30% exact to 52%.

use fission_midend_prehir::util::negate_expr;
use fission_midend_prehir::{PreHirExpr, PreHirStmt};

use crate::HashMap;

/// What the caller proved about calls that never return, beyond the library
/// names this file lists.
///
/// The name list is the floor for a target nothing else is known about. On a
/// stripped binary it sees nothing, because the function that leaves is a
/// `sub_XXXX` wrapper around `exit`; and a name cannot decide a function that
/// leaves only for some arguments. Both are facts about the binary, so the
/// caller states them.
#[derive(Clone, Copy)]
pub struct ProvenNoReturn<'a> {
    /// Whether the binary's own no-return fixpoint proved this callee.
    pub callee: &'a dyn Fn(&str) -> bool,
    /// Whether the call at this instruction address is proven not to return by
    /// what it is and what it is passed, as an imported `error(1, ...)` is.
    pub call_site: &'a dyn Fn(u64) -> bool,
}

impl ProvenNoReturn<'static> {
    /// Nothing proven: only the name list applies.
    pub const NONE: Self = Self {
        callee: &|_| false,
        call_site: &|_| false,
    };
}

/// Library functions that never return to their caller.
///
/// A call to one of these ends the path as surely as a `return` does, and the
/// `return` a lifter emits behind it is reachable by nothing. Ghidra marks the
/// same set (it prints `WARNING: Subroutine does not return` there). Kept to
/// names whose non-returning contract is part of the C standard or POSIX, so
/// no binary-specific knowledge enters this file.
fn call_never_returns(target: &str) -> bool {
    matches!(
        target.trim_start_matches('_'),
        "exit"
            | "Exit"
            | "abort"
            | "assert_fail"
            | "longjmp"
            | "siglongjmp"
            | "pthread_exit"
            | "stack_chk_fail"
            | "quick_exit"
            | "err"
            | "errx"
            | "verr"
            | "verrx"
    )
}

/// Whether `stmt` is a call to a function that never returns.
fn is_diverging_call_with(stmt: &PreHirStmt, proven: ProvenNoReturn<'_>) -> bool {
    let expr = match stmt {
        PreHirStmt::Expr(expr, _) => expr,
        PreHirStmt::Assign { rhs, .. } => rhs,
        _ => return false,
    };
    matches!(
        expr,
        PreHirExpr::Call { target, origin, .. }
            if call_never_returns(target)
                || (proven.callee)(target)
                || origin.is_some_and(|site| (proven.call_site)(site.instruction_address))
    )
}

/// [`is_diverging_call_with`] with only the name list to go on.
pub(super) fn is_diverging_call(stmt: &PreHirStmt) -> bool {
    is_diverging_call_with(stmt, ProvenNoReturn::NONE)
}

/// Whether control can continue past `stmt` to the next statement.
///
/// Conservative in the only direction that matters: anything not proven to
/// leave is assumed to fall through, so a body is never truncated on a guess.
/// `Break` and `Continue` do leave, but they leave *to* somewhere inside an
/// enclosing construct, and this only ever trims a tail within the same
/// statement list, which is exactly where their target is not.
fn diverges(stmt: &PreHirStmt, proven: ProvenNoReturn<'_>) -> bool {
    let any_diverges = |body: &[PreHirStmt]| body.iter().any(|stmt| diverges(stmt, proven));
    match stmt {
        PreHirStmt::Return(_, _)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => true,
        _ if is_diverging_call_with(stmt, proven) => true,
        PreHirStmt::Block(body) => any_diverges(body),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            // Both arms must leave, and an absent arm is a fall-through path.
            !then_body.is_empty()
                && !else_body.is_empty()
                && any_diverges(then_body)
                && any_diverges(else_body)
        }
        PreHirStmt::Switch { cases, default, .. } => {
            // A switch without a default has a path that matches no case.
            !default.is_empty()
                && any_diverges(default)
                && cases.iter().all(|case| any_diverges(&case.body))
        }
        // A loop may exit by its condition, and `While`/`For` may not run at
        // all. `DoWhile` runs once but can still leave by its condition. None
        // of them are proven to diverge without reasoning about the condition,
        // which this deliberately does not do.
        PreHirStmt::While { .. } | PreHirStmt::DoWhile { .. } | PreHirStmt::For { .. } => false,
        _ => false,
    }
}

/// Labels defined anywhere in `stmts`.
fn defined_labels(stmts: &[PreHirStmt], out: &mut Vec<String>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Label(name) => out.push(name.clone()),
            PreHirStmt::Block(body) => defined_labels(body, out),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                defined_labels(then_body, out);
                defined_labels(else_body, out);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    defined_labels(&case.body, out);
                }
                defined_labels(default, out);
            }
            PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => defined_labels(body, out),
            _ => {}
        }
    }
}

/// Remove statements no path reaches.
///
/// `referenced` is the function-wide count of goto targets: a tail that
/// defines a label something still jumps to is reachable by that jump and is
/// kept, however unreachable it looks from the statement order. C labels are
/// function-scoped, which is why this has to be a whole-function fact rather
/// than a local one.
pub fn drop_unreachable_tails(
    body: Vec<PreHirStmt>,
    referenced: &HashMap<String, usize>,
    proven: ProvenNoReturn<'_>,
) -> (Vec<PreHirStmt>, bool) {
    let mut changed = false;
    let mut out: Vec<PreHirStmt> = Vec::with_capacity(body.len());
    let mut left = false;

    for stmt in body {
        if left {
            let mut labels = Vec::new();
            defined_labels(std::slice::from_ref(&stmt), &mut labels);
            if labels.iter().any(|l| referenced.contains_key(l)) {
                // Reachable by a jump; keep it and resume.
                out.push(stmt);
                left = false;
                continue;
            }
            changed = true;
            continue;
        }
        let stmt = recurse(stmt, referenced, proven, &mut changed);
        left = diverges(&stmt, proven);
        out.push(stmt);
    }
    (out, changed)
}

fn recurse(
    stmt: PreHirStmt,
    referenced: &HashMap<String, usize>,
    proven: ProvenNoReturn<'_>,
    changed: &mut bool,
) -> PreHirStmt {
    fn body_of(
        body: &std::rc::Rc<Vec<PreHirStmt>>,
        referenced: &HashMap<String, usize>,
        proven: ProvenNoReturn<'_>,
        changed: &mut bool,
    ) -> std::rc::Rc<Vec<PreHirStmt>> {
        let (next, did) = drop_unreachable_tails(body.as_ref().clone(), referenced, proven);
        *changed |= did;
        std::rc::Rc::new(next)
    }
    match stmt {
        PreHirStmt::Block(body) => PreHirStmt::Block(body_of(&body, referenced, proven, changed)),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            origin,
        } => PreHirStmt::If {
            origin,
            cond,
            then_body: body_of(&then_body, referenced, proven, changed),
            else_body: body_of(&else_body, referenced, proven, changed),
        },
        PreHirStmt::While { cond, body, origin } => PreHirStmt::While {
            origin,
            cond,
            body: body_of(&body, referenced, proven, changed),
        },
        PreHirStmt::DoWhile { body, cond, origin } => PreHirStmt::DoWhile {
            origin,
            body: body_of(&body, referenced, proven, changed),
            cond,
        },
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            origin,
        } => PreHirStmt::For {
            origin,
            init,
            cond,
            update,
            body: body_of(&body, referenced, proven, changed),
        },
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            origin,
        } => PreHirStmt::Switch {
            origin,
            expr,
            cases: cases
                .into_iter()
                .map(|mut case| {
                    case.body = body_of(&case.body, referenced, proven, changed);
                    case
                })
                .collect(),
            default: body_of(&default, referenced, proven, changed),
        },
        other => other,
    }
}

/// Unwrap an `else` whose `then` arm cannot fall through.
///
/// ```text
/// if (c) { report(); exit(1); } else { work(); }   ->   if (c) { report(); exit(1); }
///                                                       work();
/// ```
///
/// Control reaches the `else` body exactly when `c` is false, and after the
/// `if` it reaches the following statements on that same condition alone --
/// the `then` arm never gets there. So lifting the arm out changes no path.
///
/// **Only an arm that leaves by a non-returning call qualifies, never one
/// that leaves by `return`.** The distinction is not stylistic. A CFG builder
/// reading the source cannot tell that `exit` does not come back, so it gives
/// that guard a fall-through edge into the tail -- the edge the `else` form
/// does not have, and the reason unwrapping recovers the source's shape. An
/// arm ending in `return` is modelled correctly as leaving, the source's own
/// `if`/`else` keeps the two arms as separate blocks, and lifting the arm out
/// merges it into whatever follows and *loses* a node. Measured: unwrapping
/// on `return` took `libacl/getfacl`'s `user_name` from an exact match to 3
/// (10 nodes down to 9) while fixing nothing.
///
/// This pairs with [`drop_unreachable_tails`] and neither is worth anything
/// alone. Measured on `bzip2`'s `copyFileName` against its published source
/// CFG: the emitted `else` plus the dead `return` behind `exit` scores 6;
/// removing either one by itself still scores 6; removing both scores 0,
/// which is what Ghidra emits for that function.
pub fn unwrap_else_after_diverging_then(body: Vec<PreHirStmt>) -> (Vec<PreHirStmt>, bool) {
    unwrap_else_after_diverging_then_with(body, ProvenNoReturn::NONE)
}

/// [`unwrap_else_after_diverging_then`], told which local calls never return.
pub fn unwrap_else_after_diverging_then_with(
    body: Vec<PreHirStmt>,
    proven: ProvenNoReturn<'_>,
) -> (Vec<PreHirStmt>, bool) {
    let mut changed = false;
    let mut out: Vec<PreHirStmt> = Vec::with_capacity(body.len());

    for stmt in body {
        let stmt = unwrap_recurse(stmt, proven, &mut changed);
        let PreHirStmt::If {
            cond,
            then_body,
            else_body,
            origin,
            ..
        } = stmt
        else {
            out.push(stmt);
            continue;
        };
        // An empty arm is a negated guard, not this shape.
        if then_body.is_empty() || else_body.is_empty() {
            out.push(PreHirStmt::If {
                origin,
                cond,
                then_body,
                else_body,
            });
            continue;
        }
        let leaves = |body: &std::rc::Rc<Vec<PreHirStmt>>| {
            body.last()
                .is_some_and(|last| is_diverging_call_with(last, proven))
        };
        // Whichever arm leaves is the guard; the other one is the tail that
        // belongs after the `if`. Structuring picks the condition's polarity
        // from the p-code, so the same source guard arrives either way round
        // -- bzip2's `bsPutBit` with the call in the `then` arm and its
        // `bsOpenReadStream` with the call in the `else`.
        let (guard_cond, guard_body, tail) = if leaves(&then_body) {
            (cond, then_body, else_body)
        } else if leaves(&else_body) {
            (negate_expr(cond), else_body, then_body)
        } else {
            out.push(PreHirStmt::If {
                origin,
                cond,
                then_body,
                else_body,
            });
            continue;
        };
        out.push(PreHirStmt::If {
            origin,
            cond: guard_cond,
            then_body: guard_body,
            else_body: std::rc::Rc::new(Vec::new()),
        });
        out.extend(tail.as_ref().iter().cloned());
        changed = true;
    }
    (out, changed)
}

fn unwrap_recurse(stmt: PreHirStmt, proven: ProvenNoReturn<'_>, changed: &mut bool) -> PreHirStmt {
    fn body_of(
        body: &std::rc::Rc<Vec<PreHirStmt>>,
        proven: ProvenNoReturn<'_>,
        changed: &mut bool,
    ) -> std::rc::Rc<Vec<PreHirStmt>> {
        let (next, did) = unwrap_else_after_diverging_then_with(body.as_ref().clone(), proven);
        *changed |= did;
        std::rc::Rc::new(next)
    }
    match stmt {
        PreHirStmt::Block(body) => PreHirStmt::Block(body_of(&body, proven, changed)),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            origin,
        } => PreHirStmt::If {
            origin,
            cond,
            then_body: body_of(&then_body, proven, changed),
            else_body: body_of(&else_body, proven, changed),
        },
        PreHirStmt::While { cond, body, origin } => PreHirStmt::While {
            origin,
            cond,
            body: body_of(&body, proven, changed),
        },
        PreHirStmt::DoWhile { body, cond, origin } => PreHirStmt::DoWhile {
            origin,
            body: body_of(&body, proven, changed),
            cond,
        },
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            origin,
        } => PreHirStmt::For {
            origin,
            init,
            cond,
            update,
            body: body_of(&body, proven, changed),
        },
        PreHirStmt::Switch {
            expr,
            mut cases,
            default,
            origin,
            ..
        } => {
            for case in &mut cases {
                case.body = body_of(&case.body, proven, changed);
            }
            PreHirStmt::Switch {
                origin,
                expr,
                cases,
                default: body_of(&default, proven, changed),
            }
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::rc::Rc;

    fn ret(v: i64) -> PreHirStmt {
        PreHirStmt::Return(
            Some(fission_midend_prehir::PreHirExpr::Const(
                v,
                fission_midend_core::ir::NirType::Int {
                    bits: 32,
                    signed: true,
                },
            )),
            Default::default(),
        )
    }
    fn assign() -> PreHirStmt {
        PreHirStmt::Expr(
            fission_midend_prehir::PreHirExpr::Var("x".into()),
            Default::default(),
        )
    }
    fn cond() -> fission_midend_prehir::PreHirExpr {
        fission_midend_prehir::PreHirExpr::Var("c".into())
    }
    fn if_both(then_s: Vec<PreHirStmt>, else_s: Vec<PreHirStmt>) -> PreHirStmt {
        PreHirStmt::If {
            origin: Default::default(),
            cond: cond(),
            then_body: Rc::new(then_s),
            else_body: Rc::new(else_s),
        }
    }
    fn run(body: Vec<PreHirStmt>) -> (Vec<PreHirStmt>, bool) {
        drop_unreachable_tails(body, &HashMap::default(), ProvenNoReturn::NONE)
    }

    /// The measured shape: both arms return, and the exit block follows anyway.
    #[test]
    fn drops_the_exit_block_behind_an_exhaustive_if() {
        let (out, changed) = run(vec![if_both(vec![ret(0)], vec![ret(1)]), ret(2)]);
        assert!(changed);
        assert_eq!(out.len(), 1);
    }

    /// One arm falling through is a path to the tail, so the tail stays.
    #[test]
    fn keeps_the_tail_when_an_arm_falls_through() {
        let (out, changed) = run(vec![if_both(vec![ret(0)], vec![assign()]), ret(2)]);
        assert!(!changed);
        assert_eq!(out.len(), 2);
    }

    /// An empty `else` is a fall-through path even though the `then` returns.
    #[test]
    fn an_empty_arm_is_a_path() {
        let (out, changed) = run(vec![if_both(vec![ret(0)], vec![]), ret(2)]);
        assert!(!changed);
        assert_eq!(out.len(), 2);
    }

    /// A loop is not proven to diverge without reasoning about its condition,
    /// which this deliberately does not do.
    #[test]
    fn a_loop_does_not_prove_divergence() {
        let (out, _) = run(vec![
            PreHirStmt::While {
                origin: Default::default(),
                cond: cond(),
                body: Rc::new(vec![assign()]),
            },
            ret(2),
        ]);
        assert_eq!(out.len(), 2);
    }

    /// Unreachable in statement order, reachable by a jump: C labels are
    /// function-scoped, so order alone never proves a tail dead.
    #[test]
    fn keeps_a_tail_something_still_jumps_to() {
        let mut referenced = HashMap::default();
        referenced.insert("L".to_string(), 1usize);
        let body = vec![
            if_both(vec![ret(0)], vec![ret(1)]),
            PreHirStmt::Label("L".into()),
            ret(2),
        ];
        let (out, _) = drop_unreachable_tails(body, &referenced, ProvenNoReturn::NONE);
        assert_eq!(out.len(), 3, "label target and its body must survive");
    }

    /// Nothing referenced the label, so the tail really is dead.
    #[test]
    fn drops_a_tail_whose_label_nothing_references() {
        let (out, changed) = run(vec![
            if_both(vec![ret(0)], vec![ret(1)]),
            PreHirStmt::Label("L".into()),
            ret(2),
        ]);
        assert!(changed);
        assert_eq!(out.len(), 1);
    }

    /// The same trim applies inside a nested body, not only at top level.
    #[test]
    fn trims_inside_a_nested_arm() {
        let inner = if_both(vec![ret(0)], vec![ret(1)]);
        let (out, changed) = run(vec![if_both(vec![inner, ret(9)], vec![assign()])]);
        assert!(changed);
        match &out[0] {
            PreHirStmt::If { then_body, .. } => assert_eq!(then_body.len(), 1),
            other => panic!("expected an if, got {other:?}"),
        }
    }

    fn call(target: &str) -> PreHirStmt {
        PreHirStmt::Expr(
            fission_midend_prehir::PreHirExpr::Call {
                origin: None,
                target: target.to_string(),
                args: Vec::new(),
                ty: fission_midend_core::ir::NirType::Unknown,
            },
            Default::default(),
        )
    }

    /// `exit` ends the path as surely as `return` does, so the `return` a
    /// lifter emits behind it is reachable by nothing.
    #[test]
    fn drops_a_return_behind_a_call_that_never_returns() {
        let (out, changed) = run(vec![call("exit"), ret(0)]);
        assert!(changed);
        assert_eq!(out.len(), 1);
    }

    /// An ordinary call returns, so what follows it is reachable.
    #[test]
    fn keeps_a_return_behind_an_ordinary_call() {
        let (out, changed) = run(vec![call("strncpy"), ret(0)]);
        assert!(!changed);
        assert_eq!(out.len(), 2);
    }

    /// The measured shape from `bzip2`'s `copyFileName`: a guard whose body
    /// leaves, with the function's real work sitting in an `else`.
    #[test]
    fn unwraps_an_else_behind_a_diverging_guard() {
        let (out, changed) = unwrap_else_after_diverging_then(vec![if_both(
            vec![call("exit")],
            vec![assign(), ret(0)],
        )]);
        assert!(changed);
        assert_eq!(out.len(), 3, "{out:?}");
        let PreHirStmt::If { else_body, .. } = &out[0] else {
            panic!("expected the guard to survive as an if");
        };
        assert!(else_body.is_empty());
    }

    /// An arm that leaves by `return` is modelled as leaving by any CFG
    /// builder, so the source's own `if`/`else` already keeps the two arms
    /// apart. Unwrapping it merges the arm into what follows and loses a
    /// node -- measured on `libacl/getfacl`'s `user_name`.
    #[test]
    fn keeps_an_else_whose_then_leaves_by_return() {
        let (out, changed) =
            unwrap_else_after_diverging_then(vec![if_both(vec![ret(1)], vec![assign()])]);
        assert!(!changed);
        assert_eq!(out.len(), 1);
    }

    /// A `then` arm that falls through is a real two-armed choice; unwrapping
    /// it would run the `else` body on both paths.
    #[test]
    fn keeps_an_else_whose_then_falls_through() {
        let (out, changed) =
            unwrap_else_after_diverging_then(vec![if_both(vec![assign()], vec![assign()])]);
        assert!(!changed);
        assert_eq!(out.len(), 1);
    }

    /// An empty `then` is a negated guard, not this shape.
    #[test]
    fn keeps_an_else_with_an_empty_then() {
        let (out, changed) =
            unwrap_else_after_diverging_then(vec![if_both(Vec::new(), vec![ret(0)])]);
        assert!(!changed);
        assert_eq!(out.len(), 1);
    }

    /// Nested bodies get the same treatment.
    #[test]
    fn unwraps_inside_a_loop_body() {
        let inner = if_both(vec![call("abort")], vec![assign()]);
        let (out, changed) = unwrap_else_after_diverging_then(vec![PreHirStmt::While {
            origin: Default::default(),
            cond: cond(),
            body: Rc::new(vec![inner]),
        }]);
        assert!(changed);
        let PreHirStmt::While { body, .. } = &out[0] else {
            panic!("shape changed");
        };
        assert_eq!(body.len(), 2, "{body:?}");
    }

    /// `error(1, ...)` leaves and `error(0, ...)` comes back, and a program may
    /// define an `error` of its own that always does, so neither the name nor
    /// the argument ends a path here: only the call the caller proved.
    #[test]
    fn only_a_proven_error_call_ends_the_path() {
        let status = fission_midend_core::ir::NirType::Int {
            bits: 32,
            signed: true,
        };
        let error_at = |instruction_address: u64| {
            PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: Some(fission_midend_core::ir::CallOrigin {
                        instruction_address,
                        pcode_sequence: 0,
                    }),
                    target: "error".to_string(),
                    args: vec![PreHirExpr::Const(1, status.clone())],
                    ty: fission_midend_core::ir::NirType::Unknown,
                },
                Default::default(),
            )
        };
        let proven = ProvenNoReturn {
            call_site: &|address| address == 0x1010,
            ..ProvenNoReturn::NONE
        };
        let run = |body| drop_unreachable_tails(body, &HashMap::default(), proven);

        let (out, changed) = run(vec![error_at(0x1010), ret(0)]);
        assert!(changed);
        assert_eq!(out.len(), 1, "{out:?}");

        let (out, changed) = run(vec![error_at(0x2020), assign(), ret(0)]);
        assert!(!changed);
        assert_eq!(out.len(), 3, "{out:?}");

        // The same call is what lets the `else` unwrap.
        let arms = |address| vec![if_both(vec![error_at(address)], vec![assign()])];
        let (out, _) = unwrap_else_after_diverging_then_with(arms(0x1010), proven);
        assert_eq!(out.len(), 2, "{out:?}");
        let (out, _) = unwrap_else_after_diverging_then_with(arms(0x2020), proven);
        assert_eq!(out.len(), 1, "{out:?}");
    }
}
