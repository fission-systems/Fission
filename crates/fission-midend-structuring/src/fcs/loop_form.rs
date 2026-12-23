//! The statement a loop is written as.
//!
//! A plan knows one loop: its body again and again until something leaves it. C
//! has a place for a test in front of every round and one for a test behind it,
//! and a loop whose test is there is written that way. No test moves and none is
//! copied: it is the statement that stood in that place, asked the other way
//! round.

use std::rc::Rc;

use fission_midend_core::ir::{NirType, StmtOrigin};
use fission_midend_prehir::{PreHirExpr, PreHirStmt, negate_expr};

/// How a list of statements leaves the round of the loop it stands in.
#[derive(Clone, Copy, Default)]
struct Leaves {
    by_break: bool,
    by_continue: bool,
}

impl Leaves {
    fn of(list: &[PreHirStmt]) -> Leaves {
        let one = |stmt: &PreHirStmt| match stmt {
            PreHirStmt::Break => Leaves {
                by_break: true,
                by_continue: false,
            },
            PreHirStmt::Continue => Leaves {
                by_break: false,
                by_continue: true,
            },
            PreHirStmt::Block(body) => Leaves::of(body),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => Leaves::of(then_body).or(Leaves::of(else_body)),
            // A `break` in there leaves the `switch`.
            PreHirStmt::Switch { cases, default, .. } => {
                let arms = cases.iter().map(|case| Leaves::of(&case.body));
                Leaves {
                    by_break: false,
                    ..arms.fold(Leaves::of(default), Leaves::or)
                }
            }
            _ => Leaves::default(),
        };
        list.iter().map(one).fold(Leaves::default(), Leaves::or)
    }

    fn or(self, other: Leaves) -> Leaves {
        Leaves {
            by_break: self.by_break || other.by_break,
            by_continue: self.by_continue || other.by_continue,
        }
    }
}

/// `if (c) { ..; break; }` or `if (c) { ..; return x; }`, taken apart.
struct Test {
    /// The condition to go on.
    cond: PreHirExpr,
    origin: StmtOrigin,
    /// What happens on the way out, for the place behind the loop.
    out: Vec<PreHirStmt>,
}

impl Test {
    /// The test that `stmt` is. `rest` is the loop without it: with a `break` in
    /// there, what is behind the loop is not only on this way out.
    fn of(stmt: Option<&PreHirStmt>, rest: Leaves) -> Option<Test> {
        let PreHirStmt::If {
            cond,
            then_body,
            else_body,
            origin,
        } = stmt?
        else {
            return None;
        };
        let out = match then_body.as_slice() {
            [PreHirStmt::Break] => Vec::new(),
            [PreHirStmt::Return(..)] if !rest.by_break => then_body.to_vec(),
            _ => return None,
        };
        else_body.is_empty().then(|| Test {
            cond: negate_expr(cond.clone()),
            origin: *origin,
            out,
        })
    }
}

/// `while (1) { body }`, with a test of its own where `body` begins or ends
/// with one, and what then comes behind it.
///
/// A `continue` goes on with the first statement of the body. In front of that
/// stands the test of a `while`, which is that statement; at the end of a `do`
/// stands one that a `continue` would now ask for the first time.
pub(super) fn repeated(mut body: Vec<PreHirStmt>) -> Vec<PreHirStmt> {
    let first = Test::of(body.first(), Leaves::of(body.get(1..).unwrap_or_default()));
    if let Some(Test { cond, origin, out }) = first {
        body.remove(0);
        let test = PreHirStmt::While {
            cond,
            body: Rc::new(body),
            origin,
        };
        return [vec![test], out].concat();
    }
    let before = body.split_last().map(|(_, before)| Leaves::of(before));
    let before = before.filter(|leaves| !leaves.by_continue);
    let last = before.and_then(|leaves| Test::of(body.last(), leaves));
    if let Some(Test { cond, origin, out }) = last {
        body.pop();
        let test = PreHirStmt::DoWhile {
            body: Rc::new(body),
            cond,
            origin,
        };
        return [vec![test], out].concat();
    }
    vec![PreHirStmt::While {
        cond: PreHirExpr::Const(1, NirType::Bool),
        body: Rc::new(body),
        origin: StmtOrigin::NONE,
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn when(name: &str, then: PreHirStmt) -> PreHirStmt {
        PreHirStmt::If {
            cond: PreHirExpr::Var(name.into()),
            then_body: Rc::new(vec![then]),
            else_body: Rc::new(Vec::new()),
            origin: StmtOrigin::NONE,
        }
    }

    fn leave_if(name: &str) -> PreHirStmt {
        when(name, PreHirStmt::Break)
    }

    fn answer() -> PreHirStmt {
        PreHirStmt::Return(Some(PreHirExpr::Var("r".into())), StmtOrigin::NONE)
    }

    fn work() -> PreHirStmt {
        PreHirStmt::Expr(PreHirExpr::Var("x".into()), StmtOrigin::NONE)
    }

    fn go_on() -> PreHirExpr {
        negate_expr(PreHirExpr::Var("c".into()))
    }

    fn is_untested(list: &[PreHirStmt]) -> bool {
        matches!(list, [PreHirStmt::While { cond, .. }] if matches!(cond, PreHirExpr::Const(1, _)))
    }

    #[test]
    fn a_first_test_is_a_while() {
        let list = repeated(vec![leave_if("c"), work()]);
        let [PreHirStmt::While { cond, body, .. }] = list.as_slice() else {
            panic!("expected a while: {list:?}");
        };
        assert_eq!((cond, body.as_slice()), (&go_on(), &[work()][..]));
    }

    #[test]
    fn a_last_test_is_a_do_while() {
        let list = repeated(vec![work(), leave_if("c")]);
        let [PreHirStmt::DoWhile { cond, body, .. }] = list.as_slice() else {
            panic!("expected a do while: {list:?}");
        };
        assert_eq!((cond, body.as_slice()), (&go_on(), &[work()][..]));
    }

    /// The `return` moves behind the loop, where nothing else goes.
    #[test]
    fn a_test_that_returns_leaves_its_return_behind_the_loop() {
        let last = repeated(vec![work(), when("c", answer())]);
        assert!(matches!(&last[..], [PreHirStmt::DoWhile { .. }, out] if *out == answer()));
        let first = repeated(vec![when("c", answer()), work()]);
        assert!(matches!(&first[..], [PreHirStmt::While { .. }, out] if *out == answer()));
    }

    /// Behind the loop a `break` already goes on with something else.
    #[test]
    fn a_return_stays_when_the_loop_has_a_break() {
        let two = vec![work(), leave_if("d"), work(), when("c", answer())];
        assert!(is_untested(&repeated(two)));
        // That one is of the loop inside.
        let nested = repeated(vec![work(), leave_if("d"), work()]);
        let two = [nested, vec![when("c", answer())]].concat();
        assert!(matches!(
            &repeated(two)[..],
            [PreHirStmt::DoWhile { .. }, PreHirStmt::Return(..)]
        ));
    }

    /// `continue` starts the next round without the test at the end. One of a
    /// loop inside is not ours.
    #[test]
    fn a_continue_past_the_last_test_keeps_the_loop_as_it_is() {
        let skip = || when("d", PreHirStmt::Continue);
        assert!(is_untested(&repeated(vec![work(), skip(), leave_if("c")])));
        let nested = repeated(vec![skip(), work()]);
        let all = [nested, vec![leave_if("c")]].concat();
        assert!(matches!(&repeated(all)[..], [PreHirStmt::DoWhile { .. }]));
    }
}
