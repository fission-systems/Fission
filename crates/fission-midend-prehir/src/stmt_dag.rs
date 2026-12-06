//! Memo for walks over the `PreHir` statement graph.
//!
//! Structuring duplicates a tail by cloning the `Rc` that owns a body, not the
//! statements inside it, so what the printer renders as a tree is in memory a
//! DAG with heavy sharing. A walker that recurses without remembering where it
//! has been pays once per *path* instead of once per node.
//!
//! Measured on `openssh-portable` `ssh` `main`, inside one call:
//!
//! ```text
//! paths walked   61,040,505
//! real statements     6,409      -> 9,524x, and up to 19,664x on other calls
//! ```
//!
//! That multiplier, not the size of the function, is why `main` never
//! finished: 1,480 functions in that binary, and this one consumed the whole
//! hour the other 1,479 shared.
//!
//! Every walk memoised here answers a question about a statement alone, so
//! keying on the statement's address collapses the walk back onto the DAG and
//! leaves each answer unchanged. Addresses are unique among live statements
//! and stable for the length of one walk, which is all a memo lives for --
//! each public entry point allocates its own and drops it on return.

use crate::PreHirStmt;

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::rc::Rc;

/// Answers already computed in this walk, keyed by statement address or shared body pointer.
pub type StmtMemo<V> = std::collections::HashMap<usize, V, rustc_hash::FxBuildHasher>;

/// The memo key for a statement: its address.
#[inline]
pub fn stmt_key(stmt: &PreHirStmt) -> usize {
    stmt as *const PreHirStmt as usize
}

/// Memo key for a shared `Rc<Vec<PreHirStmt>>` body, or `None` when unshared.
///
/// DAG sharing in `PreHir` happens exclusively via cloned `Rc<Vec<PreHirStmt>>`
/// handles, so unshared bodies (`Rc::strong_count(body) <= 1`) can be walked
/// directly without hash probes or per-node map allocations.
#[inline]
pub fn shared_body_key(body: &Rc<Vec<PreHirStmt>>) -> Option<usize> {
    (Rc::strong_count(body) > 1).then_some(Rc::as_ptr(body) as usize)
}

/// Evaluates an integer summary over a `Rc<Vec<PreHirStmt>>` body,
/// consulting and updating `memo` only when `body` has multiple owners.
#[inline]
pub fn memo_shared_body_usize<'a, F>(
    body: &'a Rc<Vec<PreHirStmt>>,
    memo: &mut StmtMemo<usize>,
    eval_slice: F,
) -> usize
where
    F: FnOnce(&'a [PreHirStmt], &mut StmtMemo<usize>) -> usize,
{
    let Some(key) = shared_body_key(body) else {
        return eval_slice(body.as_slice(), memo);
    };
    if let Some(&cached) = memo.get(&key) {
        return cached;
    }
    let answer = eval_slice(body.as_slice(), memo);
    memo.insert(key, answer);
    answer
}

/// Accumulates label/variable count maps over a `Rc<Vec<PreHirStmt>>` body,
/// allocating and caching a local summary only when `body` is actually shared.
#[inline]
pub fn memo_shared_body_counts<'a, S, F>(
    body: &'a Rc<Vec<PreHirStmt>>,
    out: &mut HashMap<&'a str, usize, S>,
    memo: &mut StmtMemo<HashMap<&'a str, usize, S>>,
    visit_slice: F,
) where
    S: BuildHasher + Default,
    F: FnOnce(
        &'a [PreHirStmt],
        &mut HashMap<&'a str, usize, S>,
        &mut StmtMemo<HashMap<&'a str, usize, S>>,
    ),
{
    let Some(key) = shared_body_key(body) else {
        visit_slice(body.as_slice(), out, memo);
        return;
    };
    if let Some(cached) = memo.get(&key) {
        for (name, n) in cached {
            *out.entry(name).or_insert(0) += n;
        }
        return;
    }
    let mut local: HashMap<&'a str, usize, S> = HashMap::default();
    visit_slice(body.as_slice(), &mut local, memo);
    for (name, n) in &local {
        *out.entry(name).or_insert(0) += n;
    }
    memo.insert(key, local);
}

/// Statements the body expands to when printed, counting a shared subtree
/// once per parent that names it -- which is once per time it is emitted.
///
/// Computed over the DAG, so it is cheap even when the expansion is not: the
/// number this returns can be astronomically larger than the memory the body
/// occupies, and telling those two apart is the whole point of having it.
/// Saturating, so a body past `usize` does not wrap into a small number.
pub fn expanded_stmt_count(body: &[PreHirStmt]) -> usize {
    let mut memo: StmtMemo<usize> = Default::default();
    expanded_slice(body, &mut memo)
}

fn expanded_slice(body: &[PreHirStmt], memo: &mut StmtMemo<usize>) -> usize {
    let mut total = 0usize;
    for stmt in body {
        total = total.saturating_add(expanded_of(stmt, memo));
    }
    total
}

fn expanded_of(stmt: &PreHirStmt, memo: &mut StmtMemo<usize>) -> usize {
    let mut total = 1usize;
    match stmt {
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            total = total.saturating_add(memo_shared_body_usize(then_body, memo, expanded_slice));
            total = total.saturating_add(memo_shared_body_usize(else_body, memo, expanded_slice));
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => {
            total = total.saturating_add(memo_shared_body_usize(body, memo, expanded_slice));
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                total =
                    total.saturating_add(memo_shared_body_usize(&case.body, memo, expanded_slice));
            }
            total = total.saturating_add(memo_shared_body_usize(default, memo, expanded_slice));
        }
        _ => {}
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PreHirExpr;
    use std::rc::Rc;

    /// `levels` nested `if`s where both arms name the *same* body, which is how
    /// a collapse tier shares a tail between two branches. Printed, that is
    /// `2^(levels+1) - 1` statements; stored, it is `levels + 1`.
    fn both_arms_share_one_body(levels: usize) -> Vec<PreHirStmt> {
        let mut body = vec![PreHirStmt::Goto("L".to_string())];
        for _ in 0..levels {
            let shared = Rc::new(body);
            body = vec![PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("c".to_string()),
                then_body: Rc::clone(&shared),
                else_body: shared,
            }];
        }
        body
    }

    #[test]
    fn a_shared_body_prints_once_per_parent_that_names_it() {
        // Twenty levels is 2,097,151 printed statements held in 21, and a
        // walk that does not memoise never returns from it. Both facts are the
        // point: the count must be over paths, and reaching it must not be.
        assert_eq!(
            expanded_stmt_count(&both_arms_share_one_body(20)),
            (1 << 21) - 1
        );
    }

    #[test]
    fn expansion_and_storage_agree_only_when_nothing_is_shared() {
        // No `Rc` is cloned here, so every statement has exactly one parent and
        // the expansion is just the statement count -- the case that made this
        // bug invisible for as long as it was.
        let body = vec![
            PreHirStmt::Goto("a".to_string()),
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("c".to_string()),
                then_body: Rc::new(vec![PreHirStmt::Goto("b".to_string())]),
                else_body: Rc::new(vec![PreHirStmt::Goto("c".to_string())]),
            },
        ];
        assert_eq!(expanded_stmt_count(&body), 4);
    }

    #[test]
    fn a_body_past_usize_saturates_rather_than_wrapping() {
        // The ceiling that consumes this must not be talked under by an
        // expansion so large it wraps to a small number.
        assert_eq!(
            expanded_stmt_count(&both_arms_share_one_body(200)),
            usize::MAX
        );
    }

    #[test]
    fn mixed_unshared_prefix_and_shared_tail_match_expansion() {
        let shared_tail = Rc::new(both_arms_share_one_body(4));
        let body = vec![
            PreHirStmt::Block(Rc::new(vec![
                PreHirStmt::Goto("x".to_string()),
                PreHirStmt::Break,
            ])),
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("flag".to_string()),
                then_body: Rc::clone(&shared_tail),
                else_body: shared_tail,
            },
        ];
        // Block(1) + Goto(1) + Break(1) + If(1) + 2 * ((1 << 5) - 1) = 4 + 62 = 66
        assert_eq!(expanded_stmt_count(&body), 66);
    }
}
