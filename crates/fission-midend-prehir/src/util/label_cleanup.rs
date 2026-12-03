//! Pure HIR label cleanup shared by normalize and structuring.

use crate::ir::{PreHirStmt, PreHirSwitchCase};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

pub fn cleanup_redundant_labels(
    body: Vec<PreHirStmt>,
    global_refs: Option<&HashSet<String>>,
) -> Vec<PreHirStmt> {
    cleanup_redundant_labels_reporting(body, global_refs).0
}

/// As [`cleanup_redundant_labels`], and also reports whether anything changed.
///
/// Callers drive a fixpoint on that answer and used to get it by cloning the
/// body, cleaning, and comparing the two deeply -- three full traversals per
/// call, on every nested body, on every pass. Cleanup already knows: the only
/// mutations it makes are rewriting a label through an alias and dropping a
/// label statement.
pub fn cleanup_redundant_labels_reporting(
    body: Vec<PreHirStmt>,
    global_refs: Option<&HashSet<String>>,
) -> (Vec<PreHirStmt>, bool) {
    let mut aliases = adjacent_label_aliases(&body);
    if let Some(referenced) = global_refs {
        // Recursive callers clean one nested statement list at a time.  They
        // cannot rewrite gotos in sibling or parent lists, so a label that is
        // referenced elsewhere in the function must not be folded into an
        // adjacent local alias here.
        aliases.retain(|alias, _| !referenced.contains(alias));
    }
    // `rewrite_stmt_labels` deep-copies the whole subtree (`Rc::unwrap_or_clone`
    // at every nesting level), so running it with nothing to rewrite is a full
    // clone for no change. Cleanup is called per normalize pass and recurses
    // into every nested body, so on a large function those identity copies are
    // most of the work: `openssh-portable/ssh`'s `main` (1,606 block lowerings)
    // spent its time in here, not in lowering.
    let mut changed = false;
    let body = if aliases.is_empty() {
        body
    } else {
        rewrite_stmt_labels(body, &aliases, &mut changed)
    };
    let local_refs = if global_refs.is_none() {
        Some(collect_referenced_labels(&body))
    } else {
        None
    };
    let referenced = global_refs.unwrap_or_else(|| local_refs.as_ref().unwrap());
    let mut cleaned = Vec::with_capacity(body.len());
    let mut seen_labels = HashSet::new();

    for stmt in body {
        match stmt {
            PreHirStmt::Label(label) => {
                if !seen_labels.insert(label.clone()) {
                    changed = true;
                    continue;
                }
                if cleaned.is_empty() || referenced.contains(&label) {
                    cleaned.push(PreHirStmt::Label(label));
                } else {
                    changed = true;
                }
            }
            other => cleaned.push(other),
        }
    }

    (cleaned, changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_preserves_adjacent_alias_referenced_outside_current_body() {
        let body = vec![
            PreHirStmt::Return(None, Default::default()),
            PreHirStmt::Label("dream_L9".to_string()),
            PreHirStmt::Label("block_401000".to_string()),
            PreHirStmt::Return(None, Default::default()),
        ];
        let global_refs = HashSet::from(["dream_L9".to_string()]);

        let cleaned = cleanup_redundant_labels(body, Some(&global_refs));

        assert!(cleaned.contains(&PreHirStmt::Label("dream_L9".to_string())));
        assert!(!cleaned.contains(&PreHirStmt::Label("block_401000".to_string())));
    }
}

fn adjacent_label_aliases(body: &[PreHirStmt]) -> HashMap<String, String> {
    let mut aliases = HashMap::new();
    let mut idx = 0usize;
    while idx < body.len() {
        let PreHirStmt::Label(_) = &body[idx] else {
            idx += 1;
            continue;
        };
        let start = idx;
        while idx + 1 < body.len() && matches!(body[idx + 1], PreHirStmt::Label(_)) {
            idx += 1;
        }
        if idx > start {
            let PreHirStmt::Label(canonical) = &body[idx] else {
                unreachable!();
            };
            for alias_idx in start..idx {
                let PreHirStmt::Label(alias) = &body[alias_idx] else {
                    unreachable!();
                };
                aliases.insert(alias.clone(), canonical.clone());
            }
        }
        idx += 1;
    }
    aliases
}

fn canonicalize_label(label: &str, aliases: &HashMap<String, String>) -> String {
    let mut current = label.to_string();
    let mut seen = HashSet::new();
    while let Some(next) = aliases.get(&current) {
        if !seen.insert(current.clone()) {
            break;
        }
        current = next.clone();
    }
    current
}

fn rewrite_stmt_labels(
    body: Vec<PreHirStmt>,
    aliases: &HashMap<String, String>,
    changed: &mut bool,
) -> Vec<PreHirStmt> {
    body.into_iter()
        .map(|stmt| rewrite_stmt_label(stmt, aliases, changed))
        .collect()
}

fn rewrite_stmt_label(
    stmt: PreHirStmt,
    aliases: &HashMap<String, String>,
    changed: &mut bool,
) -> PreHirStmt {
    match stmt {
        PreHirStmt::Block(body) => PreHirStmt::Block(Rc::new(rewrite_stmt_labels(
            Rc::unwrap_or_clone(body),
            aliases,
            changed,
        ))),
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
                .map(|case| PreHirSwitchCase {
                    values: case.values,
                    body: Rc::new(rewrite_stmt_labels(
                        Rc::unwrap_or_clone(case.body),
                        aliases,
                        changed,
                    )),
                })
                .collect(),
            default: Rc::new(rewrite_stmt_labels(
                Rc::unwrap_or_clone(default),
                aliases,
                changed,
            )),
        },
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            origin,
        } => PreHirStmt::If {
            origin,
            cond,
            then_body: Rc::new(rewrite_stmt_labels(
                Rc::unwrap_or_clone(then_body),
                aliases,
                changed,
            )),
            else_body: Rc::new(rewrite_stmt_labels(
                Rc::unwrap_or_clone(else_body),
                aliases,
                changed,
            )),
        },
        PreHirStmt::While { cond, body, origin } => PreHirStmt::While {
            origin,
            cond,
            body: Rc::new(rewrite_stmt_labels(
                Rc::unwrap_or_clone(body),
                aliases,
                changed,
            )),
        },
        PreHirStmt::DoWhile { body, cond, origin } => PreHirStmt::DoWhile {
            origin,
            body: Rc::new(rewrite_stmt_labels(
                Rc::unwrap_or_clone(body),
                aliases,
                changed,
            )),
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
            init: init.map(|s| {
                Box::new(
                    rewrite_stmt_labels(vec![*s], aliases, changed)
                        .into_iter()
                        .next()
                        .unwrap(),
                )
            }),
            cond,
            update: update.map(|s| {
                Box::new(
                    rewrite_stmt_labels(vec![*s], aliases, changed)
                        .into_iter()
                        .next()
                        .unwrap(),
                )
            }),
            body: Rc::new(rewrite_stmt_labels(
                Rc::unwrap_or_clone(body),
                aliases,
                changed,
            )),
        },
        PreHirStmt::Label(label) => {
            let canonical = canonicalize_label(&label, aliases);
            *changed |= canonical != label;
            PreHirStmt::Label(canonical)
        }
        PreHirStmt::Goto(label) => {
            let canonical = canonicalize_label(&label, aliases);
            *changed |= canonical != label;
            PreHirStmt::Goto(canonical)
        }
        other => other,
    }
}

pub fn collect_referenced_labels(body: &[PreHirStmt]) -> HashSet<String> {
    let mut referenced = HashSet::new();
    for stmt in body {
        collect_stmt_referenced_labels(stmt, &mut referenced);
    }
    referenced
}

fn collect_stmt_referenced_labels(stmt: &PreHirStmt, referenced: &mut HashSet<String>) {
    match stmt {
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => {
            for stmt in body.iter() {
                collect_stmt_referenced_labels(stmt, referenced);
            }
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                for stmt in case.body.iter() {
                    collect_stmt_referenced_labels(stmt, referenced);
                }
            }
            for stmt in default.iter() {
                collect_stmt_referenced_labels(stmt, referenced);
            }
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for stmt in then_body.iter() {
                collect_stmt_referenced_labels(stmt, referenced);
            }
            for stmt in else_body.iter() {
                collect_stmt_referenced_labels(stmt, referenced);
            }
        }
        PreHirStmt::Goto(label) => {
            referenced.insert(label.clone());
        }
        PreHirStmt::Assign { .. }
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Expr(_, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Return(_, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

pub fn collect_referenced_label_counts(body: &[PreHirStmt]) -> HashMap<String, usize> {
    // One memo for the whole body: the sharing is *between* top-level
    // statements as much as inside any one of them, so a memo scoped to a
    // single statement would rebuild the shared pool once per statement.
    let mut memo: crate::stmt_dag::StmtMemo<HashMap<&str, usize>> = Default::default();
    let mut borrowed: HashMap<&str, usize> = HashMap::default();
    for stmt in body {
        collect_stmt_referenced_label_counts_memo(stmt, &mut borrowed, &mut memo);
    }
    borrowed
        .into_iter()
        .map(|(label, n)| (label.to_string(), n))
        .collect()
}

fn collect_stmt_referenced_label_counts(stmt: &PreHirStmt, counts: &mut HashMap<String, usize>) {
    let mut memo: crate::stmt_dag::StmtMemo<HashMap<&str, usize>> = Default::default();
    let mut borrowed: HashMap<&str, usize> = HashMap::default();
    collect_stmt_referenced_label_counts_memo(stmt, &mut borrowed, &mut memo);
    for (label, n) in borrowed {
        *counts.entry(label.to_string()).or_insert(0) += n;
    }
}

/// Label references contributed by `stmt`, added into `counts`.
///
/// The bodies are `Rc`-shared, so this is a DAG walk -- see
/// [`crate::stmt_dag`]. A shared subtree really is emitted once per parent
/// that names it, so its references must be counted once per parent too: the
/// memo caches the subtree's *aggregate* and adds that aggregate on every
/// visit, which is the same total the naive walk produced, in DAG time rather
/// than path time. Keys stay borrowed until the caller converts them, because
/// cloning a `String` per label per merge was itself 80% of the walk.
fn collect_stmt_referenced_label_counts_memo<'a>(
    stmt: &'a PreHirStmt,
    counts: &mut HashMap<&'a str, usize>,
    memo: &mut crate::stmt_dag::StmtMemo<HashMap<&'a str, usize>>,
) {
    let key = crate::stmt_dag::stmt_key(stmt);
    if let Some(cached) = memo.get(&key) {
        for (label, n) in cached {
            *counts.entry(label).or_insert(0) += n;
        }
        return;
    }
    let mut local: HashMap<&'a str, usize> = HashMap::default();
    collect_stmt_referenced_label_counts_uncached(stmt, &mut local, memo);
    for (label, n) in &local {
        *counts.entry(label).or_insert(0) += n;
    }
    memo.insert(key, local);
}

fn collect_stmt_referenced_label_counts_uncached<'a>(
    stmt: &'a PreHirStmt,
    counts: &mut HashMap<&'a str, usize>,
    memo: &mut crate::stmt_dag::StmtMemo<HashMap<&'a str, usize>>,
) {
    match stmt {
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => {
            for stmt in body.iter() {
                collect_stmt_referenced_label_counts_memo(stmt, counts, memo);
            }
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                for stmt in case.body.iter() {
                    collect_stmt_referenced_label_counts_memo(stmt, counts, memo);
                }
            }
            for stmt in default.iter() {
                collect_stmt_referenced_label_counts_memo(stmt, counts, memo);
            }
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for stmt in then_body.iter() {
                collect_stmt_referenced_label_counts_memo(stmt, counts, memo);
            }
            for stmt in else_body.iter() {
                collect_stmt_referenced_label_counts_memo(stmt, counts, memo);
            }
        }
        PreHirStmt::Goto(label) => {
            *counts.entry(label.as_str()).or_insert(0) += 1;
        }
        _ => {}
    }
}
