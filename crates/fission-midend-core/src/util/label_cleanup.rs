//! Pure HIR label cleanup shared by normalize and structuring.

use crate::ir::{HirStmt, HirSwitchCase};
use std::collections::{HashMap, HashSet};

pub fn cleanup_redundant_labels(
    body: Vec<HirStmt>,
    global_refs: Option<&HashSet<String>>,
) -> Vec<HirStmt> {
    let mut aliases = adjacent_label_aliases(&body);
    if let Some(referenced) = global_refs {
        // Recursive callers clean one nested statement list at a time.  They
        // cannot rewrite gotos in sibling or parent lists, so a label that is
        // referenced elsewhere in the function must not be folded into an
        // adjacent local alias here.
        aliases.retain(|alias, _| !referenced.contains(alias));
    }
    let body = rewrite_stmt_labels(body, &aliases);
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
            HirStmt::Label(label) => {
                if !seen_labels.insert(label.clone()) {
                    continue;
                }
                if referenced.contains(&label) {
                    cleaned.push(HirStmt::Label(label));
                }
            }
            other => cleaned.push(other),
        }
    }

    cleaned
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_preserves_adjacent_alias_referenced_outside_current_body() {
        let body = vec![
            HirStmt::Return(None, Default::default()),
            HirStmt::Label("dream_L9".to_string()),
            HirStmt::Label("block_401000".to_string()),
            HirStmt::Return(None, Default::default()),
        ];
        let global_refs = HashSet::from(["dream_L9".to_string()]);

        let cleaned = cleanup_redundant_labels(body, Some(&global_refs));

        assert!(cleaned.contains(&HirStmt::Label("dream_L9".to_string())));
        assert!(!cleaned.contains(&HirStmt::Label("block_401000".to_string())));
    }

    #[test]
    fn cleanup_prunes_unreferenced_leading_label() {
        let body = vec![
            HirStmt::Label("unreferenced_entry".to_string()),
            HirStmt::Return(None, Default::default()),
        ];
        let cleaned = cleanup_redundant_labels(body, None);
        assert_eq!(cleaned, vec![HirStmt::Return(None, Default::default())]);
    }

    #[test]
    fn collect_and_cleanup_preserve_labels_referenced_in_for_init_and_update() {
        let body = vec![
            HirStmt::For {
                origin: Default::default(),
                init: Some(Box::new(HirStmt::Goto("init_target".to_string()))),
                cond: None,
                update: Some(Box::new(HirStmt::Goto("update_target".to_string()))),
                body: vec![HirStmt::Break],
            },
            HirStmt::Label("init_target".to_string()),
            HirStmt::Label("update_target".to_string()),
            HirStmt::Return(None, Default::default()),
        ];
        let refs = collect_referenced_labels(&body);
        assert!(refs.contains("init_target"));
        assert!(refs.contains("update_target"));

        let counts = collect_referenced_label_counts(&body);
        assert_eq!(counts.get("init_target"), Some(&1));
        assert_eq!(counts.get("update_target"), Some(&1));

        let cleaned = cleanup_redundant_labels(body, None);
        assert!(cleaned.contains(&HirStmt::Label("update_target".to_string())));
    }
}

fn adjacent_label_aliases(body: &[HirStmt]) -> HashMap<String, String> {
    let mut aliases = HashMap::new();
    let mut idx = 0usize;
    while idx < body.len() {
        let HirStmt::Label(_) = &body[idx] else {
            idx += 1;
            continue;
        };
        let start = idx;
        while idx + 1 < body.len() && matches!(body[idx + 1], HirStmt::Label(_)) {
            idx += 1;
        }
        if idx > start {
            let HirStmt::Label(canonical) = &body[idx] else {
                unreachable!();
            };
            for alias_idx in start..idx {
                let HirStmt::Label(alias) = &body[alias_idx] else {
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

fn rewrite_stmt_labels(body: Vec<HirStmt>, aliases: &HashMap<String, String>) -> Vec<HirStmt> {
    body.into_iter()
        .map(|stmt| rewrite_stmt_label(stmt, aliases))
        .collect()
}

fn rewrite_stmt_label(stmt: HirStmt, aliases: &HashMap<String, String>) -> HirStmt {
    match stmt {
        HirStmt::Block(body) => HirStmt::Block(rewrite_stmt_labels(body, aliases)),
        HirStmt::Switch {
            expr,
            cases,
            default,
            origin,
        } => HirStmt::Switch {
            origin,
            expr,
            cases: cases
                .into_iter()
                .map(|case| HirSwitchCase {
                    values: case.values,
                    body: rewrite_stmt_labels(case.body, aliases),
                })
                .collect(),
            default: rewrite_stmt_labels(default, aliases),
        },
        HirStmt::If {
            cond,
            then_body,
            else_body,
            origin,
        } => HirStmt::If {
            origin,
            cond,
            then_body: rewrite_stmt_labels(then_body, aliases),
            else_body: rewrite_stmt_labels(else_body, aliases),
        },
        HirStmt::While { cond, body, origin } => HirStmt::While {
            origin,
            cond,
            body: rewrite_stmt_labels(body, aliases),
        },
        HirStmt::DoWhile { body, cond, origin } => HirStmt::DoWhile {
            origin,
            body: rewrite_stmt_labels(body, aliases),
            cond,
        },
        HirStmt::For {
            init,
            cond,
            update,
            body,
            origin,
        } => HirStmt::For {
            origin,
            init: init.map(|s| {
                Box::new(
                    rewrite_stmt_labels(vec![*s], aliases)
                        .into_iter()
                        .next()
                        .unwrap(),
                )
            }),
            cond,
            update: update.map(|s| {
                Box::new(
                    rewrite_stmt_labels(vec![*s], aliases)
                        .into_iter()
                        .next()
                        .unwrap(),
                )
            }),
            body: rewrite_stmt_labels(body, aliases),
        },
        HirStmt::Label(label) => HirStmt::Label(canonicalize_label(&label, aliases)),
        HirStmt::Goto(label) => HirStmt::Goto(canonicalize_label(&label, aliases)),
        other => other,
    }
}

pub fn collect_referenced_labels(body: &[HirStmt]) -> HashSet<String> {
    let mut referenced = HashSet::new();
    for stmt in body {
        collect_stmt_referenced_labels(stmt, &mut referenced);
    }
    referenced
}

fn collect_stmt_referenced_labels(stmt: &HirStmt, referenced: &mut HashSet<String>) {
    match stmt {
        HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
            for stmt in body {
                collect_stmt_referenced_labels(stmt, referenced);
            }
        }
        HirStmt::For {
            init, update, body, ..
        } => {
            if let Some(init) = init {
                collect_stmt_referenced_labels(init, referenced);
            }
            if let Some(update) = update {
                collect_stmt_referenced_labels(update, referenced);
            }
            for stmt in body {
                collect_stmt_referenced_labels(stmt, referenced);
            }
        }
        HirStmt::Switch { cases, default, .. } => {
            for case in cases {
                for stmt in &case.body {
                    collect_stmt_referenced_labels(stmt, referenced);
                }
            }
            for stmt in default {
                collect_stmt_referenced_labels(stmt, referenced);
            }
        }
        HirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for stmt in then_body {
                collect_stmt_referenced_labels(stmt, referenced);
            }
            for stmt in else_body {
                collect_stmt_referenced_labels(stmt, referenced);
            }
        }
        HirStmt::Goto(label) => {
            referenced.insert(label.clone());
        }
        HirStmt::Assign { .. }
        | HirStmt::VaStart { .. }
        | HirStmt::Expr(_, _)
        | HirStmt::Label(_)
        | HirStmt::Return(_, _)
        | HirStmt::Break
        | HirStmt::Continue => {}
    }
}

pub fn collect_referenced_label_counts(body: &[HirStmt]) -> HashMap<String, usize> {
    let mut counts = HashMap::new();
    for stmt in body {
        collect_stmt_referenced_label_counts(stmt, &mut counts);
    }
    counts
}

fn collect_stmt_referenced_label_counts(stmt: &HirStmt, counts: &mut HashMap<String, usize>) {
    match stmt {
        HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
            for stmt in body {
                collect_stmt_referenced_label_counts(stmt, counts);
            }
        }
        HirStmt::For {
            init, update, body, ..
        } => {
            if let Some(init) = init {
                collect_stmt_referenced_label_counts(init, counts);
            }
            if let Some(update) = update {
                collect_stmt_referenced_label_counts(update, counts);
            }
            for stmt in body {
                collect_stmt_referenced_label_counts(stmt, counts);
            }
        }
        HirStmt::Switch { cases, default, .. } => {
            for case in cases {
                for stmt in &case.body {
                    collect_stmt_referenced_label_counts(stmt, counts);
                }
            }
            for stmt in default {
                collect_stmt_referenced_label_counts(stmt, counts);
            }
        }
        HirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for stmt in then_body {
                collect_stmt_referenced_label_counts(stmt, counts);
            }
            for stmt in else_body {
                collect_stmt_referenced_label_counts(stmt, counts);
            }
        }
        HirStmt::Goto(label) => {
            *counts.entry(label.clone()).or_insert(0) += 1;
        }
        _ => {}
    }
}
