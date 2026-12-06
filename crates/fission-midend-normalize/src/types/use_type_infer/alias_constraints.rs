use super::constraints::UseConstraint;
use crate::prelude::*;
use crate::{HashMap, HashSet};

fn collect_copy_alias_sources<'a>(
    stmts: &'a [PreHirStmt],
    out: &mut HashMap<&'a str, HashSet<&'a str>>,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } => {
                let mut source = rhs;
                while let PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } = source {
                    source = expr.as_ref();
                }
                if let PreHirExpr::Var(source_name) = source {
                    if let Some(set) = out.get_mut(name.as_str()) {
                        set.insert(source_name.as_str());
                    } else {
                        let mut set = HashSet::default();
                        set.insert(source_name.as_str());
                        out.insert(name.as_str(), set);
                    }
                }
            }
            PreHirStmt::Block(body) | PreHirStmt::While { body, .. } => {
                collect_copy_alias_sources(body, out);
            }
            PreHirStmt::DoWhile { body, .. } => collect_copy_alias_sources(body, out),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_copy_alias_sources(then_body, out);
                collect_copy_alias_sources(else_body, out);
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    collect_copy_alias_sources(std::slice::from_ref(init), out);
                }
                if let Some(update) = update {
                    collect_copy_alias_sources(std::slice::from_ref(update), out);
                }
                collect_copy_alias_sources(body, out);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_copy_alias_sources(&case.body, out);
                }
                collect_copy_alias_sources(default, out);
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

pub(super) fn propagate_logical_shift_constraints_through_aliases(
    stmts: &[PreHirStmt],
    constraints: &mut HashMap<String, Vec<UseConstraint>>,
) {
    let mut work: Vec<(String, u32, bool)> = Vec::new();
    for (name, items) in constraints.iter() {
        for item in items {
            match item {
                UseConstraint::LogicalShiftUnsigned { bits } => {
                    work.push((name.clone(), *bits, false));
                }
                UseConstraint::LogicalShiftViewUnsigned { bits } => {
                    work.push((name.clone(), *bits, true));
                }
                _ => {}
            }
        }
    }
    if work.is_empty() {
        return;
    }

    let mut aliases = HashMap::default();
    collect_copy_alias_sources(stmts, &mut aliases);
    if aliases.is_empty() {
        return;
    }

    let mut seen: HashSet<(String, u32, bool)> = HashSet::default();
    while let Some((name, bits, via_view)) = work.pop() {
        if !seen.insert((name.clone(), bits, via_view)) {
            continue;
        }
        let Some(sources) = aliases.get(name.as_str()) else {
            continue;
        };
        for &source in sources {
            let constraint = if via_view {
                UseConstraint::LogicalShiftViewUnsigned { bits }
            } else {
                UseConstraint::LogicalShiftUnsigned { bits }
            };
            if let Some(items) = constraints.get_mut(source) {
                items.push(constraint);
            } else {
                constraints.insert(source.to_owned(), vec![constraint]);
            }
            work.push((source.to_owned(), bits, via_view));
        }
    }
}
