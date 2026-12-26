use super::{HirExpr, HirFunction};
use crate::names::{NameSite, for_each_name_mut};

/// `true` for names produced by earlier pipeline stages as generic
/// placeholders -- the only ones semantic naming is allowed to touch.
/// Anything else (a DWARF-sourced name, an earlier semantic-naming rename,
/// a name a user supplied) is left alone.
pub(super) fn is_renamable_temp_name(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("param_") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit());
    }
    for prefix in ["uVar", "iVar", "xVar", "bVar"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
        }
    }
    false
}

/// Peel `Cast` to find the underlying variable name, if any -- mirrors how
/// materialize/normalize already treat a cast of a variable as still
/// "being" that variable for pattern-matching purposes.
pub(super) fn as_var(expr: &HirExpr) -> Option<&str> {
    match expr {
        HirExpr::Var(name) => Some(name.as_str()),
        HirExpr::Cast { expr, .. } => as_var(expr),
        _ => None,
    }
}

/// Rename every occurrence of variable `old` to `new`: its binding (param or
/// local), any references inside binding `initializer` expressions, and every
/// read/write/address-of/va_start reference throughout the body. A pure
/// relabeling -- evaluation count, order, and side effects are unchanged (ADR 0011).
pub(super) fn rename_var_everywhere(func: &mut HirFunction, old: &str, new: &str) {
    for_each_name_mut(func, &mut |site, name| {
        if site == NameSite::Variable && name == old {
            *name = new.to_string();
        }
    });
}
