//! Positional names for the variables nothing else named: parameters `a1`,
//! `a2`, ... by position and locals `v1`, `v2`, ... in declaration order.
//!
//! A relabelling under ADR 0011: declarations, reads, writes, `&name`, and
//! the variables spelled inside a call target change together, and nothing
//! else does. It runs last, after every pass that reads a name.

use std::collections::{BTreeMap, HashSet};

use fission_midend_core::ir::{HirFunction, NirBinding, sanitize_c_identifier};

use crate::names::{NameSite, for_each_name_mut};

/// What positional naming may not rename, and what it may not produce.
#[derive(Debug, Default)]
pub struct KeptNames {
    /// Parameters that keep their name, because a symbol, debug information or
    /// the user gave it.
    pub params: HashSet<String>,
    /// Locals that keep their name.
    pub locals: HashSet<String>,
    /// Names no variable may take although the tree may not spell them.
    pub reserved: HashSet<String>,
}

/// The positional names one function was given.
#[derive(Debug)]
pub struct PositionalNames {
    renames: BTreeMap<String, String>,
    taken: HashSet<String>,
    next_local: usize,
}

/// `true` when `name` has a spelling positional naming can produce, so a
/// file-scope name with it has to be reserved.
pub fn is_positional_name(name: &str) -> bool {
    let number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    name.strip_prefix(['a', 'v'])
        .is_some_and(|rest| match rest.split_once('_') {
            Some((index, repeat)) => number(index) && number(repeat),
            None => number(rest),
        })
}

/// Rename every parameter and local of `func` that `kept` does not name.
///
/// No new name is one the function already spells for something else: a kept
/// variable, a global, a call target, a member, a label, a type or itself.
pub fn apply_positional_names(func: &mut HirFunction, kept: &KeptNames) -> PositionalNames {
    let mut names = PositionalNames {
        renames: BTreeMap::new(),
        taken: names_in_use(func, kept),
        next_local: 1,
    };
    for (position, binding) in func.params.iter().enumerate() {
        if !kept.params.contains(&binding.name) {
            names.name_param(&binding.name, position + 1);
        }
    }
    for binding in &func.locals {
        if !kept.locals.contains(&binding.name) {
            names.name_local(&binding.name);
        }
    }
    let renames = &names.renames;
    for_each_name_mut(func, &mut |site, name| match site {
        NameSite::Variable => {
            if let Some(new) = renames.get(name.as_str()) {
                name.clone_from(new);
            }
        }
        NameSite::CallTarget => rename_in_call_target(name, renames),
        NameSite::Global | NameSite::Field | NameSite::Label => {}
    });
    names
}

impl PositionalNames {
    /// Old name to new name, for every variable renamed so far.
    pub fn renames(&self) -> &BTreeMap<String, String> {
        &self.renames
    }

    /// The name of a local the printed tree no longer declares, numbered after
    /// the ones it does.
    pub fn name_local(&mut self, old: &str) -> &str {
        if !self.renames.contains_key(old) {
            let new = loop {
                let candidate = format!("v{}", self.next_local);
                self.next_local += 1;
                if self.taken.insert(candidate.clone()) {
                    break candidate;
                }
            };
            self.renames.insert(old.to_string(), new);
        }
        &self.renames[old]
    }

    fn name_param(&mut self, old: &str, position: usize) {
        let mut candidate = format!("a{position}");
        let mut repeat = 1;
        while !self.taken.insert(candidate.clone()) {
            repeat += 1;
            candidate = format!("a{position}_{repeat}");
        }
        self.renames.insert(old.to_string(), candidate);
    }
}

fn names_in_use(func: &mut HirFunction, kept: &KeptNames) -> HashSet<String> {
    let declared: HashSet<String> = bindings(func).map(|b| b.name.clone()).collect();
    let mut taken: HashSet<String> = kept
        .params
        .iter()
        .chain(&kept.locals)
        .chain(&kept.reserved)
        .cloned()
        .collect();
    // Reading a declared variable does not reserve its name: the name is free
    // once the variable has its new one.
    let mut reserve = |text: &str, reads_variables: bool| {
        for (from, to, is_variable) in identifiers(text) {
            let word = &text[from..to];
            if !(reads_variables && is_variable && declared.contains(word)) {
                taken.insert(word.to_string());
            }
        }
        if !(reads_variables && declared.contains(text)) {
            taken.insert(sanitize_c_identifier(text));
        }
    };
    reserve(&func.name, false);
    if let Some(ty) = &func.surface_return_type_name {
        reserve(ty, false);
    }
    for ty in bindings(func).filter_map(|b| b.surface_type_name.as_deref()) {
        reserve(ty, false);
    }
    for_each_name_mut(func, &mut |site, name| match site {
        NameSite::Variable => {
            if !declared.contains(name.as_str()) {
                reserve(name, false);
            }
        }
        NameSite::CallTarget => {
            let through_variable =
                declared.contains(name.as_str()) || name.starts_with("((code *)");
            reserve(name, through_variable);
        }
        NameSite::Global | NameSite::Field | NameSite::Label => reserve(name, false),
    });
    taken
}

fn bindings(func: &HirFunction) -> impl Iterator<Item = &NirBinding> {
    func.params.iter().chain(&func.locals)
}

/// A target is a function name, the name of a variable called through, or
/// `((code *)expr)` with the expression already printed.
fn rename_in_call_target(target: &mut String, renames: &BTreeMap<String, String>) {
    if let Some(new) = renames.get(target.as_str()) {
        target.clone_from(new);
        return;
    }
    if !target.starts_with("((code *)") {
        return;
    }
    let mut out = String::with_capacity(target.len());
    let mut copied = 0;
    for (start, end, is_variable) in identifiers(target) {
        if is_variable && let Some(new) = renames.get(&target[start..end]) {
            out.push_str(&target[copied..start]);
            out.push_str(new);
            copied = end;
        }
    }
    out.push_str(&target[copied..]);
    *target = out;
}

/// The byte range of every C identifier in `text` outside quoted literals, and
/// whether it can name a variable (a member or a `struct` tag cannot).
fn identifiers(text: &str) -> Vec<(usize, usize, bool)> {
    let bytes = text.as_bytes();
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut found: Vec<(usize, usize, bool)> = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if byte == b'"' || byte == b'\'' {
            at += 1;
            while at < bytes.len() && bytes[at] != byte {
                at += if bytes[at] == b'\\' { 2 } else { 1 };
            }
            at += 1;
        } else if word(byte) {
            let start = at;
            while at < bytes.len() && word(bytes[at]) {
                at += 1;
            }
            if byte.is_ascii_digit() {
                continue;
            }
            let before = text[..start].trim_end();
            let member = before.ends_with('.') || before.ends_with("->");
            let tag = found.last().is_some_and(|&(from, to, _)| {
                matches!(&text[from..to], "struct" | "union" | "enum")
                    && text[to..start].trim().is_empty()
            });
            found.push((start, at, !member && !tag));
        } else {
            at += 1;
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_midend_core::ir::{HirExpr, HirLValue, HirStmt, NirType};

    fn binding(name: &str) -> NirBinding {
        NirBinding {
            name: name.into(),
            ty: NirType::Unknown,
            surface_type_name: None,
            origin: None,
            initializer: None,
        }
    }

    fn var(name: &str) -> HirExpr {
        HirExpr::Var(name.into())
    }

    fn assign(lhs: &str, rhs: HirExpr) -> HirStmt {
        HirStmt::Assign {
            lhs: HirLValue::Var(lhs.into()),
            rhs,
            origin: Default::default(),
        }
    }

    fn call(target: &str, args: Vec<HirExpr>) -> HirStmt {
        HirStmt::Expr(
            HirExpr::Call {
                origin: None,
                target: target.into(),
                args,
                ty: NirType::Unknown,
            },
            Default::default(),
        )
    }

    fn function(params: &[&str], locals: &[&str], body: Vec<HirStmt>) -> HirFunction {
        HirFunction {
            name: "f".into(),
            params: params.iter().map(|name| binding(name)).collect(),
            locals: locals.iter().map(|name| binding(name)).collect(),
            body,
            ..Default::default()
        }
    }

    fn declared(func: &HirFunction) -> Vec<&str> {
        bindings(func).map(|b| b.name.as_str()).collect()
    }

    fn kept(params: &[&str], locals: &[&str], reserved: &[&str]) -> KeptNames {
        let set = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
        KeptNames {
            params: set(params),
            locals: set(locals),
            reserved: set(reserved),
        }
    }

    #[test]
    fn parameters_are_numbered_by_position_and_locals_by_declaration() {
        let mut func = function(
            &["param_1", "argv", "param_3"],
            &["uVar7", "total", "local_1c"],
            vec![
                assign("uVar7", var("param_3")),
                assign("local_1c", HirExpr::AddressOfLocal("uVar7".into())),
                HirStmt::VaStart {
                    va_list: var("total"),
                    last_named_param: "param_3".into(),
                },
            ],
        );
        let names = apply_positional_names(&mut func, &kept(&["argv"], &["total"], &[]));
        assert_eq!(declared(&func), ["a1", "argv", "a3", "v1", "total", "v2"]);
        assert_eq!(
            func.body,
            vec![
                assign("v1", var("a3")),
                assign("v2", HirExpr::AddressOfLocal("v1".into())),
                HirStmt::VaStart {
                    va_list: var("total"),
                    last_named_param: "a3".into(),
                },
            ]
        );
        assert_eq!(names.renames().len(), 4);
        assert_eq!(names.renames()["local_1c"], "v2");
    }

    /// MIPS names registers `v0`, `v1`: the substitution is simultaneous, so
    /// an old name that is also a new one is not renamed twice.
    #[test]
    fn a_register_named_like_a_positional_name_is_substituted_once() {
        let mut func = function(&[], &["rax", "v1"], vec![assign("rax", var("v1"))]);
        apply_positional_names(&mut func, &KeptNames::default());
        assert_eq!(declared(&func), ["v1", "v2"]);
        assert_eq!(func.body, vec![assign("v1", var("v2"))]);
    }

    #[test]
    fn a_name_the_function_already_spells_is_skipped() {
        let mut func = function(
            &["param_1", "a1"],
            &["uVar1", "uVar2"],
            vec![
                assign("uVar1", HirExpr::AddressOfGlobal("v1".into())),
                call("v2", vec![var("param_1")]),
                HirStmt::Label("v3".into()),
                assign("uVar2", var("v4")),
            ],
        );
        apply_positional_names(&mut func, &kept(&["a1"], &[], &["v5"]));
        assert_eq!(declared(&func), ["a1_2", "a1", "v6", "v7"]);
    }

    #[test]
    fn variables_printed_inside_a_call_target_follow() {
        let mut func = function(
            &["param_1"],
            &["uVar1", "s8", "rax"],
            vec![
                call(
                    "((code *)(*(struct s8 *)(param_1 + 0x8)).uVar1)",
                    Vec::new(),
                ),
                call("uVar1", Vec::new()),
                call("((code *)uVar1)", vec![var("rax")]),
            ],
        );
        apply_positional_names(&mut func, &KeptNames::default());
        assert_eq!(
            func.body,
            vec![
                call("((code *)(*(struct s8 *)(a1 + 0x8)).uVar1)", Vec::new(),),
                call("v1", Vec::new()),
                call("((code *)v1)", vec![var("v3")]),
            ]
        );
    }

    #[test]
    fn an_undeclared_local_is_numbered_after_the_printed_ones() {
        let mut func = function(&["param_1"], &["uVar1"], Vec::new());
        let mut names = apply_positional_names(&mut func, &kept(&[], &[], &["v2"]));
        assert_eq!(names.name_local("uVar9"), "v3");
        assert_eq!(names.name_local("uVar9"), "v3");
        assert_eq!(names.name_local("uVar1"), "v1");
    }

    #[test]
    fn positional_spellings() {
        for name in ["a1", "v12", "a3_2"] {
            assert!(is_positional_name(name), "{name}");
        }
        for name in ["a", "v", "argv", "a1b", "x1", "v_1"] {
            assert!(!is_positional_name(name), "{name}");
        }
    }
}
