//! Positional names for the variables nothing else named: parameters `a1`,
//! `a2`, ... by position and locals `v1`, `v2`, ... in declaration order.
//!
//! A relabelling under ADR 0011: declarations, reads, writes, `&name`, and
//! the variables spelled inside a call target change together, and nothing
//! else does. It runs last, after every pass that reads a name.

use std::collections::{BTreeMap, HashSet};

use fission_midend_core::ir::{HirFunction, NirBinding, sanitize_c_identifier};

use crate::names::{NameSite, for_each_name_mut};

/// The variables positional naming leaves alone.
#[derive(Debug, Default)]
pub struct KeptNames {
    /// Parameters that keep their name, because a symbol, debug information or
    /// the user gave it.
    pub params: HashSet<String>,
    /// Locals that keep their name.
    pub locals: HashSet<String>,
}

/// The positional names one function was given.
pub struct PositionalNames<'a> {
    renames: BTreeMap<String, String>,
    taken: HashSet<String>,
    next_local: usize,
    is_file_scope: &'a dyn Fn(&str) -> bool,
    /// The functions the tree calls by name.
    callees: HashSet<String>,
}

/// Rename every parameter and local of `func` that `kept` does not name.
///
/// A variable spelled like a function or a file-scope object (a symbol named
/// like a register, say) keeps its name: the tree spells the two alike, so
/// renaming the variable would also rename a callee or a global it reads.
///
/// No new name is one the function already spells for something else (a kept
/// variable, a global, a call target, a member, a label, a type or itself),
/// nor one `is_file_scope` claims for a file-scope object the tree may not
/// spell.
pub fn apply_positional_names<'a>(
    func: &mut HirFunction,
    kept: &KeptNames,
    is_file_scope: &'a dyn Fn(&str) -> bool,
) -> PositionalNames<'a> {
    let mut names = PositionalNames {
        renames: BTreeMap::new(),
        taken: names_in_use(func, kept),
        next_local: 1,
        is_file_scope,
        callees: callees(func),
    };
    let params = func.params.iter().enumerate();
    for (position, binding) in params.filter(|(_, b)| !kept.params.contains(&b.name)) {
        names.name_param(&binding.name, position + 1);
    }
    for binding in func
        .locals
        .iter()
        .filter(|b| !kept.locals.contains(&b.name))
    {
        names.name_local(&binding.name);
    }
    rename_variables(func, &names.renames);
    names
}

/// Substitute `renames` for the variables of `func`, all at once: a name may
/// be both one variable's old name and another's new one.
pub fn rename_variables(func: &mut HirFunction, renames: &BTreeMap<String, String>) {
    for_each_name_mut(func, &mut |site, name| match site {
        NameSite::Variable => {
            if let Some(new) = renames.get(name.as_str()) {
                name.clone_from(new);
            }
        }
        NameSite::CallTarget => rename_in_call_target(name, renames),
        NameSite::Global | NameSite::Field | NameSite::Label => {}
    });
}

impl PositionalNames<'_> {
    /// Old name to new name, for every variable renamed so far.
    pub fn renames(&self) -> &BTreeMap<String, String> {
        &self.renames
    }

    /// The name of a local the printed tree no longer declares, numbered after
    /// the ones it does.
    pub fn name_local(&mut self, old: &str) -> String {
        if self.is_shared(old) {
            return old.to_string();
        }
        if !self.renames.contains_key(old) {
            let new = loop {
                let candidate = format!("v{}", self.next_local);
                self.next_local += 1;
                if self.claim(&candidate) {
                    break candidate;
                }
            };
            self.renames.insert(old.to_string(), new);
        }
        self.renames[old].clone()
    }

    /// Whether `name` is also a function's or a file-scope object's.
    fn is_shared(&self, name: &str) -> bool {
        (self.is_file_scope)(name) || self.callees.contains(name)
    }

    fn name_param(&mut self, old: &str, position: usize) {
        if self.is_shared(old) {
            return;
        }
        let mut candidate = format!("a{position}");
        let mut repeat = 1;
        while !self.claim(&candidate) {
            repeat += 1;
            candidate = format!("a{position}_{repeat}");
        }
        self.renames.insert(old.to_string(), candidate);
    }

    fn claim(&mut self, candidate: &str) -> bool {
        !(self.is_file_scope)(candidate) && self.taken.insert(candidate.to_string())
    }
}

fn names_in_use(func: &mut HirFunction, kept: &KeptNames) -> HashSet<String> {
    let declared: HashSet<String> = bindings(func).map(|b| b.name.clone()).collect();
    let nothing = HashSet::new();
    let mut taken: HashSet<String> = kept.params.iter().chain(&kept.locals).cloned().collect();
    let types = bindings(func).filter_map(|b| b.surface_type_name.as_deref());
    let spelled_outside_the_body = std::iter::once(func.name.as_str())
        .chain(func.surface_return_type_name.as_deref())
        .chain(types);
    for text in spelled_outside_the_body {
        reserve(&mut taken, text, &nothing);
    }
    for_each_name_mut(func, &mut |site, name| {
        // Reading a declared variable, by itself or inside a cast to call
        // through it, does not reserve its name: the name is free once the
        // variable has its new one.
        let freed = match site {
            NameSite::Variable if declared.contains(name.as_str()) => return,
            NameSite::CallTarget if is_cast_target(name) => &declared,
            _ => &nothing,
        };
        reserve(&mut taken, name, freed);
    });
    taken
}

/// Add to `taken` the identifiers `text` spells, and `text` itself as one,
/// except the variables in `freed`.
fn reserve(taken: &mut HashSet<String>, text: &str, freed: &HashSet<String>) {
    let words = identifiers(text)
        .into_iter()
        .map(|(from, to, is_variable)| (&text[from..to], is_variable))
        .filter(|&(word, is_variable)| !(is_variable && freed.contains(word)));
    taken.extend(words.map(|(word, _)| word.to_string()));
    if !freed.contains(text) {
        taken.insert(sanitize_c_identifier(text));
    }
}

fn bindings(func: &HirFunction) -> impl Iterator<Item = &NirBinding> {
    func.params.iter().chain(&func.locals)
}

/// A call through a value, with the expression already printed. Any other
/// target is a function's name: a call through a variable is never bare.
fn is_cast_target(target: &str) -> bool {
    target.starts_with("((code *)")
}

/// The functions `func` calls by name.
fn callees(func: &mut HirFunction) -> HashSet<String> {
    let mut found = HashSet::new();
    for_each_name_mut(func, &mut |site, name| {
        if site == NameSite::CallTarget && !is_cast_target(name) {
            found.insert(name.clone());
        }
    });
    found
}

/// Rename the variables a cast target spells; a function's name stays.
fn rename_in_call_target(target: &mut String, renames: &BTreeMap<String, String>) {
    if !is_cast_target(target) {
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
    let mut found: Vec<(usize, usize, bool)> = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if byte == b'"' || byte == b'\'' {
            at = after_literal(bytes, at);
        } else if is_word(byte) {
            let start = at;
            at = after_word(bytes, at);
            if !byte.is_ascii_digit() {
                found.push((start, at, can_name_variable(text, &found, start)));
            }
        } else {
            at += 1;
        }
    }
    found
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Where the word starting at `at` ends.
fn after_word(bytes: &[u8], at: usize) -> usize {
    bytes[at..]
        .iter()
        .position(|&byte| !is_word(byte))
        .map_or(bytes.len(), |length| at + length)
}

/// Past the closing quote of the literal opening at `at`.
fn after_literal(bytes: &[u8], at: usize) -> usize {
    let quote = bytes[at];
    let mut at = at + 1;
    while at < bytes.len() && bytes[at] != quote {
        at += if bytes[at] == b'\\' { 2 } else { 1 };
    }
    at + 1
}

/// A member and a `struct` tag are not variables. `earlier` holds the
/// identifiers before the one at `start`.
fn can_name_variable(text: &str, earlier: &[(usize, usize, bool)], start: usize) -> bool {
    let before = text[..start].trim_end();
    let member = before.ends_with('.') || before.ends_with("->");
    let tag = earlier.last().is_some_and(|&(from, to, _)| {
        matches!(&text[from..to], "struct" | "union" | "enum") && text[to..start].trim().is_empty()
    });
    !member && !tag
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

    fn kept(params: &[&str], locals: &[&str]) -> KeptNames {
        let set = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
        KeptNames {
            params: set(params),
            locals: set(locals),
        }
    }

    fn no_file_scope(_: &str) -> bool {
        false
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
        let names = apply_positional_names(&mut func, &kept(&["argv"], &["total"]), &no_file_scope);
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
        apply_positional_names(&mut func, &KeptNames::default(), &no_file_scope);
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
        apply_positional_names(&mut func, &kept(&["a1"], &[]), &|name| name == "v5");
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
                call("((code *)uVar1)", vec![var("rax")]),
            ],
        );
        apply_positional_names(&mut func, &KeptNames::default(), &no_file_scope);
        assert_eq!(
            func.body,
            vec![
                call("((code *)(*(struct s8 *)(a1 + 0x8)).uVar1)", Vec::new()),
                call("((code *)v1)", vec![var("v3")]),
            ]
        );
    }

    /// A binary may name its functions and globals like registers. The tree
    /// spells them as it spells the variables, so those names stay, and the
    /// callee and the global are still the ones named.
    #[test]
    fn a_variable_spelled_like_a_function_or_a_global_keeps_the_name() {
        let body = |param: &str, local: &str| {
            vec![call("r12", vec![var(param)]), assign(local, var("rbx"))]
        };
        let mut func = function(
            &["param_1"],
            &["r12", "rbx", "uVar1"],
            body("param_1", "uVar1"),
        );
        // `r12` is a callee the symbol table does not list, `rbx` a symbol.
        let file_scope = |name: &str| name == "rbx";
        let mut names = apply_positional_names(&mut func, &KeptNames::default(), &file_scope);
        assert_eq!(declared(&func), ["a1", "r12", "rbx", "v1"]);
        assert_eq!(func.body, body("a1", "v1"));
        assert_eq!(names.name_local("rbx"), "rbx");
        assert_eq!(names.name_local("r12"), "r12");

        // The printed copy is renamed by the same table, and no table renames
        // a callee.
        let renames = BTreeMap::from([("r12".to_string(), "v9".to_string())]);
        rename_variables(&mut func, &renames);
        assert_eq!(func.body, body("a1", "v1"));
    }

    #[test]
    fn an_undeclared_local_is_numbered_after_the_printed_ones() {
        let mut func = function(&["param_1"], &["uVar1"], Vec::new());
        let file_scope = |name: &str| name == "v2";
        let mut names = apply_positional_names(&mut func, &KeptNames::default(), &file_scope);
        assert_eq!(names.name_local("uVar9"), "v3");
        assert_eq!(names.name_local("uVar9"), "v3");
        assert_eq!(names.name_local("uVar1"), "v1");
    }
}
