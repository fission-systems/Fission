//! Split a register-named local into one variable per value web.
//!
//! The builder names a value after the register that holds it when it cannot
//! give it an SSA identity of its own -- most often a call result, which every
//! call in the function writes into the same return register. The emitted body
//! then reuses one name (`rax`, `x0`, `r0`, `eax`) for every value that ever
//! passed through that register, and a reader has to track which write each
//! read sees. Ghidra's HighVariable merge keeps two values under one name only
//! when a read can see both; this pass restores that rule on the emitted body.
//!
//! The rule is the classic web partition. Over a statement-level CFG of the
//! structured body (`cfg.rs`), every definition of the name is joined with
//! every other definition that reaches a common read. Each resulting web is a
//! variable of its own. The web that the function entry belongs to -- the
//! value the register held when the function was called, live wherever a read
//! is reachable from the entry without an intervening write -- keeps the
//! register name; every other web gets a fresh temporary name of the same
//! type.
//!
//! A register whose value the caller sees after the return (a callee-saved
//! register, per the calling convention) is also read by the function exit:
//! a write that reaches the exit -- the restore of a saved register -- joins
//! the entry web and keeps the register's name, so it stays the machine
//! state it is rather than a temporary nothing reads.
//!
//! Renaming the definitions and reads of disjoint webs is semantics-preserving
//! for a local whose storage is touched only by assignments that name it.
//! The pass therefore declines a name whose address is taken or that
//! `va_start` writes, and only considers builder temporaries (no parameter,
//! stack slot or global). The graph over-approximates control flow wherever
//! the structured shape leaves a successor open; extra edges only join webs.
//! A body over the node or work budget is left unchanged.
//!
//! A local's declaration initializer runs at the function entry, so a read
//! there sees the entry web: the register keeps its declaration while
//! another local's initializer names it.

mod cfg;
#[cfg(test)]
mod tests;

use crate::prelude::*;
use crate::{HashMap, HashSet};
use cfg::{ENTRY, NodeId, body_node_count, build_stmt_cfg, escaping_names, stmt_node_count};
use fission_midend_core::next_temp_name;

/// Largest expanded statement tree the pass builds a graph for.
const NODE_BUDGET: usize = 200_000;
/// Total node visits across every definition's reach walk.
const WORK_BUDGET: usize = 20_000_000;

/// What one function's split did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct VariableSplitStats {
    /// Register-named locals the pass looked at.
    pub candidates: usize,
    /// Of those, names that held more than one web or no entry value.
    pub split_names: usize,
    /// New variables introduced.
    pub new_variables: usize,
    /// The graph or the reach walk was over budget, or the body had a jump
    /// the graph does not model; nothing was changed.
    pub declined: bool,
}

#[derive(Debug, Clone)]
struct Rename {
    var: u32,
    use_name: Option<String>,
    def_name: Option<String>,
}

/// Split every register-named temporary of `func` into its value webs.
///
/// `is_storage_name` says whether a name is a hardware register's own name
/// (the register model's data, not a list kept here). `is_live_at_exit` says
/// whether the caller sees the register's value after the return (the
/// calling convention's data). `is_landing_pad` says which labels an
/// exception may enter from any call (the unwind table's data).
pub fn split_register_named_variable_webs(
    func: &mut PreHirFunction,
    is_storage_name: &dyn Fn(&str) -> bool,
    is_live_at_exit: &dyn Fn(&str) -> bool,
    is_landing_pad: &dyn Fn(&str) -> bool,
) -> VariableSplitStats {
    let mut stats = VariableSplitStats::default();
    let params: HashSet<&str> = func.params.iter().map(|p| p.name.as_str()).collect();
    let mut seen = HashMap::<&str, usize>::default();
    for local in &func.locals {
        *seen.entry(local.name.as_str()).or_default() += 1;
    }
    let mut escaping = HashSet::default();
    escaping_names(&func.body, &mut escaping);
    // Names a declaration initializer reads: evaluated at the entry, so they
    // read the entry web.
    let mut initializer_reads: HashSet<String> = HashSet::default();
    for local in func.locals.iter().chain(func.params.iter()) {
        if let Some(init) = &local.initializer {
            escaping_names(
                std::slice::from_ref(&PreHirStmt::Expr(init.clone(), Default::default())),
                &mut escaping,
            );
            let mut reads = Vec::new();
            cfg::expr_reads(init, &mut reads);
            initializer_reads.extend(reads.into_iter().map(str::to_string));
        }
    }
    let candidates: Vec<String> = func
        .locals
        .iter()
        .filter(|local| {
            local.is_temp_like()
                && is_storage_name(&local.name)
                && !params.contains(local.name.as_str())
                && seen.get(local.name.as_str()) == Some(&1)
                && !escaping.contains(&local.name)
        })
        .map(|local| local.name.clone())
        .collect();
    stats.candidates = candidates.len();
    if candidates.is_empty() {
        return stats;
    }
    let tracked: HashMap<String, u32> = candidates
        .iter()
        .enumerate()
        .map(|(id, name)| (name.clone(), id as u32))
        .collect();
    let live_at_exit: Vec<u32> = candidates
        .iter()
        .enumerate()
        .filter(|(_, name)| is_live_at_exit(name))
        .map(|(id, _)| id as u32)
        .collect();
    let Ok(graph) = build_stmt_cfg(
        &func.body,
        &tracked,
        &live_at_exit,
        is_landing_pad,
        NODE_BUDGET,
    ) else {
        stats.declined = true;
        return stats;
    };

    let mut used_names = all_names(func);
    let mut next_id = next_temp_seed(&used_names);
    let mut work = 0usize;
    let mut renames: BTreeMap<NodeId, Vec<Rename>> = BTreeMap::new();
    let mut new_bindings: Vec<(String, Vec<String>)> = Vec::new();
    let mut retired: HashSet<String> = HashSet::default();
    let node_count = graph.succ.len();
    let mut visited = vec![u32::MAX; node_count];
    let mut walk_id = 0u32;

    for (var, name) in candidates.iter().enumerate() {
        let var = var as u32;
        let mut defs: Vec<NodeId> = vec![ENTRY];
        defs.extend(
            (0..node_count as NodeId).filter(|&n| graph.access[n as usize].def == Some(var)),
        );
        let mut parent: Vec<usize> = (0..defs.len()).collect();
        // The first definition seen to reach each read; later ones are joined
        // with it.
        let mut reached_by: HashMap<NodeId, usize> = HashMap::default();
        for (index, &def) in defs.iter().enumerate() {
            walk_id += 1;
            let mut stack: Vec<NodeId> = graph.succ[def as usize].clone();
            while let Some(node) = stack.pop() {
                if visited[node as usize] == walk_id {
                    continue;
                }
                visited[node as usize] = walk_id;
                work += 1;
                if work > WORK_BUDGET {
                    stats = VariableSplitStats {
                        candidates: stats.candidates,
                        declined: true,
                        ..Default::default()
                    };
                    return stats;
                }
                let access = &graph.access[node as usize];
                if node == graph.exit && access.uses.contains(&var) {
                    // What the caller sees is the register's own value.
                    union(&mut parent, 0, index);
                } else if access.uses.contains(&var) {
                    match reached_by.get(&node) {
                        Some(&first) => union(&mut parent, first, index),
                        None => {
                            reached_by.insert(node, index);
                        }
                    }
                }
                if access.def != Some(var) {
                    stack.extend(graph.succ[node as usize].iter().copied());
                }
            }
        }
        let keep = find(&mut parent, 0);
        let roots: BTreeSet<usize> = (1..defs.len())
            .map(|index| find(&mut parent, index))
            .filter(|&root| root != keep)
            .collect();
        if roots.is_empty() {
            continue;
        }
        stats.split_names += 1;
        let ty = func
            .locals
            .iter()
            .find(|local| &local.name == name)
            .map(|local| local.ty.clone())
            .unwrap_or(NirType::Unknown);
        // Webs are named in the order of their first definition.
        let mut web_names: HashMap<usize, String> = HashMap::default();
        let mut fresh = Vec::new();
        for index in 1..defs.len() {
            let root = find(&mut parent, index);
            if root == keep || web_names.contains_key(&root) {
                continue;
            }
            let fresh_name = loop {
                let candidate = next_temp_name(&ty, &mut next_id);
                if used_names.insert(candidate.clone()) {
                    break candidate;
                }
            };
            fresh.push(fresh_name.clone());
            web_names.insert(root, fresh_name);
        }
        stats.new_variables += fresh.len();
        let mut original_still_named = initializer_reads.contains(name)
            || func
                .locals
                .iter()
                .any(|local| &local.name == name && local.initializer.is_some());
        // The exit node stands for no statement.
        for node in 0..graph.exit {
            let access = &graph.access[node as usize];
            let uses = access.uses.contains(&var);
            let defines = access.def == Some(var);
            if !uses && !defines {
                continue;
            }
            let use_name = if uses {
                match reached_by.get(&node) {
                    Some(&first) => web_names.get(&find(&mut parent, first)).cloned(),
                    None => None,
                }
            } else {
                None
            };
            let def_name = if defines {
                let index = defs
                    .binary_search(&node)
                    .expect("definition node is listed");
                web_names.get(&find(&mut parent, index)).cloned()
            } else {
                None
            };
            if (uses && use_name.is_none()) || (defines && def_name.is_none()) {
                original_still_named = true;
            }
            if use_name.is_some() || def_name.is_some() {
                renames.entry(node).or_default().push(Rename {
                    var,
                    use_name,
                    def_name,
                });
            }
        }
        if !original_still_named {
            retired.insert(name.clone());
        }
        new_bindings.push((name.clone(), fresh));
    }
    if renames.is_empty() {
        return stats;
    }

    let mut renamer = Renamer {
        next: 1,
        renames: &renames,
        names: &candidates,
    };
    renamer.body(&mut func.body);
    debug_assert_eq!(renamer.next, graph.exit);

    let mut locals = Vec::with_capacity(func.locals.len() + stats.new_variables);
    for local in std::mem::take(&mut func.locals) {
        let added = new_bindings
            .iter()
            .find(|(original, _)| original == &local.name)
            .map(|(_, fresh)| fresh.clone());
        let keep_original = !retired.contains(&local.name);
        if let Some(fresh) = added {
            for fresh_name in fresh {
                locals.push(PreHirBinding {
                    name: fresh_name,
                    ty: local.ty.clone(),
                    surface_type_name: local.surface_type_name.clone(),
                    origin: local.origin,
                    initializer: None,
                });
            }
        }
        if keep_original {
            locals.push(local);
        }
    }
    func.locals = locals;
    stats
}

fn find(parent: &mut [usize], mut index: usize) -> usize {
    while parent[index] != index {
        parent[index] = parent[parent[index]];
        index = parent[index];
    }
    index
}

/// Join two webs, keeping the smaller index as the root so the entry web
/// (index 0) always stays its own root.
fn union(parent: &mut [usize], left: usize, right: usize) {
    let (a, b) = (find(parent, left), find(parent, right));
    if a != b {
        let (root, child) = if a < b { (a, b) } else { (b, a) };
        parent[child] = root;
    }
}

/// Every identifier the function already spells, so a fresh name cannot
/// shadow a global, a callee or another local.
fn all_names(func: &PreHirFunction) -> HashSet<String> {
    fn stmts(body: &[PreHirStmt], out: &mut HashSet<String>) {
        for stmt in body {
            let mut reads = Vec::new();
            match stmt {
                PreHirStmt::Assign { lhs, rhs, .. } => {
                    match lhs {
                        PreHirLValue::Var(name) => {
                            out.insert(name.clone());
                        }
                        PreHirLValue::Deref { ptr, .. } => cfg::expr_reads(ptr, &mut reads),
                        PreHirLValue::Index { base, index, .. } => {
                            cfg::expr_reads(base, &mut reads);
                            cfg::expr_reads(index, &mut reads);
                        }
                        PreHirLValue::FieldAccess { base, .. } => cfg::expr_reads(base, &mut reads),
                    }
                    cfg::expr_reads(rhs, &mut reads);
                }
                PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
                    cfg::expr_reads(expr, &mut reads)
                }
                PreHirStmt::VaStart { va_list, .. } => cfg::expr_reads(va_list, &mut reads),
                PreHirStmt::Label(name) | PreHirStmt::Goto(name) => {
                    out.insert(name.clone());
                }
                PreHirStmt::Return(None, _) | PreHirStmt::Break | PreHirStmt::Continue => {}
                PreHirStmt::Block(body) => stmts(body, out),
                PreHirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    cfg::expr_reads(cond, &mut reads);
                    stmts(then_body, out);
                    stmts(else_body, out);
                }
                PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
                    cfg::expr_reads(cond, &mut reads);
                    stmts(body, out);
                }
                PreHirStmt::For {
                    init,
                    cond,
                    update,
                    body,
                    ..
                } => {
                    if let Some(init) = init {
                        stmts(std::slice::from_ref(init.as_ref()), out);
                    }
                    if let Some(cond) = cond {
                        cfg::expr_reads(cond, &mut reads);
                    }
                    if let Some(update) = update {
                        stmts(std::slice::from_ref(update.as_ref()), out);
                    }
                    stmts(body, out);
                }
                PreHirStmt::Switch {
                    expr,
                    cases,
                    default,
                    ..
                } => {
                    cfg::expr_reads(expr, &mut reads);
                    for case in cases {
                        stmts(&case.body, out);
                    }
                    stmts(default, out);
                }
            }
            out.extend(reads.into_iter().map(str::to_string));
        }
    }
    let mut out: HashSet<String> = func
        .params
        .iter()
        .chain(func.locals.iter())
        .map(|binding| binding.name.clone())
        .collect();
    stmts(&func.body, &mut out);
    out
}

fn next_temp_seed(names: &HashSet<String>) -> u32 {
    names
        .iter()
        .filter_map(|name| {
            ["bVar", "iVar", "uVar", "xVar"]
                .iter()
                .find_map(|prefix| name.strip_prefix(prefix))
                .and_then(|digits| digits.parse::<u32>().ok())
        })
        .max()
        .map_or(0, |max| max.saturating_add(1))
}

/// Repeats `cfg::Builder`'s allocation order to find each node's statement,
/// and rewrites only the subtrees that hold a renamed node (a shared body is
/// copied on write, never mutated in place for its other occurrence).
struct Renamer<'a> {
    next: NodeId,
    renames: &'a BTreeMap<NodeId, Vec<Rename>>,
    names: &'a [String],
}

impl Renamer<'_> {
    fn touches(&self, count: usize) -> bool {
        let end = self.next + count as NodeId;
        self.renames.range(self.next..end).next().is_some()
    }

    fn body(&mut self, stmts: &mut [PreHirStmt]) {
        for stmt in stmts {
            let count = stmt_node_count(stmt);
            if !self.touches(count) {
                self.next += count as NodeId;
                continue;
            }
            self.stmt(stmt);
        }
    }

    fn shared_body(&mut self, body: &mut std::rc::Rc<Vec<PreHirStmt>>) {
        let count = body_node_count(body);
        if !self.touches(count) {
            self.next += count as NodeId;
            return;
        }
        self.body(std::rc::Rc::make_mut(body).as_mut_slice());
    }

    fn take_node(&mut self) -> Option<&'_ [Rename]> {
        let node = self.next;
        self.next += 1;
        self.renames.get(&node).map(Vec::as_slice)
    }

    fn rename_reads(&self, expr: &mut PreHirExpr, renames: &[Rename]) {
        for rename in renames {
            if let Some(new) = &rename.use_name {
                rename_expr(expr, &self.names[rename.var as usize], new);
            }
        }
    }

    fn stmt(&mut self, stmt: &mut PreHirStmt) {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                let Some(renames) = self.take_node().map(<[Rename]>::to_vec) else {
                    return;
                };
                for rename in &renames {
                    let old = &self.names[rename.var as usize];
                    if let (Some(new), PreHirLValue::Var(name)) = (&rename.def_name, &mut *lhs)
                        && name == old
                    {
                        *name = new.clone();
                    }
                    if let Some(new) = &rename.use_name {
                        match lhs {
                            PreHirLValue::Var(_) => {}
                            PreHirLValue::Deref { ptr, .. } => rename_expr(ptr, old, new),
                            PreHirLValue::Index { base, index, .. } => {
                                rename_expr(base, old, new);
                                rename_expr(index, old, new);
                            }
                            PreHirLValue::FieldAccess { base, .. } => rename_expr(base, old, new),
                        }
                        rename_expr(rhs, old, new);
                    }
                }
            }
            PreHirStmt::Expr(expr, _)
            | PreHirStmt::Return(Some(expr), _)
            | PreHirStmt::VaStart { va_list: expr, .. } => {
                if let Some(renames) = self.take_node().map(<[Rename]>::to_vec) {
                    self.rename_reads(expr, &renames);
                }
            }
            PreHirStmt::Return(None, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {
                self.take_node();
            }
            PreHirStmt::Block(body) => self.shared_body(body),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                if let Some(renames) = self.take_node().map(<[Rename]>::to_vec) {
                    self.rename_reads(cond, &renames);
                }
                self.shared_body(then_body);
                self.shared_body(else_body);
            }
            PreHirStmt::While { cond, body, .. } => {
                if let Some(renames) = self.take_node().map(<[Rename]>::to_vec) {
                    self.rename_reads(cond, &renames);
                }
                self.shared_body(body);
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                self.take_node();
                self.shared_body(body);
                if let Some(renames) = self.take_node().map(<[Rename]>::to_vec) {
                    self.rename_reads(cond, &renames);
                }
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    self.body(std::slice::from_mut(init.as_mut()));
                }
                if let Some(renames) = self.take_node().map(<[Rename]>::to_vec)
                    && let Some(cond) = cond
                {
                    self.rename_reads(cond, &renames);
                }
                self.shared_body(body);
                if let Some(update) = update {
                    self.body(std::slice::from_mut(update.as_mut()));
                }
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                if let Some(renames) = self.take_node().map(<[Rename]>::to_vec) {
                    self.rename_reads(expr, &renames);
                }
                for case in cases {
                    self.shared_body(&mut case.body);
                }
                self.shared_body(default);
            }
        }
    }
}

fn rename_expr(expr: &mut PreHirExpr, old: &str, new: &str) {
    match expr {
        PreHirExpr::Var(name) => {
            if name == old {
                *name = new.to_string();
            }
        }
        PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) | PreHirExpr::Const(..) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => rename_expr(expr, old, new),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            rename_expr(lhs, old, new);
            rename_expr(rhs, old, new);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            rename_expr(cond, old, new);
            rename_expr(then_expr, old, new);
            rename_expr(else_expr, old, new);
        }
        PreHirExpr::Call { target, args, .. } => {
            if target == old {
                *target = new.to_string();
            }
            for arg in args {
                rename_expr(arg, old, new);
            }
        }
    }
}
