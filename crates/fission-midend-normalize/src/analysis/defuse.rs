/// HIR-level def-use analysis and dataflow-based normalization passes.
///
/// These passes extend the existing name-pattern-based cleanup in `cleanup.rs`
/// with proper graph-theoretic analysis:
///
/// - [`DefUseMap`] counts every read of a named variable across the ENTIRE
///   function body (all nesting levels), without any name-pattern assumption.
/// - [`constant_folding_pass`] evaluates binary and unary expressions whose
///   operands are both compile-time constants.  Pure algebra, binary-independent.
/// - [`defuse_dead_assignment_pass`] removes assignments to pure temps whose
///   value reaches no observable use (directly or through other temps) and
///   whose RHS has no observable side effects.
use super::super::cleanup::{expr_has_side_effects, prune_unused_temp_bindings};
use crate::analysis::expr_key::pure_expr_key;
use crate::pipeline::normalize_expr;
use crate::prelude::*;
use crate::{HashMap, HashSet};
use fission_midend_core::next_temp_name;
use fission_midend_core::wave_stats;
use fission_midend_prehir::util::expr_type;

const WIDE_DEAD_ASSIGNMENT_RERUN_STMT_LIMIT: usize = 220;
const WIDE_DEAD_ASSIGNMENT_RERUN_LOCAL_LIMIT: usize = 160;

// ── DefUseMap ─────────────────────────────────────────────────────────────────

/// Function-level use-count map for named HIR variables.
///
/// Counts every `Var(name)` occurrence that is used as an *rvalue* anywhere in
/// the function body.  LHS variable names in direct Assign statements
/// (`Assign { lhs: Var(_), .. }`) are NOT counted — they are definition sites.
pub struct DefUseMap {
    /// Number of rvalue uses of each variable name across the whole body.
    pub use_count: HashMap<String, usize>,
    /// Number of write sites for each variable name.
    ///
    /// Separate from [`Self::use_count`], which counts reads only -- a
    /// write-only binding is a real thing this pipeline must keep, so the two
    /// cannot be merged. Together they answer a question neither can alone:
    /// whether a name appears in the body *at all*.
    pub def_count: HashMap<String, usize>,
}

/// Borrowed counterpart to [`DefUseMap`] avoiding `String::clone` allocations
/// when callers only inspect counts while borrowing the statement slice.
pub struct DefUseRefMap<'a> {
    pub use_count: HashMap<&'a str, usize>,
    pub def_count: HashMap<&'a str, usize>,
}

impl<'a> DefUseRefMap<'a> {
    pub fn build(stmts: &'a [PreHirStmt]) -> Self {
        let mut map = Self {
            use_count: HashMap::default(),
            def_count: HashMap::default(),
        };
        for stmt in stmts {
            map.count_stmt(stmt, true);
        }
        map
    }

    pub fn build_uses(stmts: &'a [PreHirStmt]) -> HashMap<&'a str, usize> {
        let mut map = Self {
            use_count: HashMap::default(),
            def_count: HashMap::default(),
        };
        for stmt in stmts {
            map.count_stmt(stmt, false);
        }
        map.use_count
    }

    /// Rvalue uses inside one expression, counted the way [`Self::build_uses`]
    /// counts them in a statement body.
    pub fn expr_uses(expr: &'a PreHirExpr) -> HashMap<&'a str, usize> {
        let mut map = Self {
            use_count: HashMap::default(),
            def_count: HashMap::default(),
        };
        map.count_expr(expr);
        map.use_count
    }

    fn count_stmt(&mut self, stmt: &'a PreHirStmt, count_defs: bool) {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                self.count_lvalue(lhs, count_defs);
                self.count_expr(rhs);
            }
            PreHirStmt::VaStart { va_list, .. } => self.count_expr(va_list),
            PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => self.count_expr(expr),
            PreHirStmt::Return(None, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_) => {}
            PreHirStmt::Block(stmts) => {
                for s in stmts.iter() {
                    self.count_stmt(s, count_defs);
                }
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.count_expr(cond);
                for s in then_body.iter() {
                    self.count_stmt(s, count_defs);
                }
                for s in else_body.iter() {
                    self.count_stmt(s, count_defs);
                }
            }
            PreHirStmt::While { cond, body, .. } => {
                self.count_expr(cond);
                for s in body.iter() {
                    self.count_stmt(s, count_defs);
                }
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                for s in body.iter() {
                    self.count_stmt(s, count_defs);
                }
                self.count_expr(cond);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(i) = init {
                    self.count_stmt(i, count_defs);
                }
                if let Some(c) = cond {
                    self.count_expr(c);
                }
                if let Some(u) = update {
                    self.count_stmt(u, count_defs);
                }
                for s in body.iter() {
                    self.count_stmt(s, count_defs);
                }
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                self.count_expr(expr);
                for case in cases {
                    for s in case.body.iter() {
                        self.count_stmt(s, count_defs);
                    }
                }
                for s in default.iter() {
                    self.count_stmt(s, count_defs);
                }
            }
        }
    }

    fn count_lvalue(&mut self, lhs: &'a PreHirLValue, count_defs: bool) {
        match lhs {
            PreHirLValue::Var(name) => {
                if count_defs {
                    *self.def_count.entry(name.as_str()).or_default() += 1;
                }
            }
            PreHirLValue::Deref { ptr, .. } => self.count_expr(ptr),
            PreHirLValue::Index { base, index, .. } => {
                self.count_expr(base);
                self.count_expr(index);
            }
            PreHirLValue::FieldAccess { base, .. } => self.count_expr(base),
        }
    }

    fn count_expr(&mut self, expr: &'a PreHirExpr) {
        match expr {
            PreHirExpr::Var(name)
            | PreHirExpr::AddressOfGlobal(name)
            | PreHirExpr::AddressOfLocal(name) => {
                *self.use_count.entry(name.as_str()).or_default() += 1;
            }
            PreHirExpr::Const(_, _) => {}
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. } => self.count_expr(expr),
            PreHirExpr::Binary { lhs, rhs, .. } => {
                self.count_expr(lhs);
                self.count_expr(rhs);
            }
            PreHirExpr::Call { args, .. } => {
                for a in args {
                    self.count_expr(a);
                }
            }
            PreHirExpr::Index { base, index, .. } => {
                self.count_expr(base);
                self.count_expr(index);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                self.count_expr(cond);
                self.count_expr(then_expr);
                self.count_expr(else_expr);
            }
        }
    }
}

impl DefUseMap {
    pub fn build(stmts: &[PreHirStmt]) -> Self {
        let refs = DefUseRefMap::build(stmts);
        let mut use_count = HashMap::default();
        use_count.reserve(refs.use_count.len());
        for (name, count) in refs.use_count {
            use_count.insert(name.to_owned(), count);
        }
        let mut def_count = HashMap::default();
        def_count.reserve(refs.def_count.len());
        for (name, count) in refs.def_count {
            def_count.insert(name.to_owned(), count);
        }
        Self {
            use_count,
            def_count,
        }
    }

    /// Count only rvalue variable uses, skipping `def_count` map population.
    pub fn build_uses(stmts: &[PreHirStmt]) -> HashMap<String, usize> {
        let refs = DefUseRefMap::build_uses(stmts);
        let mut use_count = HashMap::default();
        use_count.reserve(refs.len());
        for (name, count) in refs {
            use_count.insert(name.to_owned(), count);
        }
        use_count
    }
}

/// Conservative dependency graph across every definition of an HIR binding.
///
/// Unlike first-definition type maps, this graph retains contributors from
/// later redefinitions. Consumers can walk from an address binding back to a
/// constrained root set without depending on variable naming conventions.
#[derive(Debug, PartialEq)]
pub struct DefinitionDependencyMap {
    dependencies: HashMap<String, HashSet<String>>,
    address_dependencies: HashMap<String, HashSet<String>>,
    identity_dependencies: HashMap<String, HashSet<String>>,
    identity_barriers: HashSet<String>,
}

/// Proof that a dependency node has a path to one of a fixed set of roots.
///
/// Computing the reverse closure first makes the query stable for loop-carried
/// definitions. A recursive DFS cannot soundly reject a back-edge before it
/// has seen a root reached through another edge of the same SCC.
struct RootReachabilityProof<'a> {
    dependencies: &'a HashMap<String, HashSet<String>>,
    can_reach_roots: HashSet<String>,
}

impl<'a> RootReachabilityProof<'a> {
    fn build(dependencies: &'a HashMap<String, HashSet<String>>, roots: &HashSet<String>) -> Self {
        let mut reverse_dependencies: HashMap<String, HashSet<String>> = HashMap::default();
        for (dependent, sources) in dependencies {
            for source in sources {
                reverse_dependencies
                    .entry(source.clone())
                    .or_default()
                    .insert(dependent.clone());
            }
        }

        let mut can_reach_roots = roots.clone();
        let mut worklist: Vec<String> = roots.iter().cloned().collect();
        while let Some(source) = worklist.pop() {
            let Some(dependents) = reverse_dependencies.get(&source) else {
                continue;
            };
            for dependent in dependents {
                if can_reach_roots.insert(dependent.clone()) {
                    worklist.push(dependent.clone());
                }
            }
        }

        Self {
            dependencies,
            can_reach_roots,
        }
    }

    fn nodes_reaching_from(&self, name: &str) -> HashSet<String> {
        if !self.can_reach_roots.contains(name) {
            return HashSet::default();
        }

        let mut reached = HashSet::default();
        let mut worklist = vec![name.to_string()];
        while let Some(candidate) = worklist.pop() {
            if !self.can_reach_roots.contains(&candidate) || !reached.insert(candidate.clone()) {
                continue;
            }
            if let Some(sources) = self.dependencies.get(&candidate) {
                worklist.extend(sources.iter().cloned());
            }
        }
        reached
    }
}

/// A root-reachability closure built once for a fixed set of roots, so a walk
/// that asks about many bindings pays for the reverse-dependency closure once
/// instead of once per query. Answers are those of
/// [`DefinitionDependencyMap::address_roots_reaching`],
/// [`DefinitionDependencyMap::identity_roots_reaching`] and
/// [`DefinitionDependencyMap::nodes_reaching_roots`] for the same roots.
pub struct RootReachability<'a> {
    proof: RootReachabilityProof<'a>,
    roots: &'a HashSet<String>,
}

impl RootReachability<'_> {
    /// The roots `name` reaches.
    pub fn roots_reaching(&self, name: &str) -> HashSet<String> {
        self.proof
            .nodes_reaching_from(name)
            .into_iter()
            .filter(|candidate| self.roots.contains(candidate))
            .collect()
    }

    /// Every binding on a path from `name` to a root, roots included.
    pub fn nodes_reaching(&self, name: &str) -> HashSet<String> {
        self.proof.nodes_reaching_from(name)
    }
}

impl DefinitionDependencyMap {
    /// [`RootReachability`] over address provenance.
    pub fn address_reachability<'a>(&'a self, roots: &'a HashSet<String>) -> RootReachability<'a> {
        RootReachability {
            proof: RootReachabilityProof::build(&self.address_dependencies, roots),
            roots,
        }
    }

    /// [`RootReachability`] over pointer-identity-preserving definitions.
    pub fn identity_reachability<'a>(&'a self, roots: &'a HashSet<String>) -> RootReachability<'a> {
        RootReachability {
            proof: RootReachabilityProof::build(&self.identity_dependencies, roots),
            roots,
        }
    }

    /// [`RootReachability`] over plain definition dependencies.
    pub fn dependency_reachability<'a>(
        &'a self,
        roots: &'a HashSet<String>,
    ) -> RootReachability<'a> {
        RootReachability {
            proof: RootReachabilityProof::build(&self.dependencies, roots),
            roots,
        }
    }

    pub fn build(stmts: &[PreHirStmt]) -> Self {
        let mut map = Self {
            dependencies: HashMap::default(),
            address_dependencies: HashMap::default(),
            identity_dependencies: HashMap::default(),
            identity_barriers: HashSet::default(),
        };
        map.collect_stmts(stmts);
        map.reject_conflicting_identity_sources();
        map
    }

    fn reject_conflicting_identity_sources(&mut self) {
        // Copy SCCs can have several syntactic sources but one exact value
        // source (head -> cursor -> saved -> cursor). Reject a whole-binding
        // alias only when the copy graph reaches different terminal values.
        loop {
            let mut rejected = Vec::new();
            for (name, sources) in &self.identity_dependencies {
                if sources.len() < 2 {
                    continue;
                }
                let mut pending = vec![name.clone()];
                let mut visited = HashSet::default();
                let mut terminals = HashSet::default();
                while let Some(node) = pending.pop() {
                    if !visited.insert(node.clone()) {
                        continue;
                    }
                    if let Some(sources) = self.identity_dependencies.get(&node) {
                        pending.extend(sources.iter().cloned());
                    } else {
                        terminals.insert(node);
                    }
                }
                if terminals.len() > 1 {
                    rejected.push(name.clone());
                }
            }
            if rejected.is_empty() {
                break;
            }
            for name in rejected {
                self.identity_dependencies.remove(&name);
                self.identity_barriers.insert(name);
            }
        }
    }

    pub fn roots_reaching(&self, name: &str, roots: &HashSet<String>) -> HashSet<String> {
        let mut reached = HashSet::default();
        let mut visited = HashSet::default();
        self.collect_roots(name, roots, &mut visited, &mut reached);
        reached
    }

    pub fn address_roots_reaching(&self, name: &str, roots: &HashSet<String>) -> HashSet<String> {
        self.address_nodes_reaching_roots(name, roots)
            .into_iter()
            .filter(|candidate| roots.contains(candidate))
            .collect()
    }

    /// Return tracked bindings connected through pointer-identity-preserving
    /// definitions only. Unlike address provenance, this deliberately stops
    /// at pointer arithmetic so a field offset collected through `p + k`
    /// cannot be incorrectly re-based onto `p` as offset zero.
    pub fn identity_roots_reaching(&self, name: &str, roots: &HashSet<String>) -> HashSet<String> {
        RootReachabilityProof::build(&self.identity_dependencies, roots)
            .nodes_reaching_from(name)
            .into_iter()
            .filter(|candidate| roots.contains(candidate))
            .collect()
    }

    pub fn nodes_reaching_roots(&self, name: &str, roots: &HashSet<String>) -> HashSet<String> {
        RootReachabilityProof::build(&self.dependencies, roots).nodes_reaching_from(name)
    }

    pub fn address_contributors(
        &self,
        stmts: &[PreHirStmt],
        pointer_roots: &HashSet<String>,
    ) -> HashMap<String, NirType> {
        let mut contributors = HashMap::default();
        // Built once for the whole walk: `pointer_roots` is fixed for every
        // call site below, so the reverse-dependency closure this computes
        // doesn't need to be recomputed per address-provenance query (it
        // used to be rebuilt from scratch on every pointer dereference in
        // the function via `address_nodes_reaching_roots`).
        let proof = RootReachabilityProof::build(&self.address_dependencies, pointer_roots);
        collect_address_contributors_stmts(&proof, stmts, &mut contributors);
        contributors
    }

    fn address_nodes_reaching_roots(&self, name: &str, roots: &HashSet<String>) -> HashSet<String> {
        RootReachabilityProof::build(&self.address_dependencies, roots).nodes_reaching_from(name)
    }

    fn collect_roots(
        &self,
        name: &str,
        roots: &HashSet<String>,
        visited: &mut HashSet<String>,
        reached: &mut HashSet<String>,
    ) {
        if !visited.insert(name.to_string()) {
            return;
        }
        if roots.contains(name) {
            reached.insert(name.to_string());
            return;
        }
        if let Some(dependencies) = self.dependencies.get(name) {
            for dependency in dependencies {
                self.collect_roots(dependency, roots, visited, reached);
            }
        }
    }

    fn collect_stmts(&mut self, stmts: &[PreHirStmt]) {
        for stmt in stmts {
            self.collect_stmt(stmt);
        }
    }

    fn collect_stmt(&mut self, stmt: &PreHirStmt) {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } => {
                let dependencies = self.dependencies.entry(name.clone()).or_default();
                collect_expr_vars(rhs, dependencies);
                let address_dependencies =
                    self.address_dependencies.entry(name.clone()).or_default();
                collect_address_provenance_vars(rhs, address_dependencies);
                let mut identity_sources = HashSet::default();
                let preserves_identity =
                    collect_identity_provenance_vars(rhs, &mut identity_sources);
                if preserves_identity
                    && identity_sources.len() == 1
                    && identity_sources.contains(name)
                {
                    // A transparent self-copy supplies no new value and
                    // cannot restore an identity already invalidated.
                } else if preserves_identity && !self.identity_barriers.contains(name) {
                    self.identity_dependencies
                        .entry(name.clone())
                        .or_default()
                        .extend(identity_sources);
                } else {
                    // A binding with several lifetimes is not one exact
                    // pointer value. An advancement/load/call cannot leave
                    // an old alias usable for every later field access.
                    self.identity_barriers.insert(name.clone());
                    self.identity_dependencies.remove(name);
                }
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
            PreHirStmt::Block(body) | PreHirStmt::While { body, .. } => self.collect_stmts(body),
            PreHirStmt::DoWhile { body, .. } => self.collect_stmts(body),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                self.collect_stmts(then_body);
                self.collect_stmts(else_body);
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    self.collect_stmt(init);
                }
                self.collect_stmts(body);
                if let Some(update) = update {
                    self.collect_stmt(update);
                }
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    self.collect_stmts(&case.body);
                }
                self.collect_stmts(default);
            }
        }
    }
}

/// Collect dependencies that can preserve pointer identity through a value
/// definition. Memory reads and call returns are provenance barriers: their
/// result does not inherit pointer identity from the address or arguments used
/// to produce it.
fn collect_address_provenance_vars(expr: &PreHirExpr, out: &mut HashSet<String>) {
    match expr {
        PreHirExpr::Var(name) => {
            out.insert(name.clone());
        }
        PreHirExpr::Cast { ty, expr } => {
            if !matches!(
                ty,
                NirType::Bool | NirType::Float { .. } | NirType::Vector(_)
            ) && !matches!(ty, NirType::Int { bits, .. } if *bits < 32)
            {
                collect_address_provenance_vars(expr, out);
            }
        }
        PreHirExpr::PtrOffset { base, .. } => collect_address_provenance_vars(base, out),
        PreHirExpr::Binary { op, lhs, rhs, .. } => match op {
            PreHirBinaryOp::Add => {
                collect_address_provenance_vars(lhs, out);
                collect_address_provenance_vars(rhs, out);
            }
            PreHirBinaryOp::Sub => {
                collect_address_provenance_vars(lhs, out);
            }
            _ => {}
        },
        PreHirExpr::Select {
            then_expr,
            else_expr,
            ..
        } => {
            collect_address_provenance_vars(then_expr, out);
            collect_address_provenance_vars(else_expr, out);
        }
        PreHirExpr::Unary { .. }
        | PreHirExpr::Load { .. }
        | PreHirExpr::Call { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::FieldAccess { .. }
        | PreHirExpr::AggregateCopy { .. }
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
}

/// Collect definitions that preserve the exact pointer value. Casts and a
/// branch-select preserve identity; pointer arithmetic, loads, and calls do
/// not. This is intentionally narrower than address provenance.
fn collect_identity_provenance_vars(expr: &PreHirExpr, out: &mut HashSet<String>) -> bool {
    match expr {
        PreHirExpr::Var(name) => {
            out.insert(name.clone());
            true
        }
        PreHirExpr::Cast { expr, .. } => collect_identity_provenance_vars(expr, out),
        PreHirExpr::Select {
            then_expr,
            else_expr,
            ..
        } => {
            let mut then_sources = HashSet::default();
            let mut else_sources = HashSet::default();
            if collect_identity_provenance_vars(then_expr, &mut then_sources)
                && collect_identity_provenance_vars(else_expr, &mut else_sources)
            {
                out.extend(then_sources);
                out.extend(else_sources);
                true
            } else {
                false
            }
        }
        PreHirExpr::Unary { .. }
        | PreHirExpr::PtrOffset { .. }
        | PreHirExpr::Binary { .. }
        | PreHirExpr::Load { .. }
        | PreHirExpr::Call { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::FieldAccess { .. }
        | PreHirExpr::AggregateCopy { .. }
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
    }
}

/// Locals whose address `stmts` takes.
///
/// A pass that reasons about a local's *value* -- constant propagation, dead
/// store elimination -- is reasoning about a name. Once the address is taken,
/// the name is no longer the only way the storage is reached: whoever holds
/// the address reads and writes it, and this function cannot see that. So the
/// value analyses have to leave these alone, and the storage has to keep
/// whatever was written to it.
///
/// Constant propagation is what made this necessary. `main` writes a string
/// into `local_6` and passes `&local_6` to two callees; the write was the
/// binding's only mention by name, so the constant was propagated to nowhere
/// and the write deleted, leaving both callees reading an uninitialised frame.
pub fn collect_address_taken_locals(stmts: &[PreHirStmt]) -> HashSet<String> {
    // `collect_expr_vars` already walks every subexpression and inserts the
    // name an `AddressOfLocal` carries; the addresses are the subset of what
    // it finds that appears under one.
    fn walk_expr(expr: &PreHirExpr, out: &mut HashSet<String>) {
        match expr {
            PreHirExpr::AddressOfLocal(name) => {
                out.insert(name.clone());
            }
            PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(_, _) => {}
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. } => walk_expr(expr, out),
            PreHirExpr::Binary { lhs, rhs, .. } => {
                walk_expr(lhs, out);
                walk_expr(rhs, out);
            }
            PreHirExpr::Call { args, .. } => {
                for arg in args {
                    walk_expr(arg, out);
                }
            }
            PreHirExpr::Index { base, index, .. } => {
                walk_expr(base, out);
                walk_expr(index, out);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                walk_expr(cond, out);
                walk_expr(then_expr, out);
                walk_expr(else_expr, out);
            }
        }
    }
    fn walk_lvalue(lhs: &PreHirLValue, out: &mut HashSet<String>) {
        match lhs {
            PreHirLValue::Var(_) => {}
            PreHirLValue::Deref { ptr, .. } => walk_expr(ptr, out),
            PreHirLValue::FieldAccess { base, .. } => walk_expr(base, out),
            PreHirLValue::Index { base, index, .. } => {
                walk_expr(base, out);
                walk_expr(index, out);
            }
        }
    }
    fn walk_stmts(stmts: &[PreHirStmt], out: &mut HashSet<String>) {
        for stmt in stmts {
            match stmt {
                PreHirStmt::Assign { lhs, rhs, .. } => {
                    walk_lvalue(lhs, out);
                    walk_expr(rhs, out);
                }
                PreHirStmt::VaStart { va_list: expr, .. }
                | PreHirStmt::Expr(expr, _)
                | PreHirStmt::Return(Some(expr), _) => walk_expr(expr, out),
                PreHirStmt::Block(body)
                | PreHirStmt::While { body, .. }
                | PreHirStmt::DoWhile { body, .. } => walk_stmts(body, out),
                PreHirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    walk_expr(cond, out);
                    walk_stmts(then_body, out);
                    walk_stmts(else_body, out);
                }
                PreHirStmt::For {
                    init,
                    cond,
                    update,
                    body,
                    ..
                } => {
                    if let Some(init) = init {
                        walk_stmts(std::slice::from_ref(init.as_ref()), out);
                    }
                    if let Some(cond) = cond {
                        walk_expr(cond, out);
                    }
                    if let Some(update) = update {
                        walk_stmts(std::slice::from_ref(update.as_ref()), out);
                    }
                    walk_stmts(body, out);
                }
                PreHirStmt::Switch {
                    expr,
                    cases,
                    default,
                    ..
                } => {
                    walk_expr(expr, out);
                    for case in cases {
                        walk_stmts(&case.body, out);
                    }
                    walk_stmts(default, out);
                }
                _ => {}
            }
        }
    }
    let mut out = HashSet::default();
    walk_stmts(stmts, &mut out);
    out
}

/// Every name some statement of `stmts` assigns as a variable, at any depth.
pub fn collect_assigned_names<'a>(stmts: &'a [PreHirStmt], assigned: &mut HashSet<&'a str>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } => {
                assigned.insert(name.as_str());
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => collect_assigned_names(body, assigned),
            PreHirStmt::For {
                init, body, update, ..
            } => {
                for part in [init, update].into_iter().flatten() {
                    collect_assigned_names(std::slice::from_ref(part.as_ref()), assigned);
                }
                collect_assigned_names(body, assigned);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_assigned_names(then_body, assigned);
                collect_assigned_names(else_body, assigned);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_assigned_names(&case.body, assigned);
                }
                collect_assigned_names(default, assigned);
            }
            _ => {}
        }
    }
}

/// Every name read by a binding initializer (params and locals).
///
/// `DefUseMap` walks `func.body` only. A binding's `initializer` is the one
/// other expression-bearing field of a function, so a pass that deletes a
/// declaration on a body-only count must also consult this set, or the
/// initializer that still names the variable is left reading an undeclared
/// one (subvariable flow's `x_sub32 = (uint)x` is the shape that does it).
pub fn names_read_by_initializers(func: &PreHirFunction) -> HashSet<String> {
    let mut out = HashSet::default();
    for binding in func.params.iter().chain(func.locals.iter()) {
        if let Some(init) = &binding.initializer {
            collect_expr_vars(init, &mut out);
        }
    }
    out
}

pub fn collect_expr_vars(expr: &PreHirExpr, out: &mut HashSet<String>) {
    match expr {
        PreHirExpr::Var(name) | PreHirExpr::AddressOfLocal(name) => {
            out.insert(name.clone());
        }
        PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(_, _) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => collect_expr_vars(expr, out),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_expr_vars(lhs, out);
            collect_expr_vars(rhs, out);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_expr_vars(arg, out);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_expr_vars(base, out);
            collect_expr_vars(index, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_expr_vars(cond, out);
            collect_expr_vars(then_expr, out);
            collect_expr_vars(else_expr, out);
        }
    }
}

fn collect_address_contributors_stmts(
    proof: &RootReachabilityProof,
    stmts: &[PreHirStmt],
    out: &mut HashMap<String, NirType>,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                collect_address_contributors_lvalue(proof, lhs, out);
                collect_address_contributors_expr(proof, rhs, out);
            }
            PreHirStmt::VaStart { va_list, .. } => {
                collect_address_contributors_expr(proof, va_list, out);
            }
            PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
                collect_address_contributors_expr(proof, expr, out);
            }
            PreHirStmt::Block(body) | PreHirStmt::While { body, .. } => {
                collect_address_contributors_stmts(proof, body, out);
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                collect_address_contributors_stmts(proof, body, out);
                collect_address_contributors_expr(proof, cond, out);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_address_contributors_expr(proof, cond, out);
                collect_address_contributors_stmts(proof, then_body, out);
                collect_address_contributors_stmts(proof, else_body, out);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    collect_address_contributors_stmts(
                        proof,
                        std::slice::from_ref(init.as_ref()),
                        out,
                    );
                }
                if let Some(cond) = cond {
                    collect_address_contributors_expr(proof, cond, out);
                }
                if let Some(update) = update {
                    collect_address_contributors_stmts(
                        proof,
                        std::slice::from_ref(update.as_ref()),
                        out,
                    );
                }
                collect_address_contributors_stmts(proof, body, out);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                collect_address_contributors_expr(proof, expr, out);
                for case in cases {
                    collect_address_contributors_stmts(proof, &case.body, out);
                }
                collect_address_contributors_stmts(proof, default, out);
            }
            PreHirStmt::Return(None, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

fn collect_address_contributors_lvalue(
    proof: &RootReachabilityProof,
    lhs: &PreHirLValue,
    out: &mut HashMap<String, NirType>,
) {
    match lhs {
        PreHirLValue::Var(_) => {}
        PreHirLValue::Deref { ptr, ty } => {
            record_address_contributors(proof, ptr, ty, out);
            collect_address_contributors_expr(proof, ptr, out);
        }
        PreHirLValue::Index {
            base,
            index,
            elem_ty,
        } => {
            record_address_contributors(proof, base, elem_ty, out);
            collect_address_contributors_expr(proof, base, out);
            collect_address_contributors_expr(proof, index, out);
        }
        PreHirLValue::FieldAccess { base, ty, .. } => {
            record_address_contributors(proof, base, ty, out);
            collect_address_contributors_expr(proof, base, out);
        }
    }
}

fn collect_address_contributors_expr(
    proof: &RootReachabilityProof,
    expr: &PreHirExpr,
    out: &mut HashMap<String, NirType>,
) {
    match expr {
        PreHirExpr::Load { ptr, ty } => {
            record_address_contributors(proof, ptr, ty, out);
            collect_address_contributors_expr(proof, ptr, out);
        }
        PreHirExpr::Index {
            base,
            index,
            elem_ty,
        } => {
            record_address_contributors(proof, base, elem_ty, out);
            collect_address_contributors_expr(proof, base, out);
            collect_address_contributors_expr(proof, index, out);
        }
        PreHirExpr::FieldAccess { base, ty, .. } => {
            record_address_contributors(proof, base, ty, out);
            collect_address_contributors_expr(proof, base, out);
        }
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => {
            collect_address_contributors_expr(proof, expr, out);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_address_contributors_expr(proof, lhs, out);
            collect_address_contributors_expr(proof, rhs, out);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_address_contributors_expr(proof, arg, out);
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_address_contributors_expr(proof, cond, out);
            collect_address_contributors_expr(proof, then_expr, out);
            collect_address_contributors_expr(proof, else_expr, out);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
}

fn record_address_contributors(
    proof: &RootReachabilityProof,
    address: &PreHirExpr,
    pointee: &NirType,
    out: &mut HashMap<String, NirType>,
) {
    let mut address_names = HashSet::default();
    collect_address_provenance_vars(address, &mut address_names);
    // Any node already in `out` has had its entire reachable dependency subgraph
    // inserted, so pruning at `out` yields the exact same contributor set.
    let mut worklist = Vec::new();
    for name in address_names {
        if proof.can_reach_roots.contains(&name) && !out.contains_key(&name) {
            worklist.push(name);
        }
    }
    while let Some(candidate) = worklist.pop() {
        if !proof.can_reach_roots.contains(&candidate) || out.contains_key(&candidate) {
            continue;
        }
        out.insert(candidate.clone(), pointee.clone());
        if let Some(sources) = proof.dependencies.get(&candidate) {
            for source in sources {
                if proof.can_reach_roots.contains(source) && !out.contains_key(source) {
                    worklist.push(source.clone());
                }
            }
        }
    }
}

// ── Constant folding ──────────────────────────────────────────────────────────

/// Evaluate binary/unary/cast expressions whose operands are compile-time
/// constants.  Returns `true` if any rewrite was made.
///
/// Rules (all binary-independent, pure algebra):
/// - `Binary(op, Const(a), Const(b)) → Const(eval(op,a,b))`
/// - `Unary(Neg, Const(a)) → Const(-a)`, `Unary(Not|BitNot, Const(a)) → Const(~a)`
/// - `Cast(IntN, Const(a)) → Const(a & mask_N)`
///
/// Overflow uses wrapping arithmetic to match x86 semantics.
pub fn constant_folding_pass(stmts: &mut Vec<PreHirStmt>) -> bool {
    let mut changed = false;
    for stmt in stmts.iter_mut() {
        changed |= fold_stmt(stmt);
    }
    changed
}

fn fold_stmt(stmt: &mut PreHirStmt) -> bool {
    let mut changed = false;
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            fold_lvalue(lhs);
            changed |= fold_expr(rhs);
        }
        PreHirStmt::VaStart { va_list, .. } => changed |= fold_expr(va_list),
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => changed |= fold_expr(expr),
        PreHirStmt::Return(None, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_) => {}
        PreHirStmt::Block(stmts) => {
            changed |= constant_folding_pass(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(stmts))
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            changed |= fold_expr(cond);
            changed |= constant_folding_pass(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body));
            changed |= constant_folding_pass(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body));
        }
        PreHirStmt::While { cond, body, .. } => {
            changed |= fold_expr(cond);
            changed |= constant_folding_pass(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body));
        }
        PreHirStmt::DoWhile { body, cond, .. } => {
            changed |= constant_folding_pass(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body));
            changed |= fold_expr(cond);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(i) = init {
                changed |= fold_stmt(i);
            }
            if let Some(c) = cond {
                changed |= fold_expr(c);
            }
            if let Some(u) = update {
                changed |= fold_stmt(u);
            }
            changed |= constant_folding_pass(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body));
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            changed |= fold_expr(expr);
            for case in cases.iter_mut() {
                changed |=
                    constant_folding_pass(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body));
            }
            changed |= constant_folding_pass(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default));
        }
    }
    changed
}

fn fold_lvalue(lhs: &mut PreHirLValue) {
    match lhs {
        PreHirLValue::Var(_) => {}
        PreHirLValue::Deref { ptr, .. } => {
            fold_expr(ptr);
        }
        PreHirLValue::Index { base, index, .. } => {
            fold_expr(base);
            fold_expr(index);
        }
        PreHirLValue::FieldAccess { base, .. } => {
            fold_expr(base);
        }
    }
}

/// Recursively fold constant sub-expressions bottom-up.
fn fold_expr(expr: &mut PreHirExpr) -> bool {
    // Fold children first.
    let mut changed = false;
    match expr {
        PreHirExpr::Binary { lhs, rhs, .. } => {
            changed |= fold_expr(lhs);
            changed |= fold_expr(rhs);
        }
        PreHirExpr::Unary { expr: inner, .. } | PreHirExpr::Cast { expr: inner, .. } => {
            changed |= fold_expr(inner);
        }
        PreHirExpr::Load { ptr, .. } | PreHirExpr::PtrOffset { base: ptr, .. } => {
            changed |= fold_expr(ptr);
        }
        PreHirExpr::FieldAccess { base, .. } => {
            changed |= fold_expr(base);
        }
        PreHirExpr::Index { base, index, .. } => {
            changed |= fold_expr(base);
            changed |= fold_expr(index);
        }
        PreHirExpr::AggregateCopy { src, .. } => {
            changed |= fold_expr(src);
        }
        PreHirExpr::Call { args, .. } => {
            for a in args.iter_mut() {
                changed |= fold_expr(a);
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            changed |= fold_expr(cond);
            changed |= fold_expr(then_expr);
            changed |= fold_expr(else_expr);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
    // Try to fold this node.
    if let Some(folded) = try_fold(expr) {
        *expr = folded;
        changed = true;
    }
    changed
}

/// Expose bottom-up constant folding for passes that rewrite expressions in place
/// (e.g. SCCP after substituting known variables).
pub fn fold_expr_hir(expr: &mut PreHirExpr) -> bool {
    fold_expr(expr)
}

/// Evaluate `expr` to a compile-time integer/bool constant using `env` for
/// `Var` bindings.  Returns `None` for `Load`/`Call`/non-constant leaves.
pub fn eval_hir_expr_with_const_env(
    expr: &PreHirExpr,
    env: &HashMap<String, (i64, NirType)>,
) -> Option<(i64, NirType)> {
    match expr {
        PreHirExpr::Const(v, ty) => Some((*v, ty.clone())),
        PreHirExpr::Var(name) => env.get(name).map(|(v, t)| (*v, t.clone())),
        PreHirExpr::Unary {
            op,
            expr: inner,
            ty,
        } => {
            let (a, inner_ty) = eval_hir_expr_with_const_env(inner, env)?;
            let result = eval_unary(*op, a, &inner_ty, ty)?;
            Some((result, ty.clone()))
        }
        PreHirExpr::Binary { op, lhs, rhs, ty } => {
            let (a, lhs_ty) = eval_hir_expr_with_const_env(lhs, env)?;
            let (b, rhs_ty) = eval_hir_expr_with_const_env(rhs, env)?;
            let result = eval_binary(*op, a, &lhs_ty, b, &rhs_ty, ty)?;
            Some((result, ty.clone()))
        }
        PreHirExpr::Cast { ty, expr: inner } => {
            let (a, inner_ty) = eval_hir_expr_with_const_env(inner, env)?;
            let result = eval_cast_const(a, &inner_ty, ty)?;
            Some((result, ty.clone()))
        }
        PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Load { .. }
        | PreHirExpr::Call { .. }
        | PreHirExpr::PtrOffset { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::Select { .. }
        | PreHirExpr::FieldAccess { .. }
        | PreHirExpr::AggregateCopy { .. } => None,
    }
}

fn try_fold(expr: &PreHirExpr) -> Option<PreHirExpr> {
    match expr {
        PreHirExpr::Binary { op, lhs, rhs, ty } => {
            let PreHirExpr::Const(a, a_ty) = lhs.as_ref() else {
                return None;
            };
            let PreHirExpr::Const(b, b_ty) = rhs.as_ref() else {
                return None;
            };
            let result = eval_binary(*op, *a, a_ty, *b, b_ty, ty)?;
            Some(PreHirExpr::Const(result, ty.clone()))
        }
        PreHirExpr::Unary {
            op,
            expr: inner,
            ty,
        } => {
            let PreHirExpr::Const(a, a_ty) = inner.as_ref() else {
                return None;
            };
            let result = eval_unary(*op, *a, a_ty, ty)?;
            Some(PreHirExpr::Const(result, ty.clone()))
        }
        PreHirExpr::Cast { ty, expr: inner } => {
            let PreHirExpr::Const(a, a_ty) = inner.as_ref() else {
                return None;
            };
            let result = eval_cast_const(*a, a_ty, ty)?;
            Some(PreHirExpr::Const(result, ty.clone()))
        }
        _ => None,
    }
}

fn eval_binary(
    op: PreHirBinaryOp,
    a: i64,
    a_ty: &NirType,
    b: i64,
    b_ty: &NirType,
    ty: &NirType,
) -> Option<i64> {
    let wide = [ty, a_ty, b_ty].into_iter().any(is_wide);
    if wide && !wide_fold_is_zero(op, a, b) && !wide_fold_is_exact(op, a, b) {
        return None;
    }
    let bits = int_or_bool_bits(ty)?;
    let cmp_bits = || -> Option<u32> {
        match (int_or_bool_bits(a_ty), int_or_bool_bits(b_ty)) {
            (Some(ab), Some(bb)) if ab == bb => Some(ab),
            _ => None,
        }
    };
    // Shifts and divisions read their operands at the operands' own width (C
    // promotes, then narrows the result; so does the evaluator `verify`
    // runs). Folding them at the result width is only the same computation
    // when the widths agree, so a mixed-width one is left unfolded.
    let operands_at_result_width = |both: bool| -> Option<()> {
        let a_bits = int_or_bool_bits(a_ty)?;
        let b_ok = !both || int_or_bool_bits(b_ty)? == bits;
        (a_bits == bits && b_ok).then_some(())
    };
    if matches!(op, PreHirBinaryOp::Div | PreHirBinaryOp::Mod) {
        operands_at_result_width(true)?;
    }
    let shift_amount = || -> Option<u32> {
        operands_at_result_width(false)?;
        let b_bits = int_or_bool_bits(b_ty)?;
        let amount = zero_extend_bits(b, b_bits);
        if b < 0 || amount >= u64::from(bits) {
            return None;
        }
        Some(amount as u32)
    };
    let result: i64 = match op {
        PreHirBinaryOp::Add => a.wrapping_add(b),
        PreHirBinaryOp::Sub => a.wrapping_sub(b),
        PreHirBinaryOp::Mul => a.wrapping_mul(b),
        PreHirBinaryOp::And => a & b,
        PreHirBinaryOp::Or => a | b,
        PreHirBinaryOp::Xor => a ^ b,
        PreHirBinaryOp::LogicalAnd => {
            let ab = int_or_bool_bits(a_ty)?;
            let bb = int_or_bool_bits(b_ty)?;
            i64::from(zero_extend_bits(a, ab) != 0 && zero_extend_bits(b, bb) != 0)
        }
        PreHirBinaryOp::LogicalOr => {
            let ab = int_or_bool_bits(a_ty)?;
            let bb = int_or_bool_bits(b_ty)?;
            i64::from(zero_extend_bits(a, ab) != 0 || zero_extend_bits(b, bb) != 0)
        }
        PreHirBinaryOp::Shl => {
            let shift = shift_amount()?;
            a.wrapping_shl(shift)
        }
        PreHirBinaryOp::Shr => {
            let shift = shift_amount()?;
            (zero_extend_bits(a, bits).wrapping_shr(shift)) as i64
        }
        PreHirBinaryOp::Sar => {
            let shift = shift_amount()?;
            sign_extend_bits(a, bits).wrapping_shr(shift)
        }
        PreHirBinaryOp::Eq => {
            let cb = cmp_bits()?;
            i64::from(zero_extend_bits(a, cb) == zero_extend_bits(b, cb))
        }
        PreHirBinaryOp::Ne => {
            let cb = cmp_bits()?;
            i64::from(zero_extend_bits(a, cb) != zero_extend_bits(b, cb))
        }
        PreHirBinaryOp::Lt => {
            let cb = cmp_bits()?;
            i64::from(zero_extend_bits(a, cb) < zero_extend_bits(b, cb))
        }
        PreHirBinaryOp::Le => {
            let cb = cmp_bits()?;
            i64::from(zero_extend_bits(a, cb) <= zero_extend_bits(b, cb))
        }
        PreHirBinaryOp::Gt => {
            let cb = cmp_bits()?;
            i64::from(zero_extend_bits(a, cb) > zero_extend_bits(b, cb))
        }
        PreHirBinaryOp::Ge => {
            let cb = cmp_bits()?;
            i64::from(zero_extend_bits(a, cb) >= zero_extend_bits(b, cb))
        }
        PreHirBinaryOp::SLt => {
            let cb = cmp_bits()?;
            i64::from(sign_extend_bits(a, cb) < sign_extend_bits(b, cb))
        }
        PreHirBinaryOp::SLe => {
            let cb = cmp_bits()?;
            i64::from(sign_extend_bits(a, cb) <= sign_extend_bits(b, cb))
        }
        PreHirBinaryOp::SGt => {
            let cb = cmp_bits()?;
            i64::from(sign_extend_bits(a, cb) > sign_extend_bits(b, cb))
        }
        PreHirBinaryOp::SGe => {
            let cb = cmp_bits()?;
            i64::from(sign_extend_bits(a, cb) >= sign_extend_bits(b, cb))
        }
        PreHirBinaryOp::Div => match ty {
            NirType::Int { signed: true, .. } => {
                let sa = sign_extend_bits(a, bits);
                let sb = sign_extend_bits(b, bits);
                if sb == 0 || is_signed_div_overflow(sa, sb, bits) {
                    return None;
                }
                sa.wrapping_div(sb)
            }
            NirType::Int { signed: false, .. } => {
                let ua = zero_extend_bits(a, bits);
                let ub = zero_extend_bits(b, bits);
                if ub == 0 {
                    return None;
                }
                (ua.wrapping_div(ub)) as i64
            }
            _ => return None,
        },
        PreHirBinaryOp::Mod => match ty {
            NirType::Int { signed: true, .. } => {
                let sa = sign_extend_bits(a, bits);
                let sb = sign_extend_bits(b, bits);
                if sb == 0 || is_signed_div_overflow(sa, sb, bits) {
                    return None;
                }
                sa.wrapping_rem(sb)
            }
            NirType::Int { signed: false, .. } => {
                let ua = zero_extend_bits(a, bits);
                let ub = zero_extend_bits(b, bits);
                if ub == 0 {
                    return None;
                }
                (ua.wrapping_rem(ub)) as i64
            }
            _ => return None,
        },
    };
    (!wide || result >= 0).then(|| mask_to_bits(result, bits))
}

/// Wider than the `i64` that holds a constant.
pub(crate) fn is_wide(ty: &NirType) -> bool {
    int_or_bool_bits(ty).is_some_and(|bits| bits > 64)
}

/// Whether a value of `ty` has bits an `i64` constant does not hold, so that a
/// negative constant of it reads as their sign extension.
pub(crate) fn is_wider_than_constant(ty: &NirType) -> bool {
    is_wide(ty) || matches!(ty, NirType::Aggregate { size, .. } if *size > 8)
}

/// Whether an operand decides that the result of a wide type is zero.
pub(crate) fn wide_fold_is_zero(op: PreHirBinaryOp, a: i64, b: i64) -> bool {
    match op {
        PreHirBinaryOp::Mul | PreHirBinaryOp::And => a == 0 || b == 0,
        PreHirBinaryOp::Shl | PreHirBinaryOp::Shr | PreHirBinaryOp::Sar => a == 0,
        PreHirBinaryOp::Div | PreHirBinaryOp::Mod => a == 0 && b != 0,
        _ => false,
    }
}

/// Whether 64-bit arithmetic on the constants of a wide type gives the value,
/// or a negative number that shows it did not. A negative constant is not
/// trusted: bit 63 is not the sign of a wide value.
pub(crate) fn wide_fold_is_exact(op: PreHirBinaryOp, a: i64, b: i64) -> bool {
    a >= 0
        && b >= 0
        && match op {
            PreHirBinaryOp::Mul => a.checked_mul(b).is_some(),
            PreHirBinaryOp::Shl => a == 0 || b < i64::from(a.leading_zeros()),
            PreHirBinaryOp::Shr | PreHirBinaryOp::Sar => b < 64,
            _ => true,
        }
}

fn eval_unary(op: PreHirUnaryOp, a: i64, a_ty: &NirType, ty: &NirType) -> Option<i64> {
    let bits = int_or_bool_bits(ty)?;
    let result = match op {
        PreHirUnaryOp::Neg => a.wrapping_neg(),
        PreHirUnaryOp::Not => {
            let ab = int_or_bool_bits(a_ty)?;
            i64::from(zero_extend_bits(a, ab) == 0)
        }
        PreHirUnaryOp::BitNot => !a,
    };
    // The bits above 63 of a wide complement are not in `result`; those of `~0` are its sign.
    let all_ones = op == PreHirUnaryOp::BitNot && a == 0;
    let exact = !is_wide(ty) || result >= 0 || all_ones;
    exact.then(|| mask_to_bits(result, bits))
}

/// Fold `(dst_ty)Const(a, src_ty)`.
///
/// In this IR a widening `Cast`'s *destination* names the extension, the way
/// `SLt` and `Sar` name theirs: the builder lowers `INT_SEXT` to a cast to the
/// signed wider type and `INT_ZEXT` to one to the unsigned wider type (see
/// `cleanup/casts.rs`). So a widening cast to a signed type sign-extends the
/// constant from the source width (`(long long)(int)0x92492493` is
/// `-1840700269`), and a widening cast to an unsigned type zero-extends it:
/// mask to the source width first, even when the stored `i64` is negative.
/// A signed wider cast of an already sign-stored unsigned immediate (such as
/// `(long long)Const(-0x6db6db6d, u32)`) keeps its existing representation.
/// A narrowing or
/// same-width cast truncates. A float source is a conversion, not a bit copy,
/// and is not folded.
fn eval_cast_const(a: i64, src_ty: &NirType, dst_ty: &NirType) -> Option<i64> {
    let dst_bits = int_or_bool_bits(dst_ty)?;
    match src_ty {
        NirType::Int { bits, .. }
            if *bits > 0
                && *bits < dst_bits
                && matches!(dst_ty, NirType::Int { signed: false, .. }) =>
        {
            let value = zero_extend_bits(a, *bits) as i64;
            (!is_wide(dst_ty) || value >= 0).then(|| mask_to_bits(value, dst_bits))
        }
        NirType::Int { bits, signed: true }
            if *bits > 0
                && *bits < dst_bits
                && matches!(dst_ty, NirType::Int { signed: true, .. }) =>
        {
            Some(mask_to_bits(sign_extend_bits(a, *bits), dst_bits))
        }
        // As above for a signed destination: the value is not the `-1` that the
        // `i64` would read as in a wider type.
        NirType::Int {
            bits,
            signed: false,
        } if *bits < dst_bits && is_wide(dst_ty) && a < 0 => None,
        NirType::Int { .. } | NirType::Bool | NirType::Ptr(_) | NirType::Unknown => {
            Some(mask_to_bits(a, dst_bits))
        }
        NirType::Float { .. } | NirType::Vector(_) | NirType::Aggregate { .. } => None,
    }
}

fn is_signed_div_overflow(sa: i64, sb: i64, bits: u32) -> bool {
    if sb != -1 || bits == 0 || bits > 64 {
        return false;
    }
    let min_val = if bits == 64 {
        i64::MIN
    } else {
        -(1_i64 << (bits - 1))
    };
    sa == min_val
}

fn int_or_bool_bits(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Bool => Some(1),
        NirType::Int { bits, .. } => Some(*bits),
        _ => None,
    }
}

fn zero_extend_bits(value: i64, bits: u32) -> u64 {
    if bits == 0 || bits >= 64 {
        return value as u64;
    }
    (value as u64) & ((1_u64 << bits) - 1)
}

fn sign_extend_bits(value: i64, bits: u32) -> i64 {
    if bits == 0 || bits >= 64 {
        return value;
    }
    let shift = 64 - bits;
    (value << shift) >> shift
}

/// Truncate an i64 to the lower `bits` bits using the i64 sign-bit convention
/// used throughout the HIR constant representation.
fn mask_to_bits(value: i64, bits: u32) -> i64 {
    if bits == 0 || bits > 63 {
        return value;
    }
    let mask = (1_i64 << bits).wrapping_sub(1);
    value & mask
}

// ── Dead assignment pass ──────────────────────────────────────────────────────

/// Remove assignments `name = rhs` at any level of the body whose value no
/// observable use can read (see [`dead_temp_names`]) and whose RHS has no side
/// effects. A name never read anywhere is the simplest case; a temp read only
/// by its own updates, or by other such temps, is dead too.
///
/// This generalises [`super::cleanup::eliminate_dead_temp_assigns`] to ALL
/// variable names — not only trivially-named temps — using a function-level
/// traversal instead of a flat per-stmt-list scan.
///
/// Safety restriction: only removes assignments to **pure temporary** bindings
/// (those with a temp-like origin).  Stack slots and
/// other memory-backed locals must NOT be removed even when their name is never
/// read, because the write itself may be observable through aliased pointers.
pub fn defuse_dead_assignment_pass(func: &mut PreHirFunction) -> bool {
    // Collect pure-temp variable names (including builder-preserved temps).
    let mut temp_names: crate::HashSet<String> = func
        .locals
        .iter()
        .filter(|b| b.is_temp_like())
        .map(|b| b.name.clone())
        .collect();
    collect_temp_like_assignment_names(&func.body, &mut temp_names);
    if temp_names.is_empty() {
        return false;
    }

    let read_by_initializers = names_read_by_initializers(func);
    let dead = dead_temp_names(&func.body, &temp_names, &read_by_initializers);
    if dead.is_empty() {
        return false;
    }
    let mut changed = false;
    remove_dead_in_stmts(&mut func.body, &dead, &mut changed);
    if changed {
        // Remove temp bindings that became unreferenced.
        prune_unused_temp_bindings(func);
    }
    changed
}

/// Fixed-point dead temp removal after SCCP/constant folding exposes cross-block dead temps.
pub fn defuse_dead_assignment_fixpoint_pass(func: &mut PreHirFunction) -> bool {
    let first_changed = defuse_dead_assignment_pass(func);
    if !first_changed {
        return false;
    }
    if !wide_dead_assignment_rerun_admitted(func) {
        if wide_dead_assignment_rerun_admission_enabled() {
            wave_stats::add_wide_dead_assignment_rerun_skipped_by_admission(1);
        }
        return true;
    }
    if wide_dead_assignment_rerun_admission_enabled() {
        wave_stats::add_wide_dead_assignment_rerun_admitted(1);
    }
    for _ in 1..6 {
        if !defuse_dead_assignment_pass(func) {
            break;
        }
    }
    true
}

/// Deprecated alias for [`defuse_dead_assignment_fixpoint_pass`].
pub fn apply_wide_dead_assignment_pass(func: &mut PreHirFunction) -> bool {
    defuse_dead_assignment_fixpoint_pass(func)
}

fn wide_dead_assignment_rerun_admission_enabled() -> bool {
    // NOT cached (unlike its siblings in this sweep): unit tests below
    // toggle this exact env var at runtime via `set_var`/`remove_var`
    // (see `WideDeadRerunAdmissionEnvGuard`) to exercise both the enabled
    // and disabled paths within the same test binary process. A `OnceLock`
    // here would freeze on whichever value the first caller observed.
    std::env::var("FISSION_ENABLE_WIDE_DEAD_ASSIGNMENT_RERUN_ADMISSION")
        .map(|value| {
            let normalized = value.trim().to_ascii_lowercase();
            normalized == "1" || normalized == "true" || normalized == "yes" || normalized == "on"
        })
        .unwrap_or(false)
}

fn wide_dead_assignment_rerun_admitted(func: &PreHirFunction) -> bool {
    if !wide_dead_assignment_rerun_admission_enabled() {
        return true;
    }
    count_hir_stmts_for_wide_dead_assignment(&func.body) <= WIDE_DEAD_ASSIGNMENT_RERUN_STMT_LIMIT
        && func.locals.len() <= WIDE_DEAD_ASSIGNMENT_RERUN_LOCAL_LIMIT
}

fn count_hir_stmts_for_wide_dead_assignment(stmts: &[PreHirStmt]) -> usize {
    fn count_stmt(stmt: &PreHirStmt) -> usize {
        match stmt {
            PreHirStmt::Block(stmts)
            | PreHirStmt::While { body: stmts, .. }
            | PreHirStmt::DoWhile { body: stmts, .. } => {
                1 + count_hir_stmts_for_wide_dead_assignment(stmts)
            }
            PreHirStmt::Switch { cases, default, .. } => {
                1 + cases
                    .iter()
                    .map(|case| count_hir_stmts_for_wide_dead_assignment(&case.body))
                    .sum::<usize>()
                    + count_hir_stmts_for_wide_dead_assignment(default)
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                1 + count_hir_stmts_for_wide_dead_assignment(then_body)
                    + count_hir_stmts_for_wide_dead_assignment(else_body)
            }
            _ => 1,
        }
    }

    stmts.iter().map(count_stmt).sum()
}

/// Temps no observable use can read: every read of one is in the right-hand
/// side of a side-effect-free assignment to another such temp (or to itself).
///
/// A read is observable -- a root -- anywhere else: a condition, a return, a
/// call argument, an address, a store, an assignment to a non-temp, an
/// assignment whose right-hand side has a side effect, or a binding's
/// initializer (`roots`). A temp is live when a
/// root reads it or when it feeds a pure assignment to a live temp; the rest
/// are dead. Names merge every definition of a variable, so the result is a
/// may-reach over-approximation: a temp is dead only when no definition of it
/// reaches a root through any chain of pure temp assignments. That is what a
/// use count of zero cannot see: `x = x & m;` inside a loop reads `x`, so `x`
/// is never unused, yet nothing outside the update ever reads it.
fn dead_temp_names(
    body: &[PreHirStmt],
    temp_names: &crate::HashSet<String>,
    roots: &crate::HashSet<String>,
) -> crate::HashSet<String> {
    let mut assigns: Vec<(&str, &PreHirExpr)> = Vec::new();
    collect_pure_temp_assigns(body, temp_names, &mut assigns);

    // Reads inside pure temp right-hand sides, and what each temp's
    // definitions read.
    let mut inner: HashMap<&str, usize> = HashMap::default();
    let mut reads_of: HashMap<&str, Vec<&str>> = HashMap::default();
    for (lhs, rhs) in &assigns {
        let uses = DefUseRefMap::expr_uses(rhs);
        let entry = reads_of.entry(*lhs).or_default();
        for (name, count) in uses {
            *inner.entry(name).or_default() += count;
            entry.push(name);
        }
    }

    let total = DefUseRefMap::build_uses(body);
    let mut live: crate::HashSet<&str> = total
        .iter()
        .filter(|(name, count)| **count > inner.get(*name).copied().unwrap_or(0))
        .map(|(name, _)| *name)
        .chain(roots.iter().map(String::as_str))
        .collect();
    let mut work: Vec<&str> = live.iter().copied().collect();
    while let Some(name) = work.pop() {
        if let Some(reads) = reads_of.get(name) {
            for read in reads {
                if live.insert(read) {
                    work.push(read);
                }
            }
        }
    }

    temp_names
        .iter()
        .filter(|name| !live.contains(name.as_str()))
        .cloned()
        .collect()
}

/// `name = rhs` statements, at any depth, that assign a temp a value with no
/// side effect.
fn collect_pure_temp_assigns<'a>(
    stmts: &'a [PreHirStmt],
    temp_names: &crate::HashSet<String>,
    out: &mut Vec<(&'a str, &'a PreHirExpr)>,
) {
    for stmt in stmts {
        collect_pure_temp_assigns_in(stmt, temp_names, out);
    }
}

fn collect_pure_temp_assigns_in<'a>(
    stmt: &'a PreHirStmt,
    temp_names: &crate::HashSet<String>,
    out: &mut Vec<(&'a str, &'a PreHirExpr)>,
) {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } => {
            if temp_names.contains(name.as_str()) && !expr_has_side_effects(rhs) {
                out.push((name.as_str(), rhs));
            }
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => collect_pure_temp_assigns(body, temp_names, out),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            collect_pure_temp_assigns(then_body, temp_names, out);
            collect_pure_temp_assigns(else_body, temp_names, out);
        }
        PreHirStmt::For {
            init, update, body, ..
        } => {
            if let Some(init) = init {
                collect_pure_temp_assigns_in(init, temp_names, out);
            }
            if let Some(update) = update {
                collect_pure_temp_assigns_in(update, temp_names, out);
            }
            collect_pure_temp_assigns(body, temp_names, out);
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                collect_pure_temp_assigns(&case.body, temp_names, out);
            }
            collect_pure_temp_assigns(default, temp_names, out);
        }
        _ => {}
    }
}

fn remove_dead_in_stmts(
    stmts: &mut Vec<PreHirStmt>,
    dead: &crate::HashSet<String>,
    changed: &mut bool,
) {
    // First recurse into nested bodies.
    for stmt in stmts.iter_mut() {
        remove_dead_in_stmt_nested(stmt, dead, changed);
    }

    // Then remove flat-level assignments to dead temps.
    stmts.retain(|stmt| {
        if let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } = stmt
            && dead.contains(name.as_str())
            && !expr_has_side_effects(rhs)
        {
            *changed = true;
            return false;
        }
        true
    });
}

fn remove_dead_in_stmt_nested(
    stmt: &mut PreHirStmt,
    dead: &crate::HashSet<String>,
    changed: &mut bool,
) {
    match stmt {
        PreHirStmt::Block(stmts) => remove_dead_in_stmts(
            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(stmts),
            dead,
            changed,
        ),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            remove_dead_in_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                dead,
                changed,
            );
            remove_dead_in_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                dead,
                changed,
            );
        }
        PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
            remove_dead_in_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                dead,
                changed,
            );
        }
        PreHirStmt::For {
            init, update, body, ..
        } => {
            if let Some(i) = init {
                remove_dead_in_stmt_nested(i, dead, changed);
            }
            if let Some(u) = update {
                remove_dead_in_stmt_nested(u, dead, changed);
            }
            remove_dead_in_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                dead,
                changed,
            );
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases.iter_mut() {
                remove_dead_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    dead,
                    changed,
                );
            }
            remove_dead_in_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                dead,
                changed,
            );
        }
        _ => {}
    }
}

fn collect_temp_like_assignment_names(stmts: &[PreHirStmt], names: &mut crate::HashSet<String>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } => {
                if is_temp_like_assignment_name(name) {
                    names.insert(name.clone());
                }
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => {
                collect_temp_like_assignment_names(body, names);
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    collect_temp_like_assignment_names(std::slice::from_ref(init.as_ref()), names);
                }
                if let Some(update) = update {
                    collect_temp_like_assignment_names(
                        std::slice::from_ref(update.as_ref()),
                        names,
                    );
                }
                collect_temp_like_assignment_names(body, names);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_temp_like_assignment_names(then_body, names);
                collect_temp_like_assignment_names(else_body, names);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_temp_like_assignment_names(&case.body, names);
                }
                collect_temp_like_assignment_names(default, names);
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

fn is_temp_like_assignment_name(name: &str) -> bool {
    name == "result" || name == "retval" || temp_name_suffix(name).is_some()
}

// ── Forward-scan fix helper (used by cleanup.rs callers) ─────────────────────

/// Returns `true` if the forward scan for a single-use temp may skip `stmt`
/// when the variable `name` has ZERO uses inside `stmt`.
///
/// This extends the existing `stmt_allows_forward_scan` logic to pass through
/// loops, switches, and blocks that simply don't mention the variable.
pub fn can_skip_stmt_for_var(stmt: &PreHirStmt, name: &str) -> bool {
    count_any_mention_in_stmt(stmt, name) == 0
}

/// Count all occurrences of `name` in a statement (both reads and the LHS).
fn count_any_mention_in_stmt(stmt: &PreHirStmt, name: &str) -> usize {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            count_mention_lhs(lhs, name) + count_mention_expr(rhs, name)
        }
        PreHirStmt::VaStart { va_list, .. } => count_mention_expr(va_list, name),
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            count_mention_expr(expr, name)
        }
        PreHirStmt::Return(None, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_) => 0,
        PreHirStmt::Block(stmts) => stmts
            .iter()
            .map(|s| count_any_mention_in_stmt(s, name))
            .sum(),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            count_mention_expr(cond, name)
                + then_body
                    .iter()
                    .map(|s| count_any_mention_in_stmt(s, name))
                    .sum::<usize>()
                + else_body
                    .iter()
                    .map(|s| count_any_mention_in_stmt(s, name))
                    .sum::<usize>()
        }
        PreHirStmt::While { cond, body, .. } => {
            count_mention_expr(cond, name)
                + body
                    .iter()
                    .map(|s| count_any_mention_in_stmt(s, name))
                    .sum::<usize>()
        }
        PreHirStmt::DoWhile { body, cond, .. } => {
            body.iter()
                .map(|s| count_any_mention_in_stmt(s, name))
                .sum::<usize>()
                + count_mention_expr(cond, name)
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            let mut total = 0;
            if let Some(i) = init {
                total += count_any_mention_in_stmt(i, name);
            }
            if let Some(c) = cond {
                total += count_mention_expr(c, name);
            }
            if let Some(u) = update {
                total += count_any_mention_in_stmt(u, name);
            }
            total += body
                .iter()
                .map(|s| count_any_mention_in_stmt(s, name))
                .sum::<usize>();
            total
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            count_mention_expr(expr, name)
                + cases
                    .iter()
                    .map(|c| {
                        c.body
                            .iter()
                            .map(|s| count_any_mention_in_stmt(s, name))
                            .sum::<usize>()
                    })
                    .sum::<usize>()
                + default
                    .iter()
                    .map(|s| count_any_mention_in_stmt(s, name))
                    .sum::<usize>()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn u32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn bin(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: u32_ty(),
        }
    }

    fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_string()),
            rhs,
        }
    }

    /// `do { counter = counter - 1; <body> } while (counter != 0); return counter;`
    /// with `counter` a temp the loop condition and the return read.
    fn counted_loop(body: Vec<PreHirStmt>, locals: &[&str]) -> PreHirFunction {
        let mut stmts = vec![assign(
            "uVar0",
            bin(
                PreHirBinaryOp::Sub,
                var("uVar0"),
                PreHirExpr::Const(1, u32_ty()),
            ),
        )];
        stmts.extend(body);
        let mut func = test_func(0, 0);
        func.locals = std::iter::once("uVar0")
            .chain(locals.iter().copied())
            .map(temp_binding)
            .collect();
        func.body = vec![
            PreHirStmt::DoWhile {
                origin: Default::default(),
                body: stmts.into(),
                cond: bin(
                    PreHirBinaryOp::Ne,
                    var("uVar0"),
                    PreHirExpr::Const(0, u32_ty()),
                ),
            },
            PreHirStmt::Return(Some(var("uVar0")), Default::default()),
        ];
        func
    }

    fn assigned_names(func: &PreHirFunction) -> HashSet<String> {
        let mut out = HashSet::default();
        collect_assigned_names(&func.body, &mut out);
        out.into_iter().map(str::to_owned).collect()
    }

    #[test]
    fn a_temp_only_its_own_update_reads_is_dead() {
        // `xVar1 = xVar1 & 0xc7ff` each iteration: read, but only by itself.
        let mut func = counted_loop(
            vec![assign(
                "xVar1",
                bin(
                    PreHirBinaryOp::And,
                    var("xVar1"),
                    PreHirExpr::Const(0xc7ff, u32_ty()),
                ),
            )],
            &["xVar1"],
        );
        assert!(defuse_dead_assignment_pass(&mut func));
        let names = assigned_names(&func);
        assert!(!names.contains("xVar1"), "{:?}", func.body);
        assert!(names.contains("uVar0"), "{:?}", func.body);
    }

    #[test]
    fn temps_that_only_read_each_other_are_dead() {
        // `xVar1 = xVar2 + 1; xVar2 = xVar1 & 7;` -- a cycle nothing else reads.
        let mut func = counted_loop(
            vec![
                assign(
                    "xVar1",
                    bin(
                        PreHirBinaryOp::Add,
                        var("xVar2"),
                        PreHirExpr::Const(1, u32_ty()),
                    ),
                ),
                assign(
                    "xVar2",
                    bin(
                        PreHirBinaryOp::And,
                        var("xVar1"),
                        PreHirExpr::Const(7, u32_ty()),
                    ),
                ),
            ],
            &["xVar1", "xVar2"],
        );
        assert!(defuse_dead_assignment_pass(&mut func));
        let names = assigned_names(&func);
        assert!(
            !names.contains("xVar1") && !names.contains("xVar2"),
            "{:?}",
            func.body
        );
    }

    #[test]
    fn a_temp_chain_that_feeds_a_condition_is_kept() {
        // `xVar1` updates itself and feeds `uVar0`, which the loop condition
        // and the return read: every link is live.
        let mut func = counted_loop(
            vec![
                assign(
                    "xVar1",
                    bin(
                        PreHirBinaryOp::And,
                        var("xVar1"),
                        PreHirExpr::Const(7, u32_ty()),
                    ),
                ),
                assign(
                    "uVar0",
                    bin(PreHirBinaryOp::Add, var("uVar0"), var("xVar1")),
                ),
            ],
            &["xVar1"],
        );
        assert!(!defuse_dead_assignment_pass(&mut func));
        let names = assigned_names(&func);
        assert!(
            names.contains("xVar1") && names.contains("uVar0"),
            "{:?}",
            func.body
        );
    }

    #[test]
    fn a_temp_read_by_a_binding_initializer_is_kept() {
        let mut func = counted_loop(
            vec![assign(
                "xVar1",
                bin(
                    PreHirBinaryOp::And,
                    var("xVar1"),
                    PreHirExpr::Const(7, u32_ty()),
                ),
            )],
            &["xVar1"],
        );
        let mut reader = temp_binding("xVar9");
        reader.initializer = Some(var("xVar1"));
        func.locals.push(reader);
        assert!(!defuse_dead_assignment_pass(&mut func));
        assert!(assigned_names(&func).contains("xVar1"), "{:?}", func.body);
    }

    // prelude via parent
    use std::sync::{Mutex, MutexGuard};

    /// Process-wide env is shared across parallel tests; serialize mutations that toggle admission.
    static WIDE_DEAD_RERUN_ENV_LOCK: Mutex<()> = Mutex::new(());

    struct WideDeadRerunAdmissionEnvGuard(MutexGuard<'static, ()>);

    impl WideDeadRerunAdmissionEnvGuard {
        fn set_enabled() -> Self {
            let guard = WIDE_DEAD_RERUN_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // SAFETY: `guard` is `WIDE_DEAD_RERUN_ENV_LOCK`, which every test that toggles this
            // variable takes; it is held until this guard is dropped. Rust-side readers go through
            // `std`'s own env lock; this does not exclude a C-level `getenv` on another test
            // thread, and none is known here.
            unsafe {
                std::env::set_var("FISSION_ENABLE_WIDE_DEAD_ASSIGNMENT_RERUN_ADMISSION", "1");
            }
            Self(guard)
        }
    }

    impl Drop for WideDeadRerunAdmissionEnvGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` still holds `WIDE_DEAD_RERUN_ENV_LOCK`: a struct's fields are
            // dropped after `drop` returns.
            unsafe {
                std::env::remove_var("FISSION_ENABLE_WIDE_DEAD_ASSIGNMENT_RERUN_ADMISSION");
            }
        }
    }

    #[test]
    fn unsigned_widening_masks_sign_stored_constant_to_source_width() {
        let ity = |bits, signed| NirType::Int { bits, signed };
        for (bits, raw, expected) in [
            (8, -1, 0xff),
            (16, -2, 0xfffe),
            (32, -1, 0xffff_ffff),
            (32, -1_840_700_269, 0x9249_2493),
        ] {
            for signed in [false, true] {
                let mut expr = PreHirExpr::Cast {
                    ty: ity(64, false),
                    expr: Box::new(PreHirExpr::Const(raw, ity(bits, signed))),
                };
                let before = eval_hir_expr_with_const_env(&expr, &HashMap::default()).unwrap();
                assert_eq!(before.0, expected);
                assert!(fold_expr_hir(&mut expr));
                assert_eq!(expr, PreHirExpr::Const(expected, ity(64, false)));
            }
        }
        // Retain the existing sign-stored signed extension semantics.
        assert_eq!(
            eval_cast_const(-1, &ity(32, true), &ity(64, true)),
            Some(-1)
        );
        assert_eq!(
            eval_cast_const(-1_840_700_269, &ity(32, false), &ity(64, true)),
            Some(-1_840_700_269)
        );
    }

    /// No `i64` holds the zero extension of `0xffff_ffff_ffff_ffff:u64` to 128
    /// bits, whatever the signedness of the destination: `-1` there is all ones.
    #[test]
    fn a_wide_widening_of_a_negative_unsigned_constant_is_not_folded() {
        let ity = |bits, signed| NirType::Int { bits, signed };
        for signed in [false, true] {
            assert_eq!(
                eval_cast_const(-1, &ity(64, false), &ity(128, signed)),
                None
            );
            assert_eq!(
                eval_cast_const(5, &ity(64, false), &ity(128, signed)),
                Some(5)
            );
        }
        assert_eq!(
            eval_cast_const(-1, &ity(64, true), &ity(128, true)),
            Some(-1)
        );
    }

    fn temp_binding(name: &str) -> PreHirBinding {
        PreHirBinding {
            name: name.to_string(),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }
    }

    fn assign_dead_temp(name: &str, value: i64) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_string()),
            rhs: PreHirExpr::Const(
                value,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            ),
        }
    }

    fn test_func(stmt_count: usize, local_count: usize) -> PreHirFunction {
        let body = (0..stmt_count)
            .map(|idx| assign_dead_temp(&format!("xVar{idx}"), idx as i64))
            .collect();
        let locals = (0..local_count)
            .map(|idx| temp_binding(&format!("xVar{idx}")))
            .collect();
        PreHirFunction {
            variadic_fixed_arity: None,
            name: "wide_dead_assignment_test".to_string(),
            params: Vec::new(),
            locals,
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            body,
            calling_convention: Default::default(),
            int_param_offsets: Vec::new(),
            float_param_offsets: Vec::new(),
            float_param_regs: Vec::new(),
            float_shares_int_slots: false,
            abi_register_names: Default::default(),
            is_64bit: true,
            is_big_endian: false,
            suppress_entry_register_params: false,
            callee_observed_max_arity: Default::default(),
            callee_summaries: Default::default(),
        }
    }

    #[test]
    fn definition_dependencies_keep_later_address_contributors() {
        let uint = NirType::Int {
            bits: 64,
            signed: false,
        };
        let body = vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("base_alias".into()),
                rhs: PreHirExpr::Var("base_param".into()),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("cursor".into()),
                rhs: PreHirExpr::Var("index".into()),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("cursor".into()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("cursor".into())),
                    rhs: Box::new(PreHirExpr::Var("base_alias".into())),
                    ty: uint,
                },
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("value".into()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("cursor".into())),
                    ty: NirType::Int {
                        bits: 8,
                        signed: false,
                    },
                },
            },
        ];
        let dependencies = DefinitionDependencyMap::build(&body);
        let roots = ["base_param".to_string(), "limit_param".to_string()]
            .into_iter()
            .collect::<HashSet<_>>();

        assert_eq!(
            dependencies.roots_reaching("cursor", &roots),
            ["base_param".to_string()]
                .into_iter()
                .collect::<HashSet<_>>()
        );
        let contributors = dependencies.address_contributors(&body, &roots);
        assert!(contributors.contains_key("cursor"));
        assert!(contributors.contains_key("base_alias"));
        assert!(contributors.contains_key("base_param"));
        assert!(!contributors.contains_key("index"));
    }

    #[test]
    fn root_reachability_proof_keeps_loop_carried_scc_members() {
        let uint = NirType::Int {
            bits: 32,
            signed: false,
        };
        let body = vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("cursor".into()),
                rhs: PreHirExpr::Var("buffer_param".into()),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("cursor_word".into()),
                rhs: PreHirExpr::Var("cursor".into()),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("cursor_word".into()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("cursor_word".into())),
                    rhs: Box::new(PreHirExpr::Const(1, uint)),
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                },
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("cursor".into()),
                rhs: PreHirExpr::Var("cursor_word".into()),
            },
        ];
        let dependencies = DefinitionDependencyMap::build(&body);
        let roots = ["buffer_param".to_string()]
            .into_iter()
            .collect::<HashSet<_>>();

        assert_eq!(
            dependencies.nodes_reaching_roots("cursor", &roots),
            [
                "buffer_param".to_string(),
                "cursor".to_string(),
                "cursor_word".to_string(),
            ]
            .into_iter()
            .collect::<HashSet<_>>()
        );
    }

    /// A closure built once for a fixed set of roots must answer every query
    /// as the one-shot methods do, including loop-carried definitions (a cycle
    /// whose root is reached through another edge), bindings that reach no
    /// root, and names the map has never seen.
    #[test]
    fn shared_reachability_answers_like_the_one_shot_queries() {
        let ptr = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        let var = |name: &str| PreHirExpr::Var(name.into());
        let assign = |lhs: &str, rhs: PreHirExpr| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(lhs.into()),
            rhs,
        };
        let body = vec![
            assign("a", var("param_1")),
            assign("b", var("a")),
            // Loop-carried: `c` depends on itself and on `b`.
            assign(
                "c",
                PreHirExpr::PtrOffset {
                    base: Box::new(var("c")),
                    offset: 8,
                },
            ),
            assign(
                "c",
                PreHirExpr::Cast {
                    expr: Box::new(var("b")),
                    ty: ptr,
                },
            ),
            assign("unrelated", var("other")),
            assign("d", var("unrelated")),
        ];
        let dependencies = DefinitionDependencyMap::build(&body);
        let roots = ["param_1", "param_2"]
            .into_iter()
            .map(str::to_string)
            .collect::<HashSet<_>>();
        let address = dependencies.address_reachability(&roots);
        let plain = dependencies.dependency_reachability(&roots);

        for name in [
            "param_1",
            "a",
            "b",
            "c",
            "d",
            "unrelated",
            "other",
            "param_2",
            "never_seen",
        ] {
            assert_eq!(
                address.roots_reaching(name),
                dependencies.address_roots_reaching(name, &roots),
                "address roots for {name}"
            );
            assert_eq!(
                plain.nodes_reaching(name),
                dependencies.nodes_reaching_roots(name, &roots),
                "nodes for {name}"
            );
        }
        // Not vacuous: something is actually reached.
        assert!(!plain.nodes_reaching("b").is_empty());
        assert!(plain.nodes_reaching("d").is_empty());
    }

    /// The identity closure built once for a set of roots answers each
    /// binding as `identity_roots_reaching` does: through copies and casts,
    /// through a copy cycle, not through a pointer offset, and with nothing
    /// for a binding that reaches no root or was never seen.
    #[test]
    fn shared_identity_reachability_answers_like_the_one_shot_query() {
        let ptr = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        let var = |name: &str| PreHirExpr::Var(name.into());
        let assign = |lhs: &str, rhs: PreHirExpr| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(lhs.into()),
            rhs,
        };
        let body = vec![
            assign("cursor", var("head")),
            assign(
                "copy",
                PreHirExpr::Cast {
                    expr: Box::new(var("cursor")),
                    ty: ptr,
                },
            ),
            assign(
                "advanced",
                PreHirExpr::PtrOffset {
                    base: Box::new(var("copy")),
                    offset: 8,
                },
            ),
            // A copy cycle with one value source.
            assign("saved", var("copy")),
            assign("copy", var("saved")),
            assign("unrelated", var("other")),
        ];
        let dependencies = DefinitionDependencyMap::build(&body);
        let roots = ["head", "cursor", "advanced", "saved"]
            .into_iter()
            .map(str::to_string)
            .collect::<HashSet<_>>();
        let identity = dependencies.identity_reachability(&roots);

        let mut reached = 0;
        for name in [
            "head",
            "cursor",
            "copy",
            "advanced",
            "saved",
            "unrelated",
            "other",
            "never_seen",
        ] {
            let expected = dependencies.identity_roots_reaching(name, &roots);
            assert_eq!(identity.roots_reaching(name), expected, "roots for {name}");
            reached += expected.len();
        }
        // Not vacuous: copies reach their source, an offset stops the walk,
        // and a binding outside the web reaches nothing.
        assert!(identity.roots_reaching("copy").contains("head"));
        assert_eq!(
            identity.roots_reaching("advanced"),
            ["advanced".to_string()].into_iter().collect::<HashSet<_>>()
        );
        assert!(identity.roots_reaching("unrelated").is_empty());
        assert!(reached >= 6, "{reached}");
    }

    #[test]
    fn identity_roots_follow_copies_but_stop_at_pointer_offsets() {
        let pointer_ty = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        let body = vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("cursor".into()),
                rhs: PreHirExpr::Var("head".into()),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("copy".into()),
                rhs: PreHirExpr::Cast {
                    expr: Box::new(PreHirExpr::Var("cursor".into())),
                    ty: pointer_ty.clone(),
                },
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("advanced".into()),
                rhs: PreHirExpr::PtrOffset {
                    base: Box::new(PreHirExpr::Var("copy".into())),
                    offset: 8,
                },
            },
        ];
        let dependencies = DefinitionDependencyMap::build(&body);
        let roots = ["head", "cursor", "copy", "advanced"]
            .into_iter()
            .map(str::to_string)
            .collect::<HashSet<_>>();

        assert_eq!(
            dependencies.identity_roots_reaching("copy", &roots),
            ["copy", "cursor", "head"]
                .into_iter()
                .map(str::to_string)
                .collect::<HashSet<_>>()
        );
        assert_eq!(
            dependencies.identity_roots_reaching("advanced", &roots),
            ["advanced".to_string()].into_iter().collect::<HashSet<_>>()
        );
    }

    #[test]
    fn identity_roots_do_not_forward_an_alias_across_redefinition() {
        let copy = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("cursor".into()),
            rhs: PreHirExpr::Var("head".into()),
        };
        let advance = PreHirExpr::PtrOffset {
            base: Box::new(PreHirExpr::Var("cursor".into())),
            offset: 1,
        };
        let roots = ["head", "cursor", "saved"]
            .into_iter()
            .map(str::to_string)
            .collect::<HashSet<_>>();
        for replacement in [
            advance,
            PreHirExpr::Select {
                cond: Box::new(PreHirExpr::Var("condition".into())),
                then_expr: Box::new(PreHirExpr::Var("head".into())),
                else_expr: Box::new(PreHirExpr::Const(0, NirType::Unknown)),
                ty: NirType::Unknown,
            },
        ] {
            let redefine = PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("cursor".into()),
                rhs: replacement,
            };
            for defs in [
                vec![copy.clone(), redefine.clone()],
                vec![redefine, copy.clone()],
            ] {
                let mut body = defs;
                body.push(PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("saved".into()),
                    rhs: PreHirExpr::Var("cursor".into()),
                });
                let dependencies = DefinitionDependencyMap::build(&body);
                assert_eq!(
                    dependencies.identity_roots_reaching("saved", &roots),
                    ["saved", "cursor"]
                        .into_iter()
                        .map(str::to_string)
                        .collect::<HashSet<_>>()
                );
                assert!(
                    dependencies
                        .address_roots_reaching("saved", &roots)
                        .contains("head"),
                    "address contributors remain conservative possible roots"
                );
            }
        }
    }

    #[test]
    fn identity_roots_require_the_same_source_across_copy_definitions() {
        let copy = |destination: &str, source: &str| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(destination.into()),
            rhs: PreHirExpr::Var(source.into()),
        };
        let roots = ["head", "cursor", "next", "saved"]
            .into_iter()
            .map(str::to_string)
            .collect::<HashSet<_>>();
        for defs in [
            vec![copy("cursor", "head"), copy("cursor", "next")],
            vec![copy("cursor", "next"), copy("cursor", "head")],
        ] {
            let mut body = defs;
            body.push(copy("cursor", "cursor"));
            body.push(copy("saved", "cursor"));
            let dependencies = DefinitionDependencyMap::build(&body);
            assert_eq!(
                dependencies.identity_roots_reaching("saved", &roots),
                ["saved", "cursor"]
                    .into_iter()
                    .map(str::to_string)
                    .collect::<HashSet<_>>()
            );
            assert!(
                dependencies
                    .address_roots_reaching("saved", &roots)
                    .contains("head")
            );
            assert!(
                dependencies
                    .address_roots_reaching("saved", &roots)
                    .contains("next")
            );
        }
        let body = vec![
            copy("cursor", "head"),
            copy("cursor", "cursor"),
            copy("cursor", "head"),
        ];
        assert_eq!(
            DefinitionDependencyMap::build(&body).identity_roots_reaching("cursor", &roots),
            ["cursor", "head"]
                .into_iter()
                .map(str::to_string)
                .collect::<HashSet<_>>()
        );
    }

    #[test]
    fn identity_roots_require_identical_select_alternatives() {
        let roots = ["left", "right", "selected"]
            .into_iter()
            .map(str::to_string)
            .collect::<HashSet<_>>();
        for alternative in ["left", "right"] {
            let body = vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("selected".into()),
                rhs: PreHirExpr::Select {
                    cond: Box::new(PreHirExpr::Var("condition".into())),
                    then_expr: Box::new(PreHirExpr::Var("left".into())),
                    else_expr: Box::new(PreHirExpr::Var(alternative.into())),
                    ty: NirType::Unknown,
                },
            }];
            let reached =
                DefinitionDependencyMap::build(&body).identity_roots_reaching("selected", &roots);
            assert_eq!(reached.contains("left"), alternative == "left");
            assert!(!reached.contains("right"));
        }
        let copy = |a: &str, b: &str| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(a.into()),
            rhs: PreHirExpr::Var(b.into()),
        };
        let body = vec![copy("left", "right"), copy("right", "left")];
        assert_eq!(
            DefinitionDependencyMap::build(&body).identity_roots_reaching("left", &roots),
            ["left", "right"]
                .into_iter()
                .map(str::to_string)
                .collect::<HashSet<_>>()
        );
    }

    #[test]
    fn memory_load_value_does_not_inherit_address_provenance() {
        let uint = NirType::Int {
            bits: 64,
            signed: false,
        };
        let byte = NirType::Int {
            bits: 8,
            signed: false,
        };
        let add = |lhs: &str, rhs: &str| PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var(lhs.to_string())),
            rhs: Box::new(PreHirExpr::Var(rhs.to_string())),
            ty: uint.clone(),
        };
        let body = vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("base_alias".into()),
                rhs: PreHirExpr::Var("base_param".into()),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("loaded_value".into()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(add("base_alias", "index")),
                    ty: byte.clone(),
                },
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("accumulator".into()),
                rhs: add("accumulator", "loaded_value"),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("result".into()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(add("base_alias", "accumulator")),
                    ty: byte,
                },
            },
        ];
        let dependencies = DefinitionDependencyMap::build(&body);
        let roots = ["base_param".to_string()]
            .into_iter()
            .collect::<HashSet<_>>();
        let contributors = dependencies.address_contributors(&body, &roots);

        assert!(contributors.contains_key("base_param"));
        assert!(contributors.contains_key("base_alias"));
        assert!(!contributors.contains_key("index"));
        assert!(!contributors.contains_key("loaded_value"));
        assert!(!contributors.contains_key("accumulator"));
    }

    #[test]
    fn wide_dead_assignment_rerun_admission_allows_small_function() {
        let _env = WideDeadRerunAdmissionEnvGuard::set_enabled();
        let func = test_func(10, 10);
        assert!(wide_dead_assignment_rerun_admitted(&func));
    }

    #[test]
    fn wide_dead_assignment_rerun_admission_skips_large_stmt_budget() {
        let _env = WideDeadRerunAdmissionEnvGuard::set_enabled();
        let func = test_func(221, 10);
        assert!(!wide_dead_assignment_rerun_admitted(&func));
    }

    #[test]
    fn wide_dead_assignment_rerun_admission_skips_large_local_budget() {
        let _env = WideDeadRerunAdmissionEnvGuard::set_enabled();
        let func = test_func(10, 161);
        assert!(!wide_dead_assignment_rerun_admitted(&func));
    }

    #[test]
    fn wide_dead_assignment_first_pass_still_runs_when_admission_skips() {
        let _env = WideDeadRerunAdmissionEnvGuard::set_enabled();
        let mut func = test_func(221, 221);
        assert!(apply_wide_dead_assignment_pass(&mut func));
        assert!(func.body.is_empty());
    }

    #[test]
    fn fold_respects_sub64_signed_and_unsigned_operand_widths() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };

        // ~0_i32 == 0xFFFF_FFFF (-1 in 32-bit); signed < 0 must evaluate to true (1).
        let mut slt_not = PreHirExpr::Binary {
            op: PreHirBinaryOp::SLt,
            lhs: Box::new(PreHirExpr::Unary {
                op: PreHirUnaryOp::BitNot,
                expr: Box::new(PreHirExpr::Const(0, i32_ty.clone())),
                ty: i32_ty.clone(),
            }),
            rhs: Box::new(PreHirExpr::Const(0, i32_ty.clone())),
            ty: NirType::Bool,
        };
        assert!(fold_expr_hir(&mut slt_not));
        assert!(matches!(slt_not, PreHirExpr::Const(1, NirType::Bool)));

        // Arithmetic right shift of 32-bit sign bit 0x8000_0000 >> 1 == 0xC000_0000.
        let mut sar = PreHirExpr::Binary {
            op: PreHirBinaryOp::Sar,
            lhs: Box::new(PreHirExpr::Const(0x8000_0000, i32_ty.clone())),
            rhs: Box::new(PreHirExpr::Const(1, i32_ty.clone())),
            ty: i32_ty.clone(),
        };
        assert!(fold_expr_hir(&mut sar));
        assert!(matches!(sar, PreHirExpr::Const(0xC000_0000, _)));

        // Logical right shift of sign-extended -1_i64 as u32 >> 1 == 0x7FFF_FFFF.
        let mut shr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(PreHirExpr::Const(-1, u32_ty.clone())),
            rhs: Box::new(PreHirExpr::Const(1, u32_ty.clone())),
            ty: u32_ty.clone(),
        };
        assert!(fold_expr_hir(&mut shr));
        assert!(matches!(shr, PreHirExpr::Const(0x7FFF_FFFF, _)));

        // Unsigned -1_i64 (0xFFFF_FFFF_u32) < 0_u32 must be false (0), and Div (-2_u32 / 2_u32) == 0x7FFF_FFFF.
        let mut ult = PreHirExpr::Binary {
            op: PreHirBinaryOp::Lt,
            lhs: Box::new(PreHirExpr::Const(-1, u32_ty.clone())),
            rhs: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
            ty: NirType::Bool,
        };
        assert!(fold_expr_hir(&mut ult));
        assert!(matches!(ult, PreHirExpr::Const(0, NirType::Bool)));

        // The same u32 value held masked (0xFFFF_FFFF) and sign-extended (-1)
        // compares equal, and neither is below the other.
        let mut ult_mixed = PreHirExpr::Binary {
            op: PreHirBinaryOp::Lt,
            lhs: Box::new(PreHirExpr::Const(0xFFFF_FFFF, u32_ty.clone())),
            rhs: Box::new(PreHirExpr::Const(-1, u32_ty.clone())),
            ty: NirType::Bool,
        };
        assert!(fold_expr_hir(&mut ult_mixed));
        assert!(matches!(ult_mixed, PreHirExpr::Const(0, NirType::Bool)));
        let mut eq_mixed = PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(PreHirExpr::Const(0xFFFF_FFFF, u32_ty.clone())),
            rhs: Box::new(PreHirExpr::Const(-1, u32_ty.clone())),
            ty: NirType::Bool,
        };
        assert!(fold_expr_hir(&mut eq_mixed));
        assert!(matches!(eq_mixed, PreHirExpr::Const(1, NirType::Bool)));

        let mut udiv = PreHirExpr::Binary {
            op: PreHirBinaryOp::Div,
            lhs: Box::new(PreHirExpr::Const(-2, u32_ty.clone())),
            rhs: Box::new(PreHirExpr::Const(2, u32_ty.clone())),
            ty: u32_ty,
        };
        assert!(fold_expr_hir(&mut udiv));
        assert!(matches!(udiv, PreHirExpr::Const(0x7FFF_FFFF, _)));

        // `INT_SEXT` of an `imul` immediate: `(long long)Const(-1840700269, u32)`
        // keeps the sign-extended value the builder stored.
        let mut sext_imm = PreHirExpr::Cast {
            ty: NirType::Int {
                bits: 64,
                signed: true,
            },
            expr: Box::new(PreHirExpr::Const(
                -1_840_700_269,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
        };
        assert!(fold_expr_hir(&mut sext_imm));
        assert!(
            matches!(sext_imm, PreHirExpr::Const(-1_840_700_269, _)),
            "{sext_imm:?}"
        );

        // The lowering states `INT_SEXT` of a narrow value as a cast to the
        // operand's own signed width first: `(long long)(int)Const(0x92492493)`
        // sign-extends. Folding it zero-extended it into 2454267027.
        let mut sext_stated = PreHirExpr::Cast {
            ty: NirType::Int {
                bits: 64,
                signed: true,
            },
            expr: Box::new(PreHirExpr::Cast {
                ty: NirType::Int {
                    bits: 32,
                    signed: true,
                },
                expr: Box::new(PreHirExpr::Const(
                    0x9249_2493,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                )),
            }),
        };
        assert!(fold_expr_hir(&mut sext_stated));
        assert!(
            matches!(sext_stated, PreHirExpr::Const(-1_840_700_269, _)),
            "{sext_stated:?}"
        );

        // Zero-extension negative controls: the destination is unsigned, so the
        // source's signedness must not turn it into a sign extension.
        let ity = |bits: u32, signed: bool| NirType::Int { bits, signed };
        let mut zext_signed_typed = PreHirExpr::Cast {
            ty: ity(64, false),
            expr: Box::new(PreHirExpr::Const(0x8000_0000, ity(32, true))),
        };
        assert!(fold_expr_hir(&mut zext_signed_typed));
        assert!(
            matches!(zext_signed_typed, PreHirExpr::Const(0x8000_0000, _)),
            "{zext_signed_typed:?}"
        );
        // INT_SEXT 0xffff:2 -> 4, then INT_ZEXT -> 8 is 0xFFFF_FFFF.
        let mut sext_then_zext = PreHirExpr::Cast {
            ty: ity(64, false),
            expr: Box::new(PreHirExpr::Cast {
                ty: ity(32, true),
                expr: Box::new(PreHirExpr::Cast {
                    ty: ity(16, true),
                    expr: Box::new(PreHirExpr::Const(0xffff, ity(16, false))),
                }),
            }),
        };
        assert!(fold_expr_hir(&mut sext_then_zext));
        assert!(
            matches!(sext_then_zext, PreHirExpr::Const(0xFFFF_FFFF, _)),
            "{sext_then_zext:?}"
        );

        // Signed 32-bit MIN / -1 must not fold.
        let mut sdiv_overflow = PreHirExpr::Binary {
            op: PreHirBinaryOp::Div,
            lhs: Box::new(PreHirExpr::Const(0x8000_0000_i64, i32_ty.clone())),
            rhs: Box::new(PreHirExpr::Const(-1, i32_ty.clone())),
            ty: i32_ty,
        };
        assert!(!fold_expr_hir(&mut sdiv_overflow));
    }

    /// A constant holds 64 bits, so an operation on a wider type folds only
    /// when its value fits: a 128-bit mask shifted past bit 63 was folded to
    /// another mask.
    #[test]
    fn a_wide_operation_folds_only_to_a_value_that_fits() {
        let wide = NirType::Int {
            bits: 128,
            signed: false,
        };
        let constant = |value: i64| Box::new(PreHirExpr::Const(value, wide.clone()));
        let fold = |op, a: i64, b: i64| {
            let mut expr = PreHirExpr::Binary {
                op,
                lhs: constant(a),
                rhs: constant(b),
                ty: wide.clone(),
            };
            fold_expr(&mut expr);
            match expr {
                PreHirExpr::Const(value, _) => Some(value),
                _ => None,
            }
        };
        assert_eq!(fold(PreHirBinaryOp::Shl, 0xffff_ffff, 64), None);
        assert_eq!(fold(PreHirBinaryOp::Shl, 0xffff_ffff, 32), None);
        assert_eq!(
            fold(PreHirBinaryOp::Shl, 0xffff, 32),
            Some(0xffff_0000_0000)
        );
        assert_eq!(fold(PreHirBinaryOp::Shr, 0xffff, 64), None);
        assert_eq!(fold(PreHirBinaryOp::Shr, 0, 71), Some(0));
        assert_eq!(fold(PreHirBinaryOp::Div, 0, i64::MIN), Some(0));
        assert_eq!(fold(PreHirBinaryOp::Div, 0, 0), None);
        assert_eq!(fold(PreHirBinaryOp::Mul, 1 << 40, 1 << 40), None);
        assert_eq!(fold(PreHirBinaryOp::Sub, 1, 2), None);
        assert_eq!(fold(PreHirBinaryOp::Add, i64::MAX, 1), None);
        assert_eq!(fold(PreHirBinaryOp::And, -1, 0xff), None);
        assert_eq!(fold(PreHirBinaryOp::And, 0xff0, 0xff), Some(0xf0));
        let mut complement = PreHirExpr::Unary {
            op: PreHirUnaryOp::BitNot,
            expr: constant(0xffff_ffff),
            ty: wide.clone(),
        };
        assert!(!fold_expr(&mut complement));
    }

    /// A shift or division whose operand is wider than its result: C (and the
    /// evaluator `verify` checks the printed tree with) shifts and divides at
    /// the operand's width and only then narrows. Narrowing the operand to the
    /// result width first drops the bits that shift down into range.
    #[test]
    fn fold_shifts_and_divides_at_the_operand_width_not_the_result_width() {
        let ity = |bits: u32, signed: bool| NirType::Int { bits, signed };
        let bin = |op, a: i64, a_ty: NirType, b: i64, ty: NirType| PreHirExpr::Binary {
            op,
            lhs: Box::new(PreHirExpr::Const(a, a_ty)),
            rhs: Box::new(PreHirExpr::Const(b, ity(32, false))),
            ty,
        };
        // Each case: (expr, the only value a fold may produce).
        let cases = [
            // (u32)(0x1_0000_0000 >> 8) == 0x0100_0000
            (
                bin(
                    PreHirBinaryOp::Shr,
                    0x1_0000_0000,
                    ity(64, false),
                    8,
                    ity(32, false),
                ),
                0x0100_0000,
            ),
            // (int)(0x8000_0000LL >> 4) == 0x0800_0000: bit 31 is not the
            // sign of a 64-bit operand.
            (
                bin(
                    PreHirBinaryOp::Sar,
                    0x8000_0000,
                    ity(64, true),
                    4,
                    ity(32, true),
                ),
                0x0800_0000,
            ),
            // (uint)(0x1_0000_0000 / 2) == 0x8000_0000
            (
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Div,
                    lhs: Box::new(PreHirExpr::Const(0x1_0000_0000, ity(64, false))),
                    rhs: Box::new(PreHirExpr::Const(2, ity(64, false))),
                    ty: ity(32, false),
                },
                0x8000_0000,
            ),
        ];
        for (expr, want) in cases {
            let mut folded = expr.clone();
            if fold_expr_hir(&mut folded) {
                let PreHirExpr::Const(got, _) = folded else {
                    panic!("{folded:?}");
                };
                assert_eq!(
                    zero_extend_bits(got, 32),
                    want,
                    "{expr:?} folded to {got:#x}"
                );
            }
        }
    }
}

fn count_mention_lhs(lhs: &PreHirLValue, name: &str) -> usize {
    match lhs {
        // The direct write to name counts as a mention (redefinition guard).
        PreHirLValue::Var(n) => usize::from(n == name),
        PreHirLValue::Deref { ptr, .. } => count_mention_expr(ptr, name),
        PreHirLValue::Index { base, index, .. } => {
            count_mention_expr(base, name) + count_mention_expr(index, name)
        }
        PreHirLValue::FieldAccess { base, .. } => count_mention_expr(base, name),
    }
}

fn count_mention_expr(expr: &PreHirExpr, name: &str) -> usize {
    match expr {
        PreHirExpr::Var(n) | PreHirExpr::AddressOfGlobal(n) | PreHirExpr::AddressOfLocal(n) => {
            usize::from(n.as_str() == name)
        }
        PreHirExpr::Const(_, _) => 0,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => count_mention_expr(expr, name),
        PreHirExpr::FieldAccess { base, .. } => count_mention_expr(base, name),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            count_mention_expr(lhs, name) + count_mention_expr(rhs, name)
        }
        PreHirExpr::Call { args, .. } => args.iter().map(|a| count_mention_expr(a, name)).sum(),
        PreHirExpr::Index { base, index, .. } => {
            count_mention_expr(base, name) + count_mention_expr(index, name)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            count_mention_expr(cond, name)
                + count_mention_expr(then_expr, name)
                + count_mention_expr(else_expr, name)
        }
    }
}

pub fn stabilize_repeated_pure_exprs(func: &mut PreHirFunction) -> usize {
    let mut next_temp_id = next_temp_name_seed(&func.locals);
    stabilize_repeated_pure_exprs_in_stmts(&mut func.body, &mut func.locals, &mut next_temp_id)
}

fn stabilize_repeated_pure_exprs_in_stmts(
    stmts: &mut Vec<PreHirStmt>,
    locals: &mut Vec<PreHirBinding>,
    next_temp_id: &mut u32,
) -> usize {
    let mut changed = 0usize;
    let mut rewritten = Vec::with_capacity(stmts.len());

    for mut stmt in stmts.drain(..) {
        match &mut stmt {
            PreHirStmt::Block(body) => {
                changed += stabilize_repeated_pure_exprs_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    locals,
                    next_temp_id,
                );
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                changed += stabilize_repeated_pure_exprs_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    locals,
                    next_temp_id,
                );
                changed += stabilize_repeated_pure_exprs_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    locals,
                    next_temp_id,
                );
                if let Some((temp_stmt, stabilized_cond)) =
                    stabilize_expr_with_temp(cond, locals, next_temp_id)
                {
                    rewritten.push(temp_stmt);
                    *cond = stabilized_cond;
                    changed += 1;
                }
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                for case in cases.iter_mut() {
                    changed += stabilize_repeated_pure_exprs_in_stmts(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        locals,
                        next_temp_id,
                    );
                }
                changed += stabilize_repeated_pure_exprs_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    locals,
                    next_temp_id,
                );
                if let Some((temp_stmt, stabilized_expr)) =
                    stabilize_expr_with_temp(expr, locals, next_temp_id)
                {
                    rewritten.push(temp_stmt);
                    *expr = stabilized_expr;
                    changed += 1;
                }
            }
            PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
                if let Some((temp_stmt, stabilized_expr)) =
                    stabilize_expr_with_temp(expr, locals, next_temp_id)
                {
                    rewritten.push(temp_stmt);
                    *expr = stabilized_expr;
                    changed += 1;
                }
            }
            PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                changed += stabilize_repeated_pure_exprs_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    locals,
                    next_temp_id,
                );
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init.as_mut() {
                    let mut nested = vec![(*init.clone())];
                    changed +=
                        stabilize_repeated_pure_exprs_in_stmts(&mut nested, locals, next_temp_id);
                    if let Some(updated) = nested.into_iter().next() {
                        *init = Box::new(updated);
                    }
                }
                if let Some(update) = update.as_mut() {
                    let mut nested = vec![(*update.clone())];
                    changed +=
                        stabilize_repeated_pure_exprs_in_stmts(&mut nested, locals, next_temp_id);
                    if let Some(updated) = nested.into_iter().next() {
                        *update = Box::new(updated);
                    }
                }
                changed += stabilize_repeated_pure_exprs_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    locals,
                    next_temp_id,
                );
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Return(None, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_) => {}
        }
        rewritten.push(stmt);
    }

    *stmts = rewritten;
    changed
}

fn stabilize_expr_with_temp(
    expr: &PreHirExpr,
    locals: &mut Vec<PreHirBinding>,
    next_temp_id: &mut u32,
) -> Option<(PreHirStmt, PreHirExpr)> {
    let best = best_repeated_pure_expr(expr)?;
    let temp_ty = expr_type(&best);
    let temp_name = next_temp_name(&temp_ty, next_temp_id);
    locals.push(PreHirBinding {
        name: temp_name.clone(),
        ty: temp_ty,
        surface_type_name: None,
        origin: Some(NirBindingOrigin::Temp),
        initializer: None,
    });
    let mut temp_rhs = best.clone();
    normalize_expr(&mut temp_rhs);
    let replacement = PreHirExpr::Var(temp_name.clone());
    let mut stabilized_expr = replace_matching_pure_expr(expr, &best, &replacement);
    normalize_expr(&mut stabilized_expr);
    Some((
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(temp_name),
            rhs: temp_rhs,
        },
        stabilized_expr,
    ))
}

fn best_repeated_pure_expr(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let mut counts: HashMap<String, (usize, usize, PreHirExpr)> = HashMap::default();
    collect_repeated_pure_exprs(expr, &mut counts);
    let mut candidates = counts
        .into_values()
        .filter(|(count, nodes, repr)| {
            *count > 1
                && *nodes >= 3
                && count_nonconst_leaf_inputs(repr) >= 2
                && is_stabilization_candidate_expr(repr)
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.0.cmp(&a.0))
            .then_with(|| format_expr_key(&a.2).cmp(&format_expr_key(&b.2)))
    });
    candidates.into_iter().next().map(|(_, _, expr)| expr)
}

fn collect_repeated_pure_exprs(
    expr: &PreHirExpr,
    counts: &mut HashMap<String, (usize, usize, PreHirExpr)>,
) {
    if let Some(key) = pure_expr_key(expr) {
        let nodes = expr_node_count(expr);
        let entry = counts
            .entry(key)
            .or_insert_with(|| (0, nodes, expr.clone()));
        entry.0 += 1;
        if nodes > entry.1 {
            entry.1 = nodes;
            entry.2 = expr.clone();
        }
    }

    match expr {
        PreHirExpr::Const(_, _)
        | PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => collect_repeated_pure_exprs(expr, counts),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_repeated_pure_exprs(lhs, counts);
            collect_repeated_pure_exprs(rhs, counts);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_repeated_pure_exprs(arg, counts);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_repeated_pure_exprs(base, counts);
            collect_repeated_pure_exprs(index, counts);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_repeated_pure_exprs(cond, counts);
            collect_repeated_pure_exprs(then_expr, counts);
            collect_repeated_pure_exprs(else_expr, counts);
        }
    }
}

fn replace_matching_pure_expr(
    expr: &PreHirExpr,
    needle: &PreHirExpr,
    replacement: &PreHirExpr,
) -> PreHirExpr {
    if pure_expr_key(expr) == pure_expr_key(needle) {
        return replacement.clone();
    }

    match expr {
        PreHirExpr::Const(_, _)
        | PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_) => expr.clone(),
        PreHirExpr::Cast { ty, expr: inner } => PreHirExpr::Cast {
            ty: ty.clone(),
            expr: Box::new(replace_matching_pure_expr(inner, needle, replacement)),
        },
        PreHirExpr::Unary {
            op,
            expr: inner,
            ty,
        } => PreHirExpr::Unary {
            op: *op,
            expr: Box::new(replace_matching_pure_expr(inner, needle, replacement)),
            ty: ty.clone(),
        },
        PreHirExpr::Binary { op, lhs, rhs, ty } => PreHirExpr::Binary {
            op: *op,
            lhs: Box::new(replace_matching_pure_expr(lhs, needle, replacement)),
            rhs: Box::new(replace_matching_pure_expr(rhs, needle, replacement)),
            ty: ty.clone(),
        },
        PreHirExpr::Call {
            target,
            args,
            ty,
            origin,
        } => PreHirExpr::Call {
            origin: *origin,
            target: target.clone(),
            args: args
                .iter()
                .map(|arg| replace_matching_pure_expr(arg, needle, replacement))
                .collect(),
            ty: ty.clone(),
        },
        PreHirExpr::Load { ptr, ty } => PreHirExpr::Load {
            ptr: Box::new(replace_matching_pure_expr(ptr, needle, replacement)),
            ty: ty.clone(),
        },
        PreHirExpr::PtrOffset { base, offset } => PreHirExpr::PtrOffset {
            base: Box::new(replace_matching_pure_expr(base, needle, replacement)),
            offset: *offset,
        },
        PreHirExpr::AggregateCopy { src, size } => PreHirExpr::AggregateCopy {
            src: Box::new(replace_matching_pure_expr(src, needle, replacement)),
            size: *size,
        },
        PreHirExpr::Index {
            base,
            index,
            elem_ty,
        } => PreHirExpr::Index {
            base: Box::new(replace_matching_pure_expr(base, needle, replacement)),
            index: Box::new(replace_matching_pure_expr(index, needle, replacement)),
            elem_ty: elem_ty.clone(),
        },
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ty,
        } => PreHirExpr::Select {
            cond: Box::new(replace_matching_pure_expr(cond, needle, replacement)),
            then_expr: Box::new(replace_matching_pure_expr(then_expr, needle, replacement)),
            else_expr: Box::new(replace_matching_pure_expr(else_expr, needle, replacement)),
            ty: ty.clone(),
        },
        PreHirExpr::FieldAccess {
            base,
            field_name,
            offset,
            ty,
        } => PreHirExpr::FieldAccess {
            base: Box::new(replace_matching_pure_expr(base, needle, replacement)),
            field_name: field_name.clone(),
            offset: *offset,
            ty: ty.clone(),
        },
    }
}

fn is_stabilization_candidate_expr(expr: &PreHirExpr) -> bool {
    matches!(
        expr,
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add
                | PreHirBinaryOp::Sub
                | PreHirBinaryOp::Mul
                | PreHirBinaryOp::And
                | PreHirBinaryOp::Or
                | PreHirBinaryOp::Xor
                | PreHirBinaryOp::Eq
                | PreHirBinaryOp::Ne
                | PreHirBinaryOp::Lt
                | PreHirBinaryOp::Le
                | PreHirBinaryOp::Gt
                | PreHirBinaryOp::Ge
                | PreHirBinaryOp::SLt
                | PreHirBinaryOp::SLe
                | PreHirBinaryOp::SGt
                | PreHirBinaryOp::SGe
                | PreHirBinaryOp::Shl
                | PreHirBinaryOp::Shr
                | PreHirBinaryOp::Sar,
            ..
        } | PreHirExpr::Unary { .. }
            | PreHirExpr::Cast { .. }
    )
}
fn count_nonconst_leaf_inputs(expr: &PreHirExpr) -> usize {
    match expr {
        PreHirExpr::Const(_, _) => 0,
        PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) => 1,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => count_nonconst_leaf_inputs(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            count_nonconst_leaf_inputs(lhs) + count_nonconst_leaf_inputs(rhs)
        }
        PreHirExpr::Call { args, .. } => args.iter().map(count_nonconst_leaf_inputs).sum(),
        PreHirExpr::Index { base, index, .. } => {
            count_nonconst_leaf_inputs(base) + count_nonconst_leaf_inputs(index)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            count_nonconst_leaf_inputs(cond)
                + count_nonconst_leaf_inputs(then_expr)
                + count_nonconst_leaf_inputs(else_expr)
        }
    }
}

fn expr_node_count(expr: &PreHirExpr) -> usize {
    match expr {
        PreHirExpr::Const(_, _)
        | PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_) => 1,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => 1 + expr_node_count(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => 1 + expr_node_count(lhs) + expr_node_count(rhs),
        PreHirExpr::Call { args, .. } => 1 + args.iter().map(expr_node_count).sum::<usize>(),
        PreHirExpr::Index { base, index, .. } => 1 + expr_node_count(base) + expr_node_count(index),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => 1 + expr_node_count(cond) + expr_node_count(then_expr) + expr_node_count(else_expr),
    }
}

fn next_temp_name_seed(locals: &[PreHirBinding]) -> u32 {
    locals
        .iter()
        .filter_map(|binding| temp_name_suffix(&binding.name))
        .max()
        .map_or(0, |suffix| suffix.saturating_add(1))
}

fn temp_name_suffix(name: &str) -> Option<u32> {
    let digit_start = name.find(|ch: char| ch.is_ascii_digit())?;
    let prefix = &name[..digit_start];
    matches!(prefix, "bVar" | "iVar" | "uVar" | "xVar")
        .then(|| name[digit_start..].parse::<u32>().ok())
        .flatten()
}

#[cfg(test)]
mod defuse_ref_tests {
    use super::*;
    use fission_midend_prehir::{PreHirBinaryOp, PreHirSwitchCase};

    #[test]
    fn defuse_ref_map_and_build_uses_match_owned_build() {
        let var = |s: &str| PreHirExpr::Var(s.to_string());
        let stmts = vec![
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var("a".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(var("b")),
                    rhs: Box::new(PreHirExpr::AddressOfLocal("c".to_string())),
                    ty: NirType::Unknown,
                },
                origin: StmtOrigin::NONE,
            },
            PreHirStmt::If {
                cond: PreHirExpr::AddressOfGlobal("g".to_string()),
                then_body: std::rc::Rc::new(vec![PreHirStmt::Assign {
                    lhs: PreHirLValue::Index {
                        base: Box::new(var("arr")),
                        index: Box::new(var("b")),
                        elem_ty: NirType::Unknown,
                    },
                    rhs: PreHirExpr::Select {
                        cond: Box::new(var("cond")),
                        then_expr: Box::new(var("x")),
                        else_expr: Box::new(var("y")),
                        ty: NirType::Unknown,
                    },
                    origin: StmtOrigin::NONE,
                }]),
                else_body: std::rc::Rc::new(vec![PreHirStmt::Switch {
                    expr: var("sw"),
                    cases: vec![PreHirSwitchCase {
                        values: vec![1],
                        body: std::rc::Rc::new(vec![PreHirStmt::Return(
                            Some(PreHirExpr::FieldAccess {
                                base: Box::new(var("obj")),
                                offset: 4,
                                field_name: "f".to_string(),
                                ty: NirType::Unknown,
                            }),
                            StmtOrigin::NONE,
                        )]),
                    }],
                    default: std::rc::Rc::new(vec![PreHirStmt::VaStart {
                        va_list: var("va"),
                        last_named_param: "last".to_string(),
                    }]),
                    origin: StmtOrigin::NONE,
                }]),
                origin: StmtOrigin::NONE,
            },
        ];

        let owned = DefUseMap::build(&stmts);
        let owned_uses = DefUseMap::build_uses(&stmts);
        let borrowed = DefUseRefMap::build(&stmts);
        let borrowed_uses = DefUseRefMap::build_uses(&stmts);

        assert_eq!(owned_uses, owned.use_count);
        assert_eq!(
            borrowed
                .use_count
                .iter()
                .map(|(k, &v)| ((*k).to_string(), v))
                .collect::<HashMap<_, _>>(),
            owned.use_count
        );
        assert_eq!(
            borrowed
                .def_count
                .iter()
                .map(|(k, &v)| ((*k).to_string(), v))
                .collect::<HashMap<_, _>>(),
            owned.def_count
        );
        assert_eq!(borrowed_uses, borrowed.use_count);
    }
}
