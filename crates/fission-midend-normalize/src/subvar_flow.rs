use crate::prelude::*;
use crate::{HashMap, HashSet};

/// Details of a wide variable being replaced with a narrower one.
#[derive(Debug, Clone)]
struct ReplaceVar {
    original_name: String,
    mask: u64,
    bitsize: u32,
    new_name: String,
    new_type: NirType,
}

#[derive(Debug, Clone)]
struct AssignInfo {
    lhs: String,
    rhs: PreHirExpr,
}

/// Helper to identify if a bitmask represents a standard narrow subvariable size.
fn is_valid_subvar_mask(mask: u64) -> bool {
    mask == 0xff || mask == 0xffff || mask == 0xffffffff
}

/// Computes bitsize and flowsize (byte size) for a standard bitmask.
fn compute_sizes(mask: u64) -> Option<(u32, u32)> {
    if mask == 0 {
        return None;
    }
    let low = mask.trailing_zeros();
    let high = 64 - mask.leading_zeros();
    let bitsize = high - low;
    let flowsize = if bitsize <= 8 {
        1
    } else if bitsize <= 16 {
        2
    } else if bitsize <= 32 {
        4
    } else if bitsize <= 64 {
        8
    } else {
        return None;
    };
    Some((bitsize, flowsize))
}

/// Instrumentation counters for subvariable-flow index construction and rewriting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubvarFlowStats {
    pub index_builds: usize,
    pub indexed_stmt_visits: usize,
    pub indexed_use_queries: usize,
    pub rewrite_passes: usize,
    pub candidates_evaluated: usize,
    pub candidates_applied: usize,
}

/// Deterministic helper collecting distinct variable names in `expr` in a single subtree pass.
fn collect_distinct_vars_in_expr<'a>(
    expr: &'a PreHirExpr,
    out: &mut Vec<&'a str>,
    seen: &mut HashSet<&'a str>,
) {
    match expr {
        PreHirExpr::Var(name) => {
            if seen.insert(name.as_str()) {
                out.push(name.as_str());
            }
        }
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => {
            collect_distinct_vars_in_expr(expr, out, seen);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_distinct_vars_in_expr(lhs, out, seen);
            collect_distinct_vars_in_expr(rhs, out, seen);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_distinct_vars_in_expr(arg, out, seen);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_distinct_vars_in_expr(base, out, seen);
            collect_distinct_vars_in_expr(index, out, seen);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_distinct_vars_in_expr(cond, out, seen);
            collect_distinct_vars_in_expr(then_expr, out, seen);
            collect_distinct_vars_in_expr(else_expr, out, seen);
        }
        _ => {}
    }
}

fn expr_var_set(expr: &PreHirExpr) -> Vec<String> {
    let mut vars = Vec::new();
    let mut seen = HashSet::default();
    collect_distinct_vars_in_expr(expr, &mut vars, &mut seen);
    vars.into_iter().map(str::to_string).collect()
}

/// Revision-local definition and contextual use-site index built in a single O(N + U) HIR pass.
struct SubvarHirIndex {
    assigns: Vec<AssignInfo>,
    def_counts: HashMap<String, usize>,
    def_map: HashMap<String, PreHirExpr>,
    multi_defined: HashSet<String>,
    uses_by_var: HashMap<String, Vec<UseInfo>>,
    co_occurring_vars: HashMap<String, HashSet<String>>,
    stmt_visits: usize,
}

impl SubvarHirIndex {
    fn build(stmts: &[PreHirStmt]) -> Self {
        let mut idx = Self {
            assigns: Vec::new(),
            def_counts: HashMap::default(),
            def_map: HashMap::default(),
            multi_defined: HashSet::default(),
            uses_by_var: HashMap::default(),
            co_occurring_vars: HashMap::default(),
            stmt_visits: 0,
        };
        idx.visit_stmts(stmts, true);
        for assign in &idx.assigns {
            if !idx.multi_defined.contains(&assign.lhs) {
                idx.def_map.insert(assign.lhs.clone(), assign.rhs.clone());
            }
        }
        idx
    }

    fn rebuild_uses(&mut self, stmts: &[PreHirStmt]) {
        self.uses_by_var.clear();
        self.co_occurring_vars.clear();
        self.stmt_visits = 0;
        self.visit_stmts(stmts, false);
    }

    fn record_co_occurring(&mut self, vars: &[String]) {
        if vars.len() <= 1 {
            return;
        }
        for v in vars {
            let entry = self.co_occurring_vars.entry(v.clone()).or_default();
            for other in vars {
                if other != v {
                    entry.insert(other.clone());
                }
            }
        }
    }

    fn push_use(&mut self, var_name: &str, context: UseContext) {
        self.uses_by_var
            .entry(var_name.to_string())
            .or_default()
            .push(UseInfo { context });
    }

    fn push_binary_operand_use(
        &mut self,
        var_name: &str,
        op: PreHirBinaryOp,
        left_var: bool,
        right_var: bool,
        other: &PreHirExpr,
        dest: Option<&str>,
    ) {
        let _ = left_var;
        match op {
            PreHirBinaryOp::Eq
            | PreHirBinaryOp::Ne
            | PreHirBinaryOp::Lt
            | PreHirBinaryOp::Le
            | PreHirBinaryOp::Gt
            | PreHirBinaryOp::Ge
            | PreHirBinaryOp::SLt
            | PreHirBinaryOp::SLe
            | PreHirBinaryOp::SGt
            | PreHirBinaryOp::SGe => {
                self.push_use(
                    var_name,
                    UseContext::Compare {
                        op,
                        other: other.clone(),
                    },
                );
            }
            PreHirBinaryOp::And => {
                if let (Some(d), PreHirExpr::Const(mask, _)) = (dest, other) {
                    self.push_use(
                        var_name,
                        UseContext::AndMask {
                            mask: *mask as u64,
                            dest: d.to_string(),
                        },
                    );
                } else if let Some(d) = dest {
                    self.push_use(
                        var_name,
                        UseContext::Binary {
                            op,
                            other: other.clone(),
                            dest: d.to_string(),
                        },
                    );
                } else {
                    self.push_use(var_name, UseContext::Incompatible);
                }
            }
            PreHirBinaryOp::Add
            | PreHirBinaryOp::Sub
            | PreHirBinaryOp::Or
            | PreHirBinaryOp::Xor
            | PreHirBinaryOp::Shl
            | PreHirBinaryOp::Shr
            | PreHirBinaryOp::Sar => {
                if let Some(d) = dest {
                    if matches!(
                        op,
                        PreHirBinaryOp::Shl | PreHirBinaryOp::Shr | PreHirBinaryOp::Sar
                    ) && right_var
                    {
                        self.push_use(
                            var_name,
                            UseContext::ShiftAmount {
                                op,
                                dest: d.to_string(),
                            },
                        );
                    } else {
                        self.push_use(
                            var_name,
                            UseContext::Binary {
                                op,
                                other: other.clone(),
                                dest: d.to_string(),
                            },
                        );
                    }
                } else {
                    self.push_use(var_name, UseContext::Incompatible);
                }
            }
            _ => {
                self.push_use(var_name, UseContext::Incompatible);
            }
        }
    }

    fn index_expr_use(
        &mut self,
        expr: &PreHirExpr,
        dest: Option<&str>,
        out_vars: &mut Vec<String>,
    ) {
        match expr {
            PreHirExpr::Var(name) => {
                out_vars.push(name.clone());
                if let Some(d) = dest {
                    self.push_use(
                        name,
                        UseContext::Binary {
                            op: PreHirBinaryOp::And,
                            other: PreHirExpr::Const(-1, NirType::Unknown),
                            dest: d.to_string(),
                        },
                    );
                } else {
                    self.push_use(name, UseContext::Incompatible);
                }
            }
            PreHirExpr::Binary { op, lhs, rhs, .. } => {
                let left_name = match &**lhs {
                    PreHirExpr::Var(name) => Some(name.as_str()),
                    _ => None,
                };
                let right_name = match &**rhs {
                    PreHirExpr::Var(name) => Some(name.as_str()),
                    _ => None,
                };

                if let Some(lname) = left_name {
                    let both_same = right_name == Some(lname);
                    self.push_binary_operand_use(lname, *op, true, both_same, rhs, dest);
                }
                if let Some(rname) = right_name {
                    if left_name != Some(rname) {
                        self.push_binary_operand_use(rname, *op, false, true, lhs, dest);
                    }
                }

                let vars = expr_var_set(expr);
                for v in &vars {
                    if left_name != Some(v.as_str()) && right_name != Some(v.as_str()) {
                        self.push_use(v, UseContext::Incompatible);
                    }
                }
                out_vars.extend(vars);
            }
            PreHirExpr::Cast { ty, expr: inner } => {
                if let PreHirExpr::Var(name) = &**inner {
                    out_vars.push(name.clone());
                    if let Some(d) = dest {
                        self.push_use(
                            name,
                            UseContext::Cast {
                                target_ty: ty.clone(),
                                dest: d.to_string(),
                            },
                        );
                    } else {
                        self.push_use(name, UseContext::Incompatible);
                    }
                    return;
                }
                let vars = expr_var_set(inner);
                for v in &vars {
                    self.push_use(v, UseContext::Incompatible);
                }
                out_vars.extend(vars);
            }
            PreHirExpr::Call { target, args, .. } => {
                for (arg_idx, arg) in args.iter().enumerate() {
                    if let PreHirExpr::Var(name) = arg {
                        out_vars.push(name.clone());
                        self.push_use(
                            name,
                            UseContext::Call {
                                target: target.clone(),
                                arg_idx,
                            },
                        );
                        continue;
                    }
                    let vars = expr_var_set(arg);
                    for v in &vars {
                        self.push_use(v, UseContext::Incompatible);
                    }
                    out_vars.extend(vars);
                }
            }
            _ => {
                let vars = expr_var_set(expr);
                for v in &vars {
                    self.push_use(v, UseContext::Incompatible);
                }
                out_vars.extend(vars);
            }
        }
    }

    fn index_lvalue_use(&mut self, lhs: &PreHirLValue, out_vars: &mut Vec<String>) {
        let vars = match lhs {
            PreHirLValue::Var(_) => Vec::new(),
            PreHirLValue::Deref { ptr, .. } => expr_var_set(ptr),
            PreHirLValue::Index { base, index, .. } => {
                let mut seen = HashSet::default();
                let mut collected = Vec::new();
                for v in expr_var_set(base).into_iter().chain(expr_var_set(index)) {
                    if seen.insert(v.clone()) {
                        collected.push(v);
                    }
                }
                collected
            }
            PreHirLValue::FieldAccess { base, .. } => expr_var_set(base),
        };
        for v in &vars {
            self.push_use(v, UseContext::Incompatible);
        }
        out_vars.extend(vars);
    }

    fn visit_stmts(&mut self, stmts: &[PreHirStmt], collect_defs: bool) {
        for stmt in stmts {
            self.stmt_visits += 1;
            match stmt {
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    rhs,
                    ..
                } => {
                    if collect_defs {
                        let count = self.def_counts.entry(name.clone()).or_insert(0);
                        *count += 1;
                        if *count > 1 {
                            self.multi_defined.insert(name.clone());
                        }
                        self.assigns.push(AssignInfo {
                            lhs: name.clone(),
                            rhs: rhs.clone(),
                        });
                    }
                    let mut vars = vec![name.clone()];
                    self.index_expr_use(rhs, Some(name), &mut vars);
                    self.record_co_occurring(&vars);
                }
                PreHirStmt::Assign { lhs, rhs, .. } => {
                    let mut vars = Vec::new();
                    self.index_lvalue_use(lhs, &mut vars);
                    self.index_expr_use(rhs, None, &mut vars);
                    self.record_co_occurring(&vars);
                }
                PreHirStmt::Expr(expr, _) => {
                    let mut vars = Vec::new();
                    self.index_expr_use(expr, None, &mut vars);
                    self.record_co_occurring(&vars);
                }
                PreHirStmt::Return(Some(expr), _) => {
                    if let PreHirExpr::Var(name) = expr {
                        self.push_use(name, UseContext::Return);
                    } else {
                        let vars = expr_var_set(expr);
                        for v in &vars {
                            self.push_use(v, UseContext::Incompatible);
                        }
                        self.record_co_occurring(&vars);
                    }
                }
                PreHirStmt::Return(None, _) => {}
                PreHirStmt::Block(body) => {
                    self.visit_stmts(body, collect_defs);
                }
                PreHirStmt::While { cond, body, .. } => {
                    let mut vars = Vec::new();
                    self.index_expr_use(cond, None, &mut vars);
                    self.record_co_occurring(&vars);
                    self.visit_stmts(body, collect_defs);
                }
                PreHirStmt::DoWhile { body, cond, .. } => {
                    self.visit_stmts(body, collect_defs);
                    let mut vars = Vec::new();
                    self.index_expr_use(cond, None, &mut vars);
                    self.record_co_occurring(&vars);
                }
                PreHirStmt::For {
                    init,
                    cond,
                    update,
                    body,
                    ..
                } => {
                    if let Some(i) = init {
                        self.visit_stmts(std::slice::from_ref(i.as_ref()), collect_defs);
                    }
                    if let Some(c) = cond {
                        let mut vars = Vec::new();
                        self.index_expr_use(c, None, &mut vars);
                        self.record_co_occurring(&vars);
                    }
                    if let Some(u) = update {
                        self.visit_stmts(std::slice::from_ref(u.as_ref()), collect_defs);
                    }
                    self.visit_stmts(body, collect_defs);
                }
                PreHirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    let mut vars = Vec::new();
                    self.index_expr_use(cond, None, &mut vars);
                    self.record_co_occurring(&vars);
                    self.visit_stmts(then_body, collect_defs);
                    self.visit_stmts(else_body, collect_defs);
                }
                PreHirStmt::Switch {
                    expr,
                    cases,
                    default,
                    ..
                } => {
                    let mut vars = Vec::new();
                    self.index_expr_use(expr, None, &mut vars);
                    self.record_co_occurring(&vars);
                    for case in cases {
                        self.visit_stmts(&case.body, collect_defs);
                    }
                    self.visit_stmts(default, collect_defs);
                }
                _ => {}
            }
        }
    }
}

#[derive(Debug, Clone)]
struct UseInfo {
    context: UseContext,
}

#[derive(Debug, Clone)]
enum UseContext {
    AndMask {
        mask: u64,
        dest: String,
    },
    Cast {
        target_ty: NirType,
        dest: String,
    },
    Binary {
        op: PreHirBinaryOp,
        other: PreHirExpr,
        dest: String,
    },
    Compare {
        op: PreHirBinaryOp,
        other: PreHirExpr,
    },
    ShiftAmount {
        op: PreHirBinaryOp,
        dest: String,
    },
    Call {
        target: String,
        arg_idx: usize,
    },
    Return,
    Incompatible,
}

/// RuleSubvarShift: trace SUBPIECE/CONCAT-style `Or` reassembly back to the source varnode.
fn trace_or_subvar_piece(lhs: &PreHirExpr, rhs: &PreHirExpr, mask: u64) -> Option<(String, u64)> {
    let (low_part, high_part) = match (lhs, rhs) {
        (
            low,
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                ..
            },
        ) => (low, rhs),
        (
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                ..
            },
            low,
        ) => (low, lhs),
        _ => return None,
    };
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Shl,
        lhs: shifted,
        rhs: shift_amt,
        ..
    } = high_part
    else {
        return None;
    };
    let PreHirExpr::Const(n, _) = shift_amt.as_ref() else {
        return None;
    };
    if *n <= 0 || *n >= 64 {
        return None;
    }
    let expected_low_mask = (1u64 << *n).saturating_sub(1);
    if mask != expected_low_mask {
        return None;
    }
    let (src, and_mask) = match low_part {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: and_lhs,
            rhs: and_rhs,
            ..
        } => match (and_lhs.as_ref(), and_rhs.as_ref()) {
            (PreHirExpr::Var(name), PreHirExpr::Const(m, _)) => (name.clone(), *m as u64),
            (PreHirExpr::Const(m, _), PreHirExpr::Var(name)) => (name.clone(), *m as u64),
            _ => return None,
        },
        _ => return None,
    };
    if and_mask != expected_low_mask {
        return None;
    }
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Shr | PreHirBinaryOp::Sar,
        lhs: shr_lhs,
        rhs: shr_amt,
        ..
    } = shifted.as_ref()
    else {
        return None;
    };
    let PreHirExpr::Const(shr_n, _) = shr_amt.as_ref() else {
        return None;
    };
    if shr_n != n {
        return None;
    }
    match shr_lhs.as_ref() {
        PreHirExpr::Var(name) if name == &src => Some((src, mask)),
        _ => None,
    }
}

/// Global Subvariable Flow solver executing worklist bit constraint propagation backward and forward.
struct SubvarFlowSolver<'a> {
    def_map: &'a HashMap<String, PreHirExpr>,
    type_map: &'a HashMap<String, NirType>,
    multi_defined: &'a HashSet<String>,
    /// Bits each variable may hold nonzero (`compute_nz_masks`).
    nz_masks: &'a HashMap<String, u64>,
    /// File-scope storage this function names (`global_storage_names`). The
    /// builder may declare such a global among the locals, so a binding is
    /// no proof the function owns it.
    global_names: &'a fission_midend_core::ir::FileScopeStorageNames,
    /// Names whose storage a pull point may not alias (`blocked_pull_dests`).
    blocked_pull_dests: &'a HashSet<String>,
    /// Call results only the low part of which is read (`half_read_results`).
    half_read_results: &'a HashSet<String>,
    varmap: HashMap<String, ReplaceVar>,
    pull_points: HashSet<String>,
    worklist: Vec<(String, u64)>,
    pull_count: usize,
}

impl<'a> SubvarFlowSolver<'a> {
    /// A pull destination takes over the source's narrow binding, so it must
    /// have this one definition and no other way to be read or written.
    fn may_alias_pull_dest(&self, name: &str) -> bool {
        !self.multi_defined.contains(name)
            && !self.blocked_pull_dests.contains(name)
            && !self.global_names.contains(name)
    }

    /// Narrowing renames a variable to a narrow local copy. A global is
    /// storage outside the function: `g = (uint)x` renamed onto the copy
    /// stops writing `g` (#1979).
    fn is_global_storage(&self, name: &str) -> bool {
        self.global_names.contains(name)
    }

    fn solve(
        &mut self,
        body: &mut Vec<PreHirStmt>,
        index: &mut SubvarHirIndex,
        pending_varmap: &mut HashMap<String, ReplaceVar>,
        stale_vars: &mut HashSet<String>,
        stats: &mut SubvarFlowStats,
    ) -> bool {
        while let Some((var_name, mask)) = self.worklist.pop() {
            if self.is_global_storage(&var_name) {
                return false;
            }
            // `(int)x` of a floating-point `x` converts it; it does not take
            // the low bits, so there is no narrower variable in `x`.
            if matches!(self.type_map.get(&var_name), Some(NirType::Float { .. }))
                && !self.half_read_results.contains(&var_name)
            {
                return false;
            }
            if let Some(existing) = self.varmap.get(&var_name) {
                if existing.mask != mask {
                    return false;
                }
                continue;
            }

            let (bitsize, _) = match compute_sizes(mask) {
                Some(sz) => sz,
                None => return false,
            };

            let is_signed = if let Some(ty) = self.type_map.get(&var_name) {
                match ty {
                    NirType::Int { signed, .. } => *signed,
                    _ => false,
                }
            } else {
                false
            };

            let new_name = format!("{}_sub{}", var_name, bitsize);
            let new_type = NirType::Int {
                bits: bitsize,
                signed: is_signed,
            };
            self.varmap.insert(
                var_name.clone(),
                ReplaceVar {
                    original_name: var_name.clone(),
                    mask,
                    bitsize,
                    new_name,
                    new_type,
                },
            );

            if !self.trace_backward(&var_name, mask) {
                return false;
            }

            if !self.trace_forward(
                body,
                index,
                pending_varmap,
                stale_vars,
                stats,
                &var_name,
                mask,
            ) {
                return false;
            }
        }
        self.pull_count > 0
    }

    fn trace_backward(&mut self, var_name: &str, mask: u64) -> bool {
        if self.multi_defined.contains(var_name) {
            return false;
        }
        let def_expr = match self.def_map.get(var_name) {
            Some(expr) => expr,
            // A name with no assignment anywhere in the function is only a
            // safe leaf to narrow-and-rename if it's a genuinely declared
            // local/param (`type_map` is seeded from exactly those, see
            // `apply_subvar_flow_pass`) -- renaming it fabricates a new
            // `func.locals` entry with no initializer (see the push loop in
            // `apply_subvar_flow_pass`), which is fine for a real parameter
            // but produces a bogus, uninitialized-looking declaration for a
            // synthetic named value that isn't backed by any real storage
            // (e.g. a fixed-address field read materialized as a bare,
            // deliberately-unregistered `PreHirExpr::Var`, as in the Windows
            // TEB/PEB field recognition in `fission-pcode`).
            None => return self.type_map.contains_key(var_name),
        };

        match def_expr {
            PreHirExpr::Binary { op, lhs, rhs, .. } => match op {
                PreHirBinaryOp::Or => {
                    if let Some((src, piece_mask)) = trace_or_subvar_piece(lhs, rhs, mask) {
                        self.worklist.push((src, piece_mask));
                        return true;
                    }
                    if let PreHirExpr::Var(l) = &**lhs {
                        self.worklist.push((l.clone(), mask));
                    }
                    if let PreHirExpr::Var(r) = &**rhs {
                        self.worklist.push((r.clone(), mask));
                    }
                    true
                }
                PreHirBinaryOp::And | PreHirBinaryOp::Xor => {
                    if let PreHirExpr::Var(l) = &**lhs {
                        self.worklist.push((l.clone(), mask));
                    }
                    if let PreHirExpr::Var(r) = &**rhs {
                        self.worklist.push((r.clone(), mask));
                    }
                    true
                }
                PreHirBinaryOp::Add | PreHirBinaryOp::Sub => {
                    if (mask & 1) == 0 {
                        return false;
                    }
                    if let PreHirExpr::Var(l) = &**lhs {
                        self.worklist.push((l.clone(), mask));
                    }
                    if let PreHirExpr::Var(r) = &**rhs {
                        self.worklist.push((r.clone(), mask));
                    }
                    true
                }
                PreHirBinaryOp::Shl => {
                    if let PreHirExpr::Const(sa, _) = &**rhs {
                        let sa = *sa as u32;
                        if sa < 64 {
                            let new_mask = mask >> sa;
                            if new_mask == 0 {
                                true
                            } else if (new_mask << sa) == mask {
                                if let PreHirExpr::Var(l) = &**lhs {
                                    self.worklist.push((l.clone(), new_mask));
                                }
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
                PreHirBinaryOp::Shr | PreHirBinaryOp::Sar => {
                    if let PreHirExpr::Const(sa, _) = &**rhs {
                        let sa = *sa as u32;
                        if sa < 64 {
                            let new_mask = mask << sa;
                            if (new_mask >> sa) == mask {
                                if let PreHirExpr::Var(l) = &**lhs {
                                    self.worklist.push((l.clone(), new_mask));
                                }
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
                _ => false,
            },
            PreHirExpr::Cast { expr, .. } => {
                if let PreHirExpr::Var(inner) = &**expr {
                    self.worklist.push((inner.clone(), mask));
                    true
                } else {
                    false
                }
            }
            PreHirExpr::Unary { op, expr, .. } => {
                if *op == PreHirUnaryOp::BitNot || (*op == PreHirUnaryOp::Neg && (mask & 1) != 0) {
                    if let PreHirExpr::Var(inner) = &**expr {
                        self.worklist.push((inner.clone(), mask));
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            PreHirExpr::Var(src) => {
                self.worklist.push((src.clone(), mask));
                true
            }
            PreHirExpr::Const(_, _) => true,
            PreHirExpr::Load { .. } | PreHirExpr::Call { .. } => true,
            _ => false,
        }
    }

    fn trace_forward(
        &mut self,
        body: &mut [PreHirStmt],
        index: &mut SubvarHirIndex,
        pending_varmap: &mut HashMap<String, ReplaceVar>,
        stale_vars: &mut HashSet<String>,
        stats: &mut SubvarFlowStats,
        var_name: &str,
        mask: u64,
    ) -> bool {
        // A variable already mapped in `pending_varmap` has every occurrence in
        // `func.body` renamed away by `rewrite_stmts`, so it has zero remaining
        // uses in the rewritten HIR without needing an index rebuild.
        let empty = Vec::new();
        let uses = if pending_varmap.contains_key(var_name) {
            stats.indexed_use_queries += 1;
            empty
        } else {
            if stale_vars.contains(var_name) {
                if !pending_varmap.is_empty() {
                    rewrite_stmts(body, pending_varmap);
                    stats.rewrite_passes += 1;
                    pending_varmap.clear();
                }
                index.rebuild_uses(body);
                stats.index_builds += 1;
                stats.indexed_stmt_visits += index.stmt_visits;
                stale_vars.clear();
            }
            stats.indexed_use_queries += 1;
            index.uses_by_var.get(var_name).cloned().unwrap_or_default()
        };

        for use_info in uses {
            match use_info.context {
                UseContext::AndMask { mask: m, dest } => {
                    if m == mask {
                        if !self.may_alias_pull_dest(&dest) {
                            return false;
                        }
                        self.pull_points.insert(dest.clone());
                        self.pull_count += 1;
                        if let Some(rep) = self.varmap.get(var_name).cloned() {
                            self.varmap.insert(dest, rep);
                        }
                    } else {
                        return false;
                    }
                }
                UseContext::Cast { target_ty, dest } => {
                    if (mask & 1) == 0 {
                        return false;
                    }
                    let bits = match target_ty {
                        NirType::Int { bits, .. } => bits,
                        NirType::Bool => 1,
                        _ => return false,
                    };
                    let (bitsize, _) = match compute_sizes(mask) {
                        Some(sz) => sz,
                        None => return false,
                    };
                    if bits == bitsize {
                        if !self.may_alias_pull_dest(&dest) {
                            return false;
                        }
                        self.pull_points.insert(dest.clone());
                        self.pull_count += 1;
                        if let Some(rep) = self.varmap.get(var_name).cloned() {
                            self.varmap.insert(dest, rep);
                        }
                    } else {
                        return false;
                    }
                }
                UseContext::Binary { op, other, dest } => match op {
                    PreHirBinaryOp::Add | PreHirBinaryOp::Sub => {
                        if (mask & 1) == 0 {
                            return false;
                        }
                        self.worklist.push((dest.clone(), mask));
                        if let PreHirExpr::Var(o) = other {
                            self.worklist.push((o.clone(), mask));
                        }
                    }
                    PreHirBinaryOp::And | PreHirBinaryOp::Or | PreHirBinaryOp::Xor => {
                        self.worklist.push((dest.clone(), mask));
                        if let PreHirExpr::Var(o) = other {
                            self.worklist.push((o.clone(), mask));
                        }
                    }
                    _ => return false,
                },
                UseContext::Compare { op, other } => {
                    if !matches!(op, PreHirBinaryOp::Eq | PreHirBinaryOp::Ne) {
                        return false;
                    }
                    // The comparison reads the whole variable, so the narrow
                    // copy compares the same only when every bit outside the
                    // mask is known zero, the mask starts at bit 0 (the
                    // constant is not shifted), and the copy is unsigned (a
                    // signed `i8` holding 200 compares as -56).
                    let upper_bits_zero = self
                        .nz_masks
                        .get(var_name)
                        .is_some_and(|nz| nz & !mask == 0);
                    let signed = matches!(
                        self.type_map.get(var_name),
                        Some(NirType::Int { signed: true, .. })
                    );
                    if !upper_bits_zero || signed || (mask & 1) == 0 {
                        return false;
                    }
                    match other {
                        PreHirExpr::Const(val, _) => {
                            if (val as u64 & !mask) != 0 {
                                return false;
                            }
                        }
                        PreHirExpr::Var(o) => {
                            self.worklist.push((o.clone(), mask));
                        }
                        _ => return false,
                    }
                    self.pull_count += 1;
                }
                _ => return false,
            }
        }
        true
    }
}

/// Recursively applies subvariable replacements to a given expression.
fn rewrite_expr(expr: &mut PreHirExpr, varmap: &HashMap<String, ReplaceVar>) {
    match expr {
        PreHirExpr::Cast { ty, expr: inner } => {
            if let PreHirExpr::Var(name) = &**inner {
                if let Some(rep) = varmap.get(name) {
                    if let NirType::Int { bits, .. } = ty {
                        if *bits == rep.bitsize {
                            *expr = PreHirExpr::Var(rep.new_name.clone());
                            return;
                        }
                    }
                }
            }
            rewrite_expr(inner, varmap);
        }
        PreHirExpr::Binary { op, lhs, rhs, ty } => {
            if *op == PreHirBinaryOp::And {
                if let (PreHirExpr::Var(name), PreHirExpr::Const(mask, _)) = (&**lhs, &**rhs) {
                    if let Some(rep) = varmap.get(name) {
                        if *mask as u64 == rep.mask {
                            *expr = PreHirExpr::Var(rep.new_name.clone());
                            return;
                        }
                    }
                }
                if let (PreHirExpr::Const(mask, _), PreHirExpr::Var(name)) = (&**lhs, &**rhs) {
                    if let Some(rep) = varmap.get(name) {
                        if *mask as u64 == rep.mask {
                            *expr = PreHirExpr::Var(rep.new_name.clone());
                            return;
                        }
                    }
                }
            }

            let narrow_copy = |expr: &PreHirExpr| match expr {
                PreHirExpr::Var(name) => varmap.get(name),
                _ => None,
            };
            if let Some(rep) = narrow_copy(lhs).or_else(|| narrow_copy(rhs)) {
                take_signedness(ty, &rep.new_type);
            }

            rewrite_expr(lhs, varmap);
            rewrite_expr(rhs, varmap);
        }
        PreHirExpr::Unary {
            expr: inner, ty, ..
        } => {
            if let PreHirExpr::Var(name) = &**inner {
                if let Some(rep) = varmap.get(name) {
                    take_signedness(ty, &rep.new_type);
                }
            }
            rewrite_expr(inner, varmap);
        }
        PreHirExpr::Var(name) => {
            if let Some(rep) = varmap.get(name) {
                *name = rep.new_name.clone();
            }
        }
        _ => {
            for_each_child_expr(expr, |child| rewrite_expr(child, varmap));
        }
    }
}

fn for_each_child_expr<F>(expr: &mut PreHirExpr, mut f: F)
where
    F: FnMut(&mut PreHirExpr),
{
    match expr {
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            f(inner);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            f(lhs);
            f(rhs);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                f(arg);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            f(base);
            f(index);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            f(cond);
            f(then_expr);
            f(else_expr);
        }
        _ => {}
    }
}

fn rewrite_lvalue(lhs: &mut PreHirLValue, varmap: &HashMap<String, ReplaceVar>) {
    match lhs {
        PreHirLValue::Var(name) => {
            if let Some(rep) = varmap.get(name) {
                *name = rep.new_name.clone();
            }
        }
        PreHirLValue::Deref { ptr, .. } => {
            rewrite_expr(ptr, varmap);
        }
        PreHirLValue::Index { base, index, .. } => {
            rewrite_expr(base, varmap);
            rewrite_expr(index, varmap);
        }
        PreHirLValue::FieldAccess { base, .. } => {
            rewrite_expr(base, varmap);
        }
    }
}

/// Gives an operation the signedness of a narrow copy it reads, which says how
/// the value extends. The width stays: a narrow operand does not make the
/// operation narrow, since the uses of a pull point are not traced and it may
/// feed a wider value.
fn take_signedness(ty: &mut NirType, operand: &NirType) {
    if let NirType::Int { signed, .. } = ty {
        *signed = matches!(operand, NirType::Int { signed: true, .. });
    }
}

/// The width of the narrow copy `rhs` is stored into, when the operation also
/// reads one. The low bits of these operators depend only on their operands' low
/// bits, so computing them at that width stores the same value.
fn narrowed_width(
    lhs: &PreHirLValue,
    rhs: &PreHirExpr,
    varmap: &HashMap<String, ReplaceVar>,
) -> Option<u32> {
    use PreHirBinaryOp::{Add, And, Mul, Or, Sub, Xor};
    let PreHirLValue::Var(dest) = lhs else {
        return None;
    };
    let bits = varmap.get(dest)?.bitsize;
    let narrowed = |expr: &PreHirExpr| matches!(expr, PreHirExpr::Var(n) if varmap.contains_key(n));
    let reads_narrowed = match rhs {
        PreHirExpr::Binary {
            op: Add | Sub | Mul | And | Or | Xor,
            lhs,
            rhs,
            ..
        } => narrowed(lhs) || narrowed(rhs),
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Neg | PreHirUnaryOp::BitNot,
            expr,
            ..
        } => narrowed(expr),
        _ => false,
    };
    reads_narrowed.then_some(bits)
}

fn rewrite_stmt(stmt: &mut PreHirStmt, varmap: &HashMap<String, ReplaceVar>) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            let width = narrowed_width(lhs, rhs, varmap);
            rewrite_lvalue(lhs, varmap);
            rewrite_expr(rhs, varmap);
            if let (Some(width), PreHirExpr::Binary { ty, .. } | PreHirExpr::Unary { ty, .. }) =
                (width, rhs)
            {
                if let NirType::Int { bits, .. } = ty {
                    *bits = width;
                }
            }
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            rewrite_expr(expr, varmap);
        }
        PreHirStmt::VaStart { va_list, .. } => {
            rewrite_expr(va_list, varmap);
        }
        PreHirStmt::Block(body) => {
            rewrite_stmts(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body), varmap);
        }
        PreHirStmt::While { cond, body, .. } => {
            rewrite_expr(cond, varmap);
            rewrite_stmts(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body), varmap);
        }
        PreHirStmt::DoWhile { body, cond, .. } => {
            rewrite_stmts(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body), varmap);
            rewrite_expr(cond, varmap);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(i) = init {
                rewrite_stmt(i.as_mut(), varmap);
            }
            if let Some(c) = cond {
                rewrite_expr(c, varmap);
            }
            if let Some(u) = update {
                rewrite_stmt(u.as_mut(), varmap);
            }
            rewrite_stmts(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body), varmap);
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            rewrite_expr(cond, varmap);
            rewrite_stmts(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body), varmap);
            rewrite_stmts(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body), varmap);
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            rewrite_expr(expr, varmap);
            for case in cases {
                rewrite_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    varmap,
                );
            }
            rewrite_stmts(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default), varmap);
        }
        _ => {}
    }
}

fn rewrite_stmts(stmts: &mut [PreHirStmt], varmap: &HashMap<String, ReplaceVar>) {
    for stmt in stmts.iter_mut() {
        rewrite_stmt(stmt, varmap);
    }
}

/// Names a pull point may not rename onto the narrow copy of its source,
/// whatever their definition count: the storage is read or written by something
/// other than the one assignment that defines it. A formal and an initialized
/// local already hold a value, an address-taken name is read indirectly, and a
/// global outlives the function.
///
/// An undeclared name is not blocked: registers and stack slots the builder
/// never declares are function-owned (#1979).
/// The function's own names a pull point may not alias. File-scope storage
/// is blocked as well; its names are asked of `global_storage_names` where
/// this set is read, since there is one per symbol of the binary.
fn blocked_pull_dests(func: &PreHirFunction) -> HashSet<String> {
    let mut blocked = crate::analysis::exposure::exposed_locals(func);
    blocked.extend(func.params.iter().map(|binding| binding.name.clone()));
    blocked.extend(
        func.locals
            .iter()
            .filter(|binding| binding.initializer.is_some())
            .map(|binding| binding.name.clone()),
    );
    blocked
}

/// Results of calls that are bound as a floating-point number of the whole
/// return register and read by unsigned views only. The callee returned the
/// narrower number in the register's low part (`s0` of `d0`), and such a view
/// is how the builder reads that part. A signed view converts the number.
fn half_read_results(
    index: &SubvarHirIndex,
    type_map: &HashMap<String, NirType>,
) -> HashSet<String> {
    let reads_low_part = |use_info: &UseInfo| {
        matches!(
            use_info.context,
            UseContext::Cast {
                target_ty: NirType::Int { signed: false, .. },
                ..
            }
        )
    };
    type_map
        .iter()
        .filter(|(name, ty)| {
            matches!(ty, NirType::Float { .. })
                && matches!(index.def_map.get(*name), Some(PreHirExpr::Call { .. }))
                && (index.uses_by_var.get(*name))
                    .is_some_and(|uses| uses.iter().all(reads_low_part))
        })
        .map(|(name, _)| name.clone())
        .collect()
}

/// Pipeline entry point returning both change status and indexing/rewrite metrics.
pub(crate) fn apply_subvar_flow_pass_with_stats(
    func: &mut PreHirFunction,
) -> (bool, SubvarFlowStats) {
    let mut stats = SubvarFlowStats::default();
    let mut index = SubvarHirIndex::build(&func.body);
    stats.index_builds = 1;
    stats.indexed_stmt_visits = index.stmt_visits;

    let mut type_map = HashMap::default();
    for binding in func.params.iter().chain(func.locals.iter()) {
        type_map.insert(binding.name.clone(), binding.ty.clone());
    }

    let nz_masks = crate::global_opt::compute_nz_masks(func);
    let global_names = crate::pipeline::global_storage_names();
    let blocked_pull_dests = blocked_pull_dests(func);
    let half_read_results = half_read_results(&index, &type_map);
    let mut candidate_set = HashSet::default();

    for assign in &index.assigns {
        if index.multi_defined.contains(&assign.lhs) {
            continue;
        }
        match &assign.rhs {
            PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs,
                rhs,
                ..
            } => {
                if let (PreHirExpr::Var(name), PreHirExpr::Const(mask, _)) = (&**lhs, &**rhs) {
                    if is_valid_subvar_mask(*mask as u64) {
                        candidate_set.insert((name.clone(), *mask as u64));
                    }
                }
                if let (PreHirExpr::Const(mask, _), PreHirExpr::Var(name)) = (&**lhs, &**rhs) {
                    if is_valid_subvar_mask(*mask as u64) {
                        candidate_set.insert((name.clone(), *mask as u64));
                    }
                }
            }
            PreHirExpr::Cast { ty, expr } => {
                if let PreHirExpr::Var(name) = &**expr {
                    if let NirType::Int { bits, .. } = ty {
                        if *bits == 8 || *bits == 16 || *bits == 32 {
                            let mask = (1u64 << bits) - 1;
                            candidate_set.insert((name.clone(), mask));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for (name, mask) in &nz_masks {
        if is_valid_subvar_mask(*mask) {
            if let Some(ty) = type_map.get(name) {
                if let NirType::Int { bits: w, .. } = ty {
                    if let Some((bitsize, _)) = compute_sizes(*mask) {
                        if *w > bitsize {
                            candidate_set.insert((name.clone(), *mask));
                        }
                    }
                }
            }
        }
    }

    // Candidate order is main's: `FxBuildHasher` is deterministic, so iterating the same
    // insertion sequence reproduces it exactly. Sorting here would change which candidate
    // claims shared variables first and the order of the declared locals.
    let candidates: Vec<(String, u64)> = candidate_set.into_iter().collect();

    if candidates.is_empty() {
        return (false, stats);
    }

    let def_map = std::mem::take(&mut index.def_map);
    let multi_defined = std::mem::take(&mut index.multi_defined);
    let mut local_names: HashSet<String> = func.locals.iter().map(|l| l.name.clone()).collect();
    let mut pending_varmap: HashMap<String, ReplaceVar> = HashMap::default();
    let mut stale_vars: HashSet<String> = HashSet::default();
    let mut changed = false;

    for (var_name, mask) in candidates {
        stats.candidates_evaluated += 1;
        let mut solver = SubvarFlowSolver {
            def_map: &def_map,
            type_map: &type_map,
            multi_defined: &multi_defined,
            nz_masks: &nz_masks,
            global_names: &global_names,
            blocked_pull_dests: &blocked_pull_dests,
            half_read_results: &half_read_results,
            varmap: HashMap::default(),
            pull_points: HashSet::default(),
            worklist: vec![(var_name, mask)],
            pull_count: 0,
        };

        if solver.solve(
            &mut func.body,
            &mut index,
            &mut pending_varmap,
            &mut stale_vars,
            &mut stats,
        ) {
            stats.candidates_applied += 1;
            for replace_var in solver.varmap.values() {
                if local_names.insert(replace_var.new_name.clone()) {
                    // A leaf nothing in the body assigns (a formal, typically) is
                    // read through the new name, so the new name must be given its
                    // value: the low bits of the original. Without this the
                    // replacement is a declaration nobody initializes.
                    let leaf = !def_map.contains_key(&replace_var.original_name);
                    let binding = PreHirBinding {
                        name: replace_var.new_name.clone(),
                        ty: replace_var.new_type.clone(),
                        surface_type_name: None,
                        origin: Some(NirBindingOrigin::Temp),
                        initializer: leaf.then(|| PreHirExpr::Cast {
                            ty: replace_var.new_type.clone(),
                            expr: Box::new(PreHirExpr::Var(replace_var.original_name.clone())),
                        }),
                    };
                    func.locals.push(binding);
                }
            }

            // Main rewrites the body after every applied candidate, so the next candidate
            // sees (and is rewritten against) the previous one's result. Batching is only
            // equivalent while the solutions touch disjoint statements: `rewrite_expr` takes
            // an operation's signedness from whichever operand is narrowed and `rewrite_stmt`
            // narrows it when its destination is renamed too, so one statement holding
            // variables of two solutions rewrites differently in one shot than in two.
            // `stale_vars` holds every variable pending rewrites touch plus everything that
            // shares a statement with one, so a new key in it (or one already pending) means
            // the pending rewrites must land first. The dest keys `trace_forward` adds to
            // `varmap` are never use-queried, which is why this checks the merged keys here
            // rather than relying on the query-time flush.
            let conflicts_with_pending = solver
                .varmap
                .keys()
                .any(|k| pending_varmap.contains_key(k) || stale_vars.contains(k));
            if conflicts_with_pending && !pending_varmap.is_empty() {
                rewrite_stmts(&mut func.body, &pending_varmap);
                stats.rewrite_passes += 1;
                pending_varmap.clear();
                index.rebuild_uses(&func.body);
                stats.index_builds += 1;
                stats.indexed_stmt_visits += index.stmt_visits;
                stale_vars.clear();
            }

            for (orig, rep) in solver.varmap {
                stale_vars.insert(orig.clone());
                stale_vars.insert(rep.new_name.clone());
                if let Some(neighbors) = index.co_occurring_vars.get(&orig) {
                    stale_vars.extend(neighbors.iter().cloned());
                }
                pending_varmap.insert(orig, rep);
            }
            changed = true;
        }
    }

    if !pending_varmap.is_empty() {
        rewrite_stmts(&mut func.body, &pending_varmap);
        stats.rewrite_passes += 1;
    }

    (changed, stats)
}

/// Pipeline entry point for the Global Subvariable Flow Analyzer normalization pass.
pub fn apply_subvar_flow_pass(func: &mut PreHirFunction) -> bool {
    apply_subvar_flow_pass_with_stats(func).0
}

#[cfg(test)]
mod legacy_main;

#[cfg(test)]
mod tests {
    use super::*;
    // prelude via parent

    fn u8_ty() -> NirType {
        NirType::Int {
            bits: 8,
            signed: false,
        }
    }

    fn u32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }

    fn u64_ty() -> NirType {
        NirType::Int {
            bits: 64,
            signed: false,
        }
    }

    fn global_ctx(names: &[&str]) -> crate::pipeline::NormalizeContext {
        crate::pipeline::NormalizeContext {
            global_symbols: Some(crate::pipeline::GlobalSymbolContext {
                storage_names: names.iter().map(|n| n.to_string()).collect(),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn tbinding(name: &str, ty: NirType, origin: NirBindingOrigin) -> PreHirBinding {
        PreHirBinding {
            name: name.to_string(),
            ty,
            surface_type_name: None,
            origin: Some(origin),
            initializer: None,
        }
    }

    fn assign_var(lhs: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(lhs.to_string()),
            rhs,
        }
    }

    fn var(name: &str) -> Box<PreHirExpr> {
        Box::new(PreHirExpr::Var(name.to_string()))
    }

    fn writes_var(func: &PreHirFunction, name: &str) -> bool {
        func.body.iter().any(|stmt| {
            matches!(stmt, PreHirStmt::Assign { lhs: PreHirLValue::Var(n), .. } if n == name)
        })
    }

    /// Both pull-point forms must preserve storage read indirectly by a call.
    #[test]
    fn address_taken_pull_point_keeps_its_store() {
        for rhs in [
            PreHirExpr::Cast {
                ty: u32_ty(),
                expr: var("x"),
            },
            PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs: var("x"),
                rhs: Box::new(PreHirExpr::Const(0xffff_ffff, u64_ty())),
                ty: u64_ty(),
            },
        ] {
            let mut func = PreHirFunction {
                params: vec![tbinding("x", u64_ty(), NirBindingOrigin::ParamIndex(0))],
                locals: vec![tbinding("t", u32_ty(), NirBindingOrigin::StackOffset(-4))],
                body: vec![
                    assign_var("t", rhs),
                    PreHirStmt::Expr(
                        PreHirExpr::Call {
                            target: "sink".to_owned(),
                            args: vec![PreHirExpr::AddressOfLocal("t".to_owned())],
                            ty: NirType::Unknown,
                            origin: None,
                        },
                        Default::default(),
                    ),
                    PreHirStmt::Return(Some(PreHirExpr::Var("t".to_owned())), Default::default()),
                ],
                ..Default::default()
            };
            apply_subvar_flow_pass(&mut func);
            assert!(writes_var(&func, "t"), "{:?}", func.body);
        }
    }

    #[test]
    fn multiply_assigned_pull_point_keeps_its_distinct_value() {
        let cast_x = || PreHirExpr::Cast {
            ty: u32_ty(),
            expr: var("x"),
        };
        let mut func = PreHirFunction {
            params: vec![tbinding("x", u64_ty(), NirBindingOrigin::ParamIndex(0))],
            locals: ["t", "y", "r"]
                .into_iter()
                .map(|name| tbinding(name, u32_ty(), NirBindingOrigin::Temp))
                .collect(),
            body: vec![
                assign_var("t", cast_x()),
                assign_var("t", PreHirExpr::Const(5, u32_ty())),
                assign_var("y", cast_x()),
                assign_var(
                    "r",
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: var("t"),
                        rhs: var("y"),
                        ty: u32_ty(),
                    },
                ),
                PreHirStmt::Return(Some(PreHirExpr::Var("r".to_owned())), Default::default()),
            ],
            ..Default::default()
        };
        apply_subvar_flow_pass(&mut func);
        let writes = func.body.iter().filter(|stmt| {
            matches!(stmt, PreHirStmt::Assign { lhs: PreHirLValue::Var(n), .. } if n == "t")
        }).count();
        assert_eq!(writes, 2, "{:?}", func.body);
        let PreHirStmt::Assign {
            rhs: PreHirExpr::Binary { lhs, rhs, .. },
            ..
        } = &func.body[3]
        else {
            panic!("expected add: {:?}", func.body);
        };
        assert_ne!(lhs, rhs, "the two add operands must remain distinct");
    }

    /// A register or stack slot the builder never declares is still owned by
    /// the function: narrowing through it must keep working (#1979).
    #[test]
    fn undeclared_single_definition_pull_point_is_still_narrowed() {
        let mut func = PreHirFunction {
            params: vec![tbinding("x", u64_ty(), NirBindingOrigin::ParamIndex(0))],
            body: vec![
                assign_var(
                    "eax",
                    PreHirExpr::Cast {
                        ty: u32_ty(),
                        expr: var("x"),
                    },
                ),
                PreHirStmt::Return(Some(PreHirExpr::Var("eax".to_owned())), Default::default()),
            ],
            ..Default::default()
        };
        assert!(apply_subvar_flow_pass(&mut func));
        assert!(!writes_var(&func, "eax"), "{:?}", func.body);
    }

    /// `v = (int)x; return (long)v` of a double: `v` is a conversion of `x`,
    /// not its low word, and a negative `x` has no `(uint)x`.
    #[test]
    fn a_conversion_of_a_float_is_not_narrowed_into_it() {
        let cast = |ty: NirType, name: &str| PreHirExpr::Cast {
            ty,
            expr: var(name),
        };
        let int = |bits| NirType::Int { bits, signed: true };
        let mut func = PreHirFunction::default();
        func.params.push(tbinding(
            "x",
            NirType::Float { bits: 64 },
            NirBindingOrigin::ParamIndex(0),
        ));
        func.locals
            .push(tbinding("v", u32_ty(), NirBindingOrigin::Temp));
        func.body = vec![
            assign_var("v", cast(int(32), "x")),
            PreHirStmt::Return(Some(cast(int(64), "v")), Default::default()),
        ];
        let before = func.body.clone();
        assert!(!apply_subvar_flow_pass(&mut func));
        assert_eq!(func.body, before);
    }

    /// `float f(void)` returns in `s0`, and the call's result is bound to all
    /// of `d0`: `x = f(); v = (uint)x` reads the low half. `(int)x` converts.
    #[test]
    fn the_low_half_of_a_call_result_is_a_narrower_variable() {
        for (signed, narrowed) in [(false, true), (true, false)] {
            let mut func = PreHirFunction::default();
            for (name, ty) in [("x", NirType::Float { bits: 64 }), ("v", u32_ty())] {
                func.locals.push(tbinding(name, ty, NirBindingOrigin::Temp));
            }
            func.body = vec![
                assign_var(
                    "x",
                    PreHirExpr::Call {
                        origin: None,
                        target: "f".to_string(),
                        args: vec![],
                        ty: NirType::Unknown,
                    },
                ),
                assign_var(
                    "v",
                    PreHirExpr::Cast {
                        ty: NirType::Int { bits: 32, signed },
                        expr: var("x"),
                    },
                ),
                PreHirStmt::Return(Some(*var("v")), Default::default()),
            ];
            assert_eq!(apply_subvar_flow_pass(&mut func), narrowed);
            assert_eq!(writes_var(&func, "x"), !narrowed, "{:?}", func.body);
        }
    }

    /// `g = (uint)x` writes file-scope storage (an `adrp`+offset global on
    /// AArch64, declared among the locals by the builder). Narrowing `x` must
    /// not alias that target to the narrow local: the write would become
    /// `x_sub32 = x_sub32` and vanish (#1979). Cast-use guard.
    #[test]
    fn a_cast_write_to_a_global_is_not_renamed_into_a_local() {
        let i32t = NirType::Int {
            bits: 32,
            signed: true,
        };
        let mut func = PreHirFunction::default();
        func.params.push(tbinding(
            "param_1",
            i32t.clone(),
            NirBindingOrigin::ParamIndex(0),
        ));
        func.locals
            .push(tbinding("iVar1", i32t.clone(), NirBindingOrigin::Temp));
        func.locals
            .push(tbinding("g_counter", u32_ty(), NirBindingOrigin::Temp));
        func.body = vec![
            assign_var(
                "iVar1",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: var("param_1"),
                    rhs: Box::new(PreHirExpr::Const(1, u32_ty())),
                    ty: i32t.clone(),
                },
            ),
            assign_var(
                "g_counter",
                PreHirExpr::Cast {
                    ty: u32_ty(),
                    expr: var("iVar1"),
                },
            ),
            PreHirStmt::Return(None, Default::default()),
        ];
        let context = global_ctx(&["g_counter"]);
        let _guard = crate::pipeline::NormalizeContextGuard::install(&context);
        // The reference pass keeps the write as well.
        assert_matches_main(&func);
        apply_subvar_flow_pass(&mut func);
        assert!(writes_var(&func, "g_counter"), "{:?}", func.body);
    }

    /// `g = x + y; t = (uint)x`: the global is reached as a Binary dest
    /// through the worklist.
    #[test]
    fn a_binary_write_to_a_global_is_not_renamed_into_a_local() {
        let mut func = PreHirFunction::default();
        func.params
            .push(tbinding("x", u64_ty(), NirBindingOrigin::ParamIndex(0)));
        func.params
            .push(tbinding("y", u64_ty(), NirBindingOrigin::ParamIndex(1)));
        func.locals
            .push(tbinding("t", u32_ty(), NirBindingOrigin::Temp));
        func.locals
            .push(tbinding("g", u64_ty(), NirBindingOrigin::Temp));
        func.body = vec![
            assign_var(
                "g",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: var("x"),
                    rhs: var("y"),
                    ty: u64_ty(),
                },
            ),
            assign_var(
                "t",
                PreHirExpr::Cast {
                    ty: u32_ty(),
                    expr: var("x"),
                },
            ),
            PreHirStmt::Return(Some(PreHirExpr::Var("t".to_string())), Default::default()),
        ];
        let context = global_ctx(&["g"]);
        let _guard = crate::pipeline::NormalizeContextGuard::install(&context);
        // The reference pass keeps the write as well.
        assert_matches_main(&func);
        apply_subvar_flow_pass(&mut func);
        assert!(writes_var(&func, "g"), "{:?}", func.body);
    }

    /// `g = x & 0xffffffff; t = (uint)x`: the global is an AndMask dest.
    #[test]
    fn a_masked_write_to_a_global_is_not_renamed_into_a_local() {
        let mut func = PreHirFunction::default();
        func.params
            .push(tbinding("x", u64_ty(), NirBindingOrigin::ParamIndex(0)));
        func.locals
            .push(tbinding("t", u32_ty(), NirBindingOrigin::Temp));
        func.locals
            .push(tbinding("g", u64_ty(), NirBindingOrigin::Temp));
        func.body = vec![
            assign_var(
                "g",
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::And,
                    lhs: var("x"),
                    rhs: Box::new(PreHirExpr::Const(0xffff_ffff, u64_ty())),
                    ty: u64_ty(),
                },
            ),
            assign_var(
                "t",
                PreHirExpr::Cast {
                    ty: u32_ty(),
                    expr: var("x"),
                },
            ),
            PreHirStmt::Return(Some(PreHirExpr::Var("t".to_string())), Default::default()),
        ];
        let context = global_ctx(&["g"]);
        let _guard = crate::pipeline::NormalizeContextGuard::install(&context);
        // The reference pass keeps the write as well.
        assert_matches_main(&func);
        apply_subvar_flow_pass(&mut func);
        assert!(writes_var(&func, "g"), "{:?}", func.body);
    }

    /// A formal narrowed through its uses is read under the new name; that name must
    /// be given the formal's low bits, or the function reads a variable nothing sets.
    #[test]
    fn a_narrowed_formal_leaf_is_initialized_from_the_formal() {
        let mut func = PreHirFunction::default();
        func.name = "leaf_formal".to_string();
        func.params.push(PreHirBinding {
            name: "a".to_string(),
            ty: u64_ty(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        });
        for name in ["y", "z"] {
            func.locals.push(PreHirBinding {
                name: name.to_string(),
                ty: u64_ty(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            });
        }
        // y = a & 0xff;  z = y == 12;
        func.body = vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("y".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::And,
                    lhs: Box::new(PreHirExpr::Var("a".to_string())),
                    rhs: Box::new(PreHirExpr::Const(0xff, u64_ty())),
                    ty: u64_ty(),
                },
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("z".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    lhs: Box::new(PreHirExpr::Var("y".to_string())),
                    rhs: Box::new(PreHirExpr::Const(12, u64_ty())),
                    ty: NirType::Bool,
                },
            },
        ];

        assert!(apply_subvar_flow_pass(&mut func));

        let narrowed = func
            .locals
            .iter()
            .find(|binding| binding.name == "a_sub8")
            .expect("the formal's low byte gets a name");
        assert_eq!(
            narrowed.initializer,
            Some(PreHirExpr::Cast {
                ty: u8_ty(),
                expr: Box::new(PreHirExpr::Var("a".to_string())),
            }),
            "{narrowed:?}"
        );
        // A name the body assigns keeps no initializer: its value comes from the body.
        let assigned = func.locals.iter().find(|binding| binding.name == "y_sub8");
        assert!(
            assigned.is_none_or(|binding| binding.initializer.is_none()),
            "{assigned:?}"
        );
    }

    #[test]
    fn test_subvar_flow_rewrite() {
        let mut func = PreHirFunction::default();
        func.name = "test_subflow".to_string();

        // `a`/`b` are function parameters (real, declared storage feeding
        // `x = a + b`) -- must be registered like any genuine binding, or
        // the def-less leaf case in `trace_backward` now conservatively
        // refuses to narrow them (an unregistered name reaching that path
        // is treated as a synthetic value with no real storage to declare,
        // not a parameter -- see the Windows TEB/PEB field regression this
        // guarded against).
        func.params.push(PreHirBinding {
            name: "a".to_string(),
            ty: u64_ty(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        });
        func.params.push(PreHirBinding {
            name: "b".to_string(),
            ty: u64_ty(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(1)),
            initializer: None,
        });
        func.locals.push(PreHirBinding {
            name: "x".to_string(),
            ty: u64_ty(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        });
        func.locals.push(PreHirBinding {
            name: "y".to_string(),
            ty: u64_ty(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        });
        func.locals.push(PreHirBinding {
            name: "z".to_string(),
            ty: u64_ty(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        });

        // Construct mock body:
        // x = a + b;
        // y = x & 0xff;
        // z = y == 12;
        let stmt1 = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("x".to_string()),
            rhs: PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var("a".to_string())),
                rhs: Box::new(PreHirExpr::Var("b".to_string())),
                ty: u64_ty(),
            },
        };
        let stmt2 = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("y".to_string()),
            rhs: PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs: Box::new(PreHirExpr::Var("x".to_string())),
                rhs: Box::new(PreHirExpr::Const(0xff, u64_ty())),
                ty: u64_ty(),
            },
        };
        let stmt3 = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("z".to_string()),
            rhs: PreHirExpr::Binary {
                op: PreHirBinaryOp::Eq,
                lhs: Box::new(PreHirExpr::Var("y".to_string())),
                rhs: Box::new(PreHirExpr::Const(12, u64_ty())),
                ty: NirType::Bool,
            },
        };

        func.body = vec![stmt1, stmt2, stmt3];

        let changed = apply_subvar_flow_pass(&mut func);
        assert!(changed);

        // The sum that fills the narrowed `x` is computed narrow with it.
        assert!(
            matches!(
                &func.body[0],
                PreHirStmt::Assign { rhs: PreHirExpr::Binary { ty, .. }, .. } if *ty == u8_ty()
            ),
            "{:?}",
            func.body[0]
        );

        // Verify z comparison is bridged and y's masking AND is completely eliminated
        if let PreHirStmt::Assign { rhs, .. } = &func.body[2] {
            if let PreHirExpr::Binary { lhs, rhs, .. } = rhs {
                if let PreHirExpr::Var(name) = &**lhs {
                    assert_eq!(name, "x_sub8");
                } else {
                    panic!("LHS should be narrow variable x_sub8");
                }
                if let PreHirExpr::Const(val, _) = &**rhs {
                    assert_eq!(*val, 12);
                } else {
                    panic!("RHS should be constant 12");
                }
            } else {
                panic!("Statement 3 should be a binary comparison");
            }
        } else {
            panic!("Statement 3 should be an assignment");
        }
    }

    /// `d = (uchar)cf; *p = *p + d; r = -d;` -- `d` is a pull point, whose
    /// uses are not traced. Renaming it onto the narrow copy keeps its value
    /// but says nothing about the width of an operation that reads it (an x86
    /// `adc` typed 8 bits cut the high word of every 64-bit add).
    #[test]
    fn a_narrowed_operand_does_not_narrow_the_operation_that_reads_it() {
        let ptr = NirType::Ptr(Box::new(u32_ty()));
        let load = PreHirExpr::Load {
            ptr: var("p"),
            ty: u32_ty(),
        };
        let mut func = PreHirFunction {
            name: "carry".into(),
            params: vec![tbinding("p", ptr, NirBindingOrigin::ParamIndex(0))],
            locals: vec![
                tbinding("cf", u8_ty(), NirBindingOrigin::Temp),
                tbinding("d", u8_ty(), NirBindingOrigin::Temp),
                tbinding("r", u32_ty(), NirBindingOrigin::Temp),
            ],
            body: vec![
                assign_var(
                    "cf",
                    PreHirExpr::Call {
                        target: "__carry".into(),
                        args: vec![load.clone(), load.clone()],
                        ty: NirType::Bool,
                        origin: Default::default(),
                    },
                ),
                assign_var(
                    "d",
                    PreHirExpr::Cast {
                        ty: u8_ty(),
                        expr: var("cf"),
                    },
                ),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: var("p"),
                        ty: u32_ty(),
                    },
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(load),
                        rhs: var("d"),
                        ty: u32_ty(),
                    },
                },
                assign_var(
                    "r",
                    PreHirExpr::Unary {
                        op: PreHirUnaryOp::Neg,
                        expr: var("d"),
                        ty: u32_ty(),
                    },
                ),
            ],
            ..Default::default()
        };

        assert!(apply_subvar_flow_pass(&mut func));

        let PreHirStmt::Assign {
            rhs: PreHirExpr::Binary { rhs, ty, .. },
            ..
        } = &func.body[2]
        else {
            panic!("expected the store, got {:?}", func.body);
        };
        assert_eq!(**rhs, PreHirExpr::Var("cf_sub8".into()));
        assert_eq!(*ty, u32_ty(), "the sum keeps its width");
        let PreHirStmt::Assign {
            rhs: PreHirExpr::Unary { ty, .. },
            ..
        } = &func.body[3]
        else {
            panic!("expected the negation, got {:?}", func.body);
        };
        assert_eq!(*ty, u32_ty(), "the negation keeps its width");
    }

    /// `w = (int)b; x = 1; x ^= w;` -- `x` has two definitions and is not
    /// narrowed, so the xor keeps its width. It still reads the signed copy of
    /// `b`, which says how the value extends.
    #[test]
    fn a_narrowed_operand_still_says_how_the_operation_extends() {
        let signed = |bits| NirType::Int { bits, signed: true };
        let one = PreHirExpr::Const(1, u32_ty());
        let mut func = PreHirFunction {
            name: "select".into(),
            params: vec![tbinding("b", signed(8), NirBindingOrigin::ParamIndex(0))],
            locals: vec![
                tbinding("w", signed(32), NirBindingOrigin::Temp),
                tbinding("x", u32_ty(), NirBindingOrigin::Temp),
            ],
            body: vec![
                assign_var(
                    "w",
                    PreHirExpr::Cast {
                        ty: signed(32),
                        expr: var("b"),
                    },
                ),
                assign_var("x", one),
                assign_var(
                    "x",
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Xor,
                        lhs: var("x"),
                        rhs: var("w"),
                        ty: u32_ty(),
                    },
                ),
                PreHirStmt::Return(Some(*var("x")), Default::default()),
            ],
            ..Default::default()
        };

        assert!(apply_subvar_flow_pass(&mut func));

        let PreHirStmt::Assign {
            rhs: PreHirExpr::Binary { ty, .. },
            ..
        } = &func.body[2]
        else {
            panic!("expected the xor, got {:?}", func.body);
        };
        assert_eq!(*ty, signed(32));
    }

    /// `al = a ^ b; eax = (uchar)al; return eax;` with unsigned byte operands
    /// and a register declared signed. How the narrow value extends is for the
    /// operands to say: typed from `al`, the xor of two `uchar` came back
    /// negative.
    #[test]
    fn a_narrowed_operation_takes_its_signedness_from_the_operand() {
        let i8_ty = NirType::Int {
            bits: 8,
            signed: true,
        };
        let mut func = PreHirFunction {
            name: "xor".into(),
            params: vec![
                tbinding("a", u8_ty(), NirBindingOrigin::ParamIndex(0)),
                tbinding("b", u8_ty(), NirBindingOrigin::ParamIndex(1)),
            ],
            locals: vec![
                tbinding("al", i8_ty, NirBindingOrigin::Temp),
                tbinding("eax", u32_ty(), NirBindingOrigin::Temp),
            ],
            body: vec![
                assign_var(
                    "al",
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Xor,
                        lhs: var("a"),
                        rhs: var("b"),
                        ty: u8_ty(),
                    },
                ),
                assign_var(
                    "eax",
                    PreHirExpr::Cast {
                        ty: u8_ty(),
                        expr: var("al"),
                    },
                ),
                PreHirStmt::Return(Some(*var("eax")), Default::default()),
            ],
            ..Default::default()
        };

        assert!(apply_subvar_flow_pass(&mut func));

        let PreHirStmt::Assign {
            rhs: PreHirExpr::Binary { ty, .. },
            ..
        } = &func.body[0]
        else {
            panic!("expected the xor, got {:?}", func.body);
        };
        assert_eq!(*ty, u8_ty());
    }

    /// `x = a + b; y = x & 0xff; z = x == 12;` -- the comparison reads all
    /// of `x`, whose upper bits are not known zero: `(u8)x == 12` is a
    /// different test. Equality is no safer than ordering here.
    #[test]
    fn subvar_flow_keeps_an_equality_compare_on_a_variable_with_live_upper_bits() {
        let binding = |name: &str, origin: NirBindingOrigin| PreHirBinding {
            name: name.to_string(),
            ty: u64_ty(),
            surface_type_name: None,
            origin: Some(origin),
            initializer: None,
        };
        let var = |n: &str| Box::new(PreHirExpr::Var(n.to_string()));
        let assign = |lhs: &str, op, l: Box<PreHirExpr>, r: Box<PreHirExpr>| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(lhs.to_string()),
            rhs: PreHirExpr::Binary {
                op,
                lhs: l,
                rhs: r,
                ty: u64_ty(),
            },
        };
        let body = |compared: &str| {
            vec![
                assign("x", PreHirBinaryOp::Add, var("a"), var("b")),
                assign(
                    "y",
                    PreHirBinaryOp::And,
                    var("x"),
                    Box::new(PreHirExpr::Const(0xff, u64_ty())),
                ),
                assign(
                    "z",
                    PreHirBinaryOp::Eq,
                    var(compared),
                    Box::new(PreHirExpr::Const(12, u64_ty())),
                ),
            ]
        };
        let func = |compared: &str| PreHirFunction {
            params: vec![
                binding("a", NirBindingOrigin::ParamIndex(0)),
                binding("b", NirBindingOrigin::ParamIndex(1)),
            ],
            locals: vec![
                binding("x", NirBindingOrigin::Temp),
                binding("y", NirBindingOrigin::Temp),
                binding("z", NirBindingOrigin::Temp),
            ],
            body: body(compared),
            ..Default::default()
        };

        let mut whole = func("x");
        apply_subvar_flow_pass(&mut whole);
        let PreHirStmt::Assign { rhs, .. } = &whole.body[2] else {
            panic!("{:#?}", whole.body);
        };
        assert!(
            matches!(rhs, PreHirExpr::Binary { lhs, .. } if matches!(lhs.as_ref(), PreHirExpr::Var(n) if n == "x")),
            "{rhs:#?}"
        );

        // Control: comparing the masked `y` (upper bits zero) still narrows.
        let mut masked = func("y");
        assert!(apply_subvar_flow_pass(&mut masked));
        let PreHirStmt::Assign { rhs, .. } = &masked.body[2] else {
            panic!("{:#?}", masked.body);
        };
        assert!(
            matches!(rhs, PreHirExpr::Binary { lhs, .. } if matches!(lhs.as_ref(), PreHirExpr::Var(n) if n == "x_sub8")),
            "{rhs:#?}"
        );
    }

    #[test]
    fn subvar_flow_rejects_ordering_compare_and_shifted_add() {
        let binding = |name: &str, ty: NirType, origin: NirBindingOrigin| PreHirBinding {
            name: name.to_string(),
            ty,
            surface_type_name: None,
            origin: Some(origin),
            initializer: None,
        };

        // Ordering compare (<) must reject subvar narrowing when used on the masked value.
        let mut cmp_func = PreHirFunction {
            params: vec![
                binding("a", u64_ty(), NirBindingOrigin::ParamIndex(0)),
                binding("b", u64_ty(), NirBindingOrigin::ParamIndex(1)),
            ],
            locals: vec![
                binding("x", u64_ty(), NirBindingOrigin::Temp),
                binding("y", u64_ty(), NirBindingOrigin::Temp),
                binding("z", u64_ty(), NirBindingOrigin::Temp),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Var("a".to_string())),
                        rhs: Box::new(PreHirExpr::Var("b".to_string())),
                        ty: u64_ty(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("y".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(PreHirExpr::Var("x".to_string())),
                        rhs: Box::new(PreHirExpr::Const(0xff, u64_ty())),
                        ty: u64_ty(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("z".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Lt,
                        lhs: Box::new(PreHirExpr::Var("x".to_string())),
                        rhs: Box::new(PreHirExpr::Const(12, u64_ty())),
                        ty: NirType::Bool,
                    },
                },
            ],
            ..Default::default()
        };
        assert!(!apply_subvar_flow_pass(&mut cmp_func));

        // Shifted high-byte mask (0xff00) must not propagate across Add (low-bit carry-in).
        let mut add_func = PreHirFunction {
            params: vec![
                binding("a", u64_ty(), NirBindingOrigin::ParamIndex(0)),
                binding("b", u64_ty(), NirBindingOrigin::ParamIndex(1)),
            ],
            locals: vec![
                binding("x", u64_ty(), NirBindingOrigin::Temp),
                binding("y", u64_ty(), NirBindingOrigin::Temp),
                binding("z", u64_ty(), NirBindingOrigin::Temp),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Var("a".to_string())),
                        rhs: Box::new(PreHirExpr::Var("b".to_string())),
                        ty: u64_ty(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("y".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(PreHirExpr::Var("x".to_string())),
                        rhs: Box::new(PreHirExpr::Const(0xff00, u64_ty())),
                        ty: u64_ty(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("z".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Eq,
                        lhs: Box::new(PreHirExpr::Var("y".to_string())),
                        rhs: Box::new(PreHirExpr::Const(0x1200, u64_ty())),
                        ty: NirType::Bool,
                    },
                },
            ],
            ..Default::default()
        };
        assert!(!apply_subvar_flow_pass(&mut add_func));
    }

    /// The whole-pass test above cannot reach a shifted mask: candidates are
    /// 0xff/0xffff/0xffffffff, and the only way to shift one is a `>>` def,
    /// whose operand then fails its own forward trace. Drive the solver
    /// directly so the carry guard itself is pinned: bits 8..15 of `a + b`
    /// depend on the carry out of bits 0..7, which a 0xff00 slice drops.
    #[test]
    fn subvar_flow_carry_ops_reject_a_mask_that_skips_bit_zero() {
        let var = |n: &str| Box::new(PreHirExpr::Var(n.to_string()));
        let type_map = HashMap::from_iter([
            ("a".to_string(), u64_ty()),
            ("b".to_string(), u64_ty()),
            ("x".to_string(), u64_ty()),
        ]);
        let multi_defined = HashSet::default();
        let nz_masks = HashMap::default();
        let global_names = fission_midend_core::ir::FileScopeStorageNames::default();
        let blocked_pull_dests = HashSet::default();
        let half_read_results = HashSet::default();
        let check_back = |def_map: &HashMap<String, PreHirExpr>, mask: u64| {
            SubvarFlowSolver {
                def_map,
                type_map: &type_map,
                multi_defined: &multi_defined,
                nz_masks: &nz_masks,
                global_names: &global_names,
                blocked_pull_dests: &blocked_pull_dests,
                half_read_results: &half_read_results,
                varmap: HashMap::default(),
                pull_points: HashSet::default(),
                worklist: Vec::new(),
                pull_count: 0,
            }
            .trace_backward("x", mask)
        };
        let binary = |op| PreHirExpr::Binary {
            op,
            lhs: var("a"),
            rhs: var("b"),
            ty: u64_ty(),
        };
        for op in [PreHirBinaryOp::Add, PreHirBinaryOp::Sub] {
            let def_map = HashMap::from_iter([("x".to_string(), binary(op))]);
            assert!(!check_back(&def_map, 0xff00), "{op:?}");
            assert!(check_back(&def_map, 0xff), "{op:?}");
        }
        let neg = PreHirExpr::Unary {
            op: PreHirUnaryOp::Neg,
            expr: var("a"),
            ty: u64_ty(),
        };
        let neg_map = HashMap::from_iter([("x".to_string(), neg)]);
        assert!(!check_back(&neg_map, 0xff00));
        assert!(check_back(&neg_map, 0xff));
        // Bitwise ops have no carry: any slice is fine.
        let xor_map = HashMap::from_iter([("x".to_string(), binary(PreHirBinaryOp::Xor))]);
        assert!(check_back(&xor_map, 0xff00));
    }

    #[test]
    fn indexed_pass_matches_legacy_reference_on_multidef_nested_and_edge_cases() {
        let b = |name: &str, origin| PreHirBinding {
            name: name.to_string(),
            ty: u64_ty(),
            surface_type_name: None,
            origin: Some(origin),
            initializer: None,
        };
        let mut func = PreHirFunction {
            name: "mixed_edges".to_string(),
            params: vec![
                b("p0", NirBindingOrigin::ParamIndex(0)),
                b("p1", NirBindingOrigin::ParamIndex(1)),
                b("q0", NirBindingOrigin::ParamIndex(2)),
                b("q1", NirBindingOrigin::ParamIndex(3)),
            ],
            locals: vec![
                b("m", NirBindingOrigin::Temp),
                b("a", NirBindingOrigin::Temp),
                b("y", NirBindingOrigin::Temp),
                b("z", NirBindingOrigin::Temp),
                b("c1", NirBindingOrigin::Temp),
                b("c2", NirBindingOrigin::Temp),
                b("r", NirBindingOrigin::Temp),
            ],
            body: vec![
                // Multi-def variable `m` must be rejected cleanly
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("m".into()),
                    rhs: PreHirExpr::Var("p0".into()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("m".into()),
                    rhs: PreHirExpr::Var("p1".into()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("y".into()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(PreHirExpr::Var("m".into())),
                        rhs: Box::new(PreHirExpr::Const(0xff, u64_ty())),
                        ty: u64_ty(),
                    },
                },
                // Valid narrowing chain (`a -> c1 -> c2`) alongside an `If` branch containing
                // nested binary/call/return expressions over unrelated local `r`.
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("a".into()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Xor,
                        lhs: Box::new(PreHirExpr::Var("q0".into())),
                        rhs: Box::new(PreHirExpr::Var("q1".into())),
                        ty: u64_ty(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("c1".into()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(PreHirExpr::Var("a".into())),
                        rhs: Box::new(PreHirExpr::Const(0xff, u64_ty())),
                        ty: u64_ty(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("c2".into()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Eq,
                        lhs: Box::new(PreHirExpr::Var("c1".into())),
                        rhs: Box::new(PreHirExpr::Const(5, u64_ty())),
                        ty: NirType::Bool,
                    },
                },
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Gt,
                        lhs: Box::new(PreHirExpr::Var("r".into())),
                        rhs: Box::new(PreHirExpr::Const(0, u64_ty())),
                        ty: NirType::Bool,
                    },
                    then_body: vec![PreHirStmt::Expr(
                        PreHirExpr::Call {
                            target: "sink".into(),
                            args: vec![PreHirExpr::Binary {
                                op: PreHirBinaryOp::Add,
                                lhs: Box::new(PreHirExpr::Var("r".into())),
                                rhs: Box::new(PreHirExpr::Const(1, u64_ty())),
                                ty: u64_ty(),
                            }],
                            ty: NirType::Unknown,
                            origin: None,
                        },
                        Default::default(),
                    )]
                    .into(),
                    else_body: Vec::new().into(),
                },
                PreHirStmt::Return(Some(PreHirExpr::Var("r".into())), Default::default()),
            ],
            ..Default::default()
        };

        let mut legacy_func = func.clone();
        let legacy_changed = legacy_main::apply_subvar_flow_pass(&mut legacy_func);
        let (indexed_changed, stats) = apply_subvar_flow_pass_with_stats(&mut func);

        assert_eq!(indexed_changed, legacy_changed);
        assert!(indexed_changed);
        assert_eq!(
            format!("{:?}", func.locals),
            format!("{:?}", legacy_func.locals)
        );
        assert_eq!(
            format!("{:?}", func.body),
            format!("{:?}", legacy_func.body)
        );
        assert!(stats.indexed_use_queries > 0);
    }

    #[test]
    fn scaling_doubling_independent_assignments_and_copy_chains() {
        let b = |name: &str, origin| PreHirBinding {
            name: name.to_string(),
            ty: u64_ty(),
            surface_type_name: None,
            origin: Some(origin),
            initializer: None,
        };

        // 1. Doubling-size independent assignments: (y_i = x_i & 0xff; z_i = y_i == 1)
        for n in [64usize, 128, 256, 512, 1024] {
            let mut params = Vec::with_capacity(n);
            let mut locals = Vec::with_capacity(2 * n);
            let mut body = Vec::with_capacity(2 * n);
            for i in 0..n {
                params.push(b(&format!("x_{i}"), NirBindingOrigin::ParamIndex(i)));
                locals.push(b(&format!("y_{i}"), NirBindingOrigin::Temp));
                locals.push(b(&format!("z_{i}"), NirBindingOrigin::Temp));
                body.push(PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var(format!("y_{i}")),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(PreHirExpr::Var(format!("x_{i}"))),
                        rhs: Box::new(PreHirExpr::Const(0xff, u64_ty())),
                        ty: u64_ty(),
                    },
                });
                body.push(PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var(format!("z_{i}")),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Eq,
                        lhs: Box::new(PreHirExpr::Var(format!("y_{i}"))),
                        rhs: Box::new(PreHirExpr::Const(1, u64_ty())),
                        ty: NirType::Bool,
                    },
                });
            }
            let base = PreHirFunction {
                name: format!("indep_{n}"),
                params,
                locals,
                body,
                ..Default::default()
            };

            let mut indexed_func = base.clone();
            let t0 = std::time::Instant::now();
            let (changed, stats) = apply_subvar_flow_pass_with_stats(&mut indexed_func);
            let indexed_us = t0.elapsed().as_micros();
            assert!(changed);
            assert_eq!(stats.index_builds, 1);
            assert_eq!(stats.rewrite_passes, 1);
            assert_eq!(stats.indexed_stmt_visits, 2 * n);

            let legacy_note = if n <= 256 {
                let mut legacy_func = base;
                let t1 = std::time::Instant::now();
                let l_changed = legacy_main::apply_subvar_flow_pass(&mut legacy_func);
                let legacy_us = t1.elapsed().as_micros();
                assert_eq!(changed, l_changed);
                assert_eq!(
                    format!("{:?}", indexed_func.body),
                    format!("{:?}", legacy_func.body)
                );
                assert_eq!(
                    format!("{:?}", indexed_func.locals),
                    format!("{:?}", legacy_func.locals)
                );
                format!("legacy_us={legacy_us}")
            } else {
                "legacy=skipped".to_string()
            };
            eprintln!(
                "subvar_flow independent N={n}: indexed_us={indexed_us} stmt_visits={} builds={} rewrites={} | {legacy_note}",
                stats.indexed_stmt_visits, stats.index_builds, stats.rewrite_passes
            );
        }

        // 2. Doubling-size copy chains: v_1 = p0; v_2 = v_1; ...; y = v_L & 0xff; z = y == 1
        for len in [32usize, 64, 128, 256, 512] {
            let mut locals = Vec::with_capacity(len + 2);
            let mut body = Vec::with_capacity(len + 2);
            let mut prev = "p0".to_string();
            for i in 1..=len {
                let cur = format!("v_{i}");
                locals.push(b(&cur, NirBindingOrigin::Temp));
                body.push(PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var(cur.clone()),
                    rhs: PreHirExpr::Var(prev),
                });
                prev = cur;
            }
            locals.push(b("y", NirBindingOrigin::Temp));
            locals.push(b("z", NirBindingOrigin::Temp));
            body.push(PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("y".into()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::And,
                    lhs: Box::new(PreHirExpr::Var(prev)),
                    rhs: Box::new(PreHirExpr::Const(0xff, u64_ty())),
                    ty: u64_ty(),
                },
            });
            body.push(PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("z".into()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    lhs: Box::new(PreHirExpr::Var("y".into())),
                    rhs: Box::new(PreHirExpr::Const(1, u64_ty())),
                    ty: NirType::Bool,
                },
            });
            let base = PreHirFunction {
                name: format!("chain_{len}"),
                params: vec![b("p0", NirBindingOrigin::ParamIndex(0))],
                locals,
                body,
                ..Default::default()
            };

            let mut indexed_func = base.clone();
            let t0 = std::time::Instant::now();
            let (changed, stats) = apply_subvar_flow_pass_with_stats(&mut indexed_func);
            let indexed_us = t0.elapsed().as_micros();
            assert!(changed);
            assert_eq!(stats.index_builds, 1);
            assert_eq!(stats.rewrite_passes, 1);
            assert_eq!(stats.indexed_stmt_visits, len + 2);

            let mut legacy_func = base;
            let t1 = std::time::Instant::now();
            let l_changed = legacy_main::apply_subvar_flow_pass(&mut legacy_func);
            let legacy_us = t1.elapsed().as_micros();
            assert_eq!(changed, l_changed);
            assert_eq!(
                format!("{:?}", indexed_func.body),
                format!("{:?}", legacy_func.body)
            );
            assert_eq!(
                format!("{:?}", indexed_func.locals),
                format!("{:?}", legacy_func.locals)
            );
            eprintln!(
                "subvar_flow chain L={len}: indexed_us={indexed_us} stmt_visits={} legacy_us={legacy_us}",
                stats.indexed_stmt_visits
            );
        }
    }

    fn tbind(name: &str, origin: NirBindingOrigin) -> PreHirBinding {
        PreHirBinding {
            name: name.to_string(),
            ty: u64_ty(),
            surface_type_name: None,
            origin: Some(origin),
            initializer: None,
        }
    }

    fn masked(var: &str, mask: i64) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(PreHirExpr::Var(var.into())),
            rhs: Box::new(PreHirExpr::Const(mask, u64_ty())),
            ty: u64_ty(),
        }
    }

    fn assign(lhs: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(lhs.into()),
            rhs,
        }
    }

    /// The indexed pass must be a pure speed-up: same body, same declared locals in
    /// the same order, same changed flag as the implementation it replaced.
    fn assert_matches_main(func: &PreHirFunction) -> (bool, PreHirFunction) {
        let mut legacy = func.clone();
        let mut indexed = func.clone();
        let legacy_changed = legacy_main::apply_subvar_flow_pass(&mut legacy);
        let indexed_changed = apply_subvar_flow_pass(&mut indexed);
        assert_eq!(
            indexed_changed, legacy_changed,
            "changed flag: {}",
            func.name
        );
        assert_eq!(
            format!("{:?}", indexed.locals),
            format!("{:?}", legacy.locals),
            "locals (incl. order): {}",
            func.name
        );
        assert_eq!(
            format!("{:?}", indexed.body),
            format!("{:?}", legacy.body),
            "body: {}",
            func.name
        );
        (indexed_changed, indexed)
    }

    /// Two disjoint solutions (`x`->u8 and `z`->u16) meet in `y = a + b`. Main rewrites
    /// the first solution before it solves the second, and the indexed pass batches
    /// rewrites. Which solution goes first is main's `FxHashSet` order, which depends
    /// on the names, so the shape is run under many spellings: both orders occur, and
    /// each must match main exactly (body and declared locals). Neither solution
    /// narrows `y`, so the sum keeps its width.
    #[test]
    fn disjoint_solutions_sharing_a_statement_are_rewritten_in_candidate_order() {
        let mut orders = std::collections::BTreeSet::new();
        for k in 0..96 {
            let (x, z, a, b, y) = (
                format!("x{k}"),
                format!("z{k}"),
                format!("a{k}"),
                format!("b{k}"),
                format!("y{k}"),
            );
            let func = PreHirFunction {
                name: format!("shared_stmt_{k}"),
                params: vec![
                    tbind(&x, NirBindingOrigin::ParamIndex(0)),
                    tbind(&z, NirBindingOrigin::ParamIndex(1)),
                ],
                locals: vec![
                    tbind(&a, NirBindingOrigin::Temp),
                    tbind(&b, NirBindingOrigin::Temp),
                    tbind(&y, NirBindingOrigin::Temp),
                ],
                body: vec![
                    assign(&a, masked(&x, 0xff)),
                    assign(&b, masked(&z, 0xffff)),
                    assign(
                        &y,
                        PreHirExpr::Binary {
                            op: PreHirBinaryOp::Add,
                            lhs: Box::new(PreHirExpr::Var(a.clone())),
                            rhs: Box::new(PreHirExpr::Var(b.clone())),
                            ty: u64_ty(),
                        },
                    ),
                ],
                ..Default::default()
            };
            let (changed, out) = assert_matches_main(&func);
            assert!(changed, "the repro must actually narrow something");
            let declared = |source: &str| {
                let prefix = format!("{source}_sub");
                out.locals
                    .iter()
                    .position(|local| local.name.starts_with(&prefix))
                    .expect("both sources are narrowed")
            };
            orders.insert(declared(&x) < declared(&z));
            assert!(
                matches!(
                    &out.body[2],
                    PreHirStmt::Assign { rhs: PreHirExpr::Binary { ty, .. }, .. }
                        if *ty == u64_ty()
                ),
                "{:?}",
                out.body[2]
            );
        }
        // Non-vacuity: the spellings must reach both candidate orders.
        assert_eq!(orders.len(), 2, "only one order reached: {orders:?}");
    }

    /// Declared locals come out in the order main produced them; the pass may not
    /// reorder them (declaration order is visible in the printed function).
    #[test]
    fn narrowed_locals_keep_main_declaration_order() {
        let n = 12;
        let mut params = Vec::new();
        let mut locals = Vec::new();
        let mut body = Vec::new();
        for i in 0..n {
            params.push(tbind(&format!("x{i}"), NirBindingOrigin::ParamIndex(i)));
            locals.push(tbind(&format!("t{i}"), NirBindingOrigin::Temp));
            let mask = [0xff, 0xffff, 0xffff_ffff][i % 3];
            body.push(assign(&format!("t{i}"), masked(&format!("x{i}"), mask)));
        }
        let func = PreHirFunction {
            name: "decl_order".to_string(),
            params,
            locals,
            body,
            ..Default::default()
        };
        let (changed, _) = assert_matches_main(&func);
        assert!(changed);
    }

    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self, n: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((self.0 >> 33) as usize) % n
        }
    }

    /// Differential fuzz against main's verbatim implementation over small random
    /// bodies drawn from the shapes the pass narrows: masks, casts, add/sub/bitwise
    /// chains, equality compares, nesting under `if`, and the odd multi-def.
    #[test]
    fn indexed_pass_matches_main_on_random_bodies() {
        const MASKS: [i64; 3] = [0xff, 0xffff, 0xffff_ffff];
        let mut changed_cases = 0usize;
        let cases = 3000usize;
        for case in 0..cases {
            let mut rng = Lcg(0x9e37_79b9_7f4a_7c15 ^ (case as u64).wrapping_mul(0x1000_0000_01b3));
            let nparams = 2 + rng.next(2);
            let nlocals = 3 + rng.next(6);
            let params: Vec<_> = (0..nparams)
                .map(|i| tbind(&format!("p{i}"), NirBindingOrigin::ParamIndex(i)))
                .collect();
            let locals: Vec<_> = (0..nlocals)
                .map(|i| tbind(&format!("v{i}"), NirBindingOrigin::Temp))
                .collect();
            let pick = |rng: &mut Lcg| -> String {
                let k = rng.next(nparams + nlocals);
                if k < nparams {
                    format!("p{k}")
                } else {
                    format!("v{}", k - nparams)
                }
            };
            let nstmts = 2 + rng.next(8);
            let mut body = Vec::new();
            for _ in 0..nstmts {
                let dest = format!("v{}", rng.next(nlocals));
                let a = pick(&mut rng);
                let b = pick(&mut rng);
                let rhs = match rng.next(7) {
                    0 | 1 => masked(&a, MASKS[rng.next(3)]),
                    2 => PreHirExpr::Cast {
                        ty: NirType::Int {
                            bits: [8, 16, 32][rng.next(3)],
                            signed: false,
                        },
                        expr: Box::new(PreHirExpr::Var(a)),
                    },
                    3 => PreHirExpr::Binary {
                        op: [
                            PreHirBinaryOp::Add,
                            PreHirBinaryOp::Sub,
                            PreHirBinaryOp::Xor,
                            PreHirBinaryOp::Or,
                            PreHirBinaryOp::And,
                        ][rng.next(5)],
                        lhs: Box::new(PreHirExpr::Var(a)),
                        rhs: Box::new(PreHirExpr::Var(b)),
                        ty: u64_ty(),
                    },
                    4 => PreHirExpr::Binary {
                        op: [PreHirBinaryOp::Eq, PreHirBinaryOp::Ne, PreHirBinaryOp::Lt]
                            [rng.next(3)],
                        lhs: Box::new(PreHirExpr::Var(a)),
                        rhs: Box::new(PreHirExpr::Const(rng.next(4) as i64, u64_ty())),
                        ty: NirType::Bool,
                    },
                    5 => PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(masked(&a, MASKS[rng.next(3)])),
                        rhs: Box::new(PreHirExpr::Var(b)),
                        ty: u64_ty(),
                    },
                    _ => PreHirExpr::Var(a),
                };
                let stmt = assign(&dest, rhs);
                if rng.next(5) == 0 {
                    body.push(PreHirStmt::If {
                        origin: Default::default(),
                        cond: PreHirExpr::Var(pick(&mut rng)),
                        then_body: vec![stmt].into(),
                        else_body: Vec::new().into(),
                    });
                } else {
                    body.push(stmt);
                }
            }
            body.push(PreHirStmt::Return(
                Some(PreHirExpr::Var(pick(&mut rng))),
                Default::default(),
            ));
            let func = PreHirFunction {
                name: format!("fuzz_{case}"),
                params,
                locals,
                body,
                ..Default::default()
            };
            if assert_matches_main(&func).0 {
                changed_cases += 1;
            }
        }
        // A fuzz that never narrows anything proves nothing.
        assert!(
            changed_cases > cases / 20,
            "only {changed_cases}/{cases} cases exercised a rewrite"
        );
    }
}
