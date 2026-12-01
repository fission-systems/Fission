//! Canonical structural keys and function-local interning for pure HIR expressions.
//!
//! Shared by the CSE, post-assignment representative, GVN join, branch
//! hoisting, and repeated-expression stabilization passes.
//! **Not** used for `Load`/`Call`/`AggregateCopy`/`Select`/`Index`/`FieldAccess`
//! leaves — those return `None` (no structural key across memory or control
//! effects).

use crate::HashMap;
use crate::prelude::*;

pub type PureExprMap = HashMap<PureExprKey, String>;
pub type PureExprKey = String;

/// Compact interned symbol identifier scoped to a single function pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SymId(u32);

/// Compact interned type identifier scoped to a single function pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypeId(u32);

/// Compact interned pure-expression identifier scoped to a single function pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExprId(u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TypeNode {
    Unknown,
    Bool,
    Int { bits: u32, signed: bool },
    Ptr(TypeId),
    Aggregate { size: u32 },
    Float { bits: u32 },
}

const fn unary_op_tag(op: PreHirUnaryOp) -> u8 {
    match op {
        PreHirUnaryOp::Neg => 0,
        PreHirUnaryOp::Not => 1,
        PreHirUnaryOp::BitNot => 2,
    }
}

const fn binary_op_tag(op: PreHirBinaryOp) -> u8 {
    match op {
        PreHirBinaryOp::Add => 0,
        PreHirBinaryOp::Sub => 1,
        PreHirBinaryOp::Mul => 2,
        PreHirBinaryOp::Div => 3,
        PreHirBinaryOp::Mod => 4,
        PreHirBinaryOp::LogicalAnd => 5,
        PreHirBinaryOp::LogicalOr => 6,
        PreHirBinaryOp::And => 7,
        PreHirBinaryOp::Or => 8,
        PreHirBinaryOp::Xor => 9,
        PreHirBinaryOp::Shl => 10,
        PreHirBinaryOp::Shr => 11,
        PreHirBinaryOp::Sar => 12,
        PreHirBinaryOp::Eq => 13,
        PreHirBinaryOp::Ne => 14,
        PreHirBinaryOp::Lt => 15,
        PreHirBinaryOp::Le => 16,
        PreHirBinaryOp::Gt => 17,
        PreHirBinaryOp::Ge => 18,
        PreHirBinaryOp::SLt => 19,
        PreHirBinaryOp::SLe => 20,
        PreHirBinaryOp::SGt => 21,
        PreHirBinaryOp::SGe => 22,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ExprNode {
    Const(i64, TypeId),
    Var(SymId),
    AddressOfGlobal(SymId),
    AddressOfLocal(SymId),
    Cast {
        ty: TypeId,
        expr: ExprId,
    },
    Unary {
        op: u8,
        ty: TypeId,
        expr: ExprId,
    },
    Binary {
        op: u8,
        ty: TypeId,
        lhs: ExprId,
        rhs: ExprId,
    },
    PtrOffset {
        base: ExprId,
        offset: i64,
    },
}

/// Function-local structural interner for pure `PreHirExpr` trees and their
/// operand `Var` dependency sets.
///
/// Lifetime is strictly bounded to one pass invocation (no global cache).
#[derive(Debug, Default)]
pub struct ExprInterner {
    sym_to_id: HashMap<String, SymId>,
    id_to_sym: Vec<String>,
    type_to_id: HashMap<TypeNode, TypeId>,
    id_to_type: Vec<TypeNode>,
    expr_to_id: HashMap<ExprNode, ExprId>,
    id_to_expr: Vec<ExprNode>,
    /// Flat pooled sorted & deduplicated `Var(SymId)` dependencies per `ExprId`.
    var_deps_pool: Vec<SymId>,
    /// `(start, len)` span into `var_deps_pool` for each `ExprId`.
    var_deps_span: Vec<(u32, u32)>,
}

impl ExprInterner {
    /// Intern a variable or symbol name, returning its compact [`SymId`].
    pub fn intern_sym(&mut self, name: &str) -> SymId {
        if let Some(&id) = self.sym_to_id.get(name) {
            return id;
        }
        let id = SymId(u32::try_from(self.id_to_sym.len()).expect("SymId overflow"));
        let owned = name.to_owned();
        self.id_to_sym.push(owned.clone());
        self.sym_to_id.insert(owned, id);
        id
    }

    /// Look up a previously interned symbol without mutating the interner.
    #[inline]
    pub fn lookup_sym(&self, name: &str) -> Option<SymId> {
        self.sym_to_id.get(name).copied()
    }

    /// Resolve an interned [`SymId`] back to its string slice.
    #[inline]
    pub fn sym_name(&self, id: SymId) -> &str {
        &self.id_to_sym[id.0 as usize]
    }

    /// Intern a `NirType`, preserving exact [`type_key`] equivalence.
    pub fn intern_type(&mut self, ty: &NirType) -> TypeId {
        let node = match ty {
            NirType::Unknown => TypeNode::Unknown,
            NirType::Bool => TypeNode::Bool,
            NirType::Int { bits, signed } => TypeNode::Int {
                bits: *bits,
                signed: *signed,
            },
            NirType::Ptr(inner) => {
                let inner_id = self.intern_type(inner);
                TypeNode::Ptr(inner_id)
            }
            NirType::Aggregate { size, .. } => TypeNode::Aggregate { size: *size },
            NirType::Float { bits } => TypeNode::Float { bits: *bits },
        };
        if let Some(&id) = self.type_to_id.get(&node) {
            return id;
        }
        let id = TypeId(u32::try_from(self.id_to_type.len()).expect("TypeId overflow"));
        self.id_to_type.push(node);
        self.type_to_id.insert(node, id);
        id
    }

    /// Read-only lookup of a `NirType` without allocating or mutating the interner.
    pub fn lookup_type(&self, ty: &NirType) -> Option<TypeId> {
        let node = match ty {
            NirType::Unknown => TypeNode::Unknown,
            NirType::Bool => TypeNode::Bool,
            NirType::Int { bits, signed } => TypeNode::Int {
                bits: *bits,
                signed: *signed,
            },
            NirType::Ptr(inner) => TypeNode::Ptr(self.lookup_type(inner)?),
            NirType::Aggregate { size, .. } => TypeNode::Aggregate { size: *size },
            NirType::Float { bits } => TypeNode::Float { bits: *bits },
        };
        self.type_to_id.get(&node).copied()
    }

    /// Structurally intern a pure [`PreHirExpr`] tree.
    ///
    /// Returns `None` if any subexpression is effectful or memory-dependent.
    pub fn intern_expr(&mut self, expr: &PreHirExpr) -> Option<ExprId> {
        match expr {
            PreHirExpr::Const(v, ty) => {
                let tid = self.intern_type(ty);
                Some(self.push_expr_node(ExprNode::Const(*v, tid), DepBuild::Empty))
            }
            PreHirExpr::Var(name) => {
                let sid = self.intern_sym(name);
                Some(self.push_expr_node(ExprNode::Var(sid), DepBuild::Single(sid)))
            }
            PreHirExpr::AddressOfGlobal(name) => {
                let sid = self.intern_sym(name);
                Some(self.push_expr_node(ExprNode::AddressOfGlobal(sid), DepBuild::Empty))
            }
            PreHirExpr::AddressOfLocal(name) => {
                let sid = self.intern_sym(name);
                Some(self.push_expr_node(ExprNode::AddressOfLocal(sid), DepBuild::Empty))
            }
            PreHirExpr::Cast { ty, expr: inner } => {
                let iid = self.intern_expr(inner)?;
                let tid = self.intern_type(ty);
                Some(
                    self.push_expr_node(ExprNode::Cast { ty: tid, expr: iid }, DepBuild::Copy(iid)),
                )
            }
            PreHirExpr::Unary {
                op,
                expr: inner,
                ty,
            } => {
                let iid = self.intern_expr(inner)?;
                let tid = self.intern_type(ty);
                Some(self.push_expr_node(
                    ExprNode::Unary {
                        op: unary_op_tag(*op),
                        ty: tid,
                        expr: iid,
                    },
                    DepBuild::Copy(iid),
                ))
            }
            PreHirExpr::Binary { op, lhs, rhs, ty } => {
                let lid = self.intern_expr(lhs)?;
                let rid = self.intern_expr(rhs)?;
                let tid = self.intern_type(ty);
                let (nl, nr) = if is_commutative(*op) && lid > rid {
                    (rid, lid)
                } else {
                    (lid, rid)
                };
                Some(self.push_expr_node(
                    ExprNode::Binary {
                        op: binary_op_tag(*op),
                        ty: tid,
                        lhs: nl,
                        rhs: nr,
                    },
                    DepBuild::Merge(nl, nr),
                ))
            }
            PreHirExpr::PtrOffset { base, offset } => {
                let bid = self.intern_expr(base)?;
                Some(self.push_expr_node(
                    ExprNode::PtrOffset {
                        base: bid,
                        offset: *offset,
                    },
                    DepBuild::Copy(bid),
                ))
            }
            PreHirExpr::Load { .. }
            | PreHirExpr::Call { .. }
            | PreHirExpr::AggregateCopy { .. }
            | PreHirExpr::Select { .. }
            | PreHirExpr::Index { .. }
            | PreHirExpr::FieldAccess { .. } => None,
        }
    }

    /// Look up an already-interned pure [`PreHirExpr`] without mutating the interner.
    pub fn lookup_expr(&self, expr: &PreHirExpr) -> Option<ExprId> {
        let node = match expr {
            PreHirExpr::Const(v, ty) => ExprNode::Const(*v, self.lookup_type(ty)?),
            PreHirExpr::Var(name) => ExprNode::Var(self.lookup_sym(name)?),
            PreHirExpr::AddressOfGlobal(name) => ExprNode::AddressOfGlobal(self.lookup_sym(name)?),
            PreHirExpr::AddressOfLocal(name) => ExprNode::AddressOfLocal(self.lookup_sym(name)?),
            PreHirExpr::Cast { ty, expr: inner } => ExprNode::Cast {
                ty: self.lookup_type(ty)?,
                expr: self.lookup_expr(inner)?,
            },
            PreHirExpr::Unary {
                op,
                expr: inner,
                ty,
            } => ExprNode::Unary {
                op: unary_op_tag(*op),
                ty: self.lookup_type(ty)?,
                expr: self.lookup_expr(inner)?,
            },
            PreHirExpr::Binary { op, lhs, rhs, ty } => {
                let lid = self.lookup_expr(lhs)?;
                let rid = self.lookup_expr(rhs)?;
                let tid = self.lookup_type(ty)?;
                let (nl, nr) = if is_commutative(*op) && lid > rid {
                    (rid, lid)
                } else {
                    (lid, rid)
                };
                ExprNode::Binary {
                    op: binary_op_tag(*op),
                    ty: tid,
                    lhs: nl,
                    rhs: nr,
                }
            }
            PreHirExpr::PtrOffset { base, offset } => ExprNode::PtrOffset {
                base: self.lookup_expr(base)?,
                offset: *offset,
            },
            PreHirExpr::Load { .. }
            | PreHirExpr::Call { .. }
            | PreHirExpr::AggregateCopy { .. }
            | PreHirExpr::Select { .. }
            | PreHirExpr::Index { .. }
            | PreHirExpr::FieldAccess { .. } => return None,
        };
        self.expr_to_id.get(&node).copied()
    }

    /// Sorted, deduplicated slice of `Var(SymId)` operands referenced by `id`.
    #[inline]
    pub fn var_deps(&self, id: ExprId) -> &[SymId] {
        let (start, len) = self.var_deps_span[id.0 as usize];
        let s = start as usize;
        &self.var_deps_pool[s..s + len as usize]
    }

    fn push_expr_node(&mut self, node: ExprNode, deps: DepBuild) -> ExprId {
        if let Some(&existing) = self.expr_to_id.get(&node) {
            return existing;
        }
        let id = ExprId(u32::try_from(self.id_to_expr.len()).expect("ExprId overflow"));
        self.id_to_expr.push(node);
        self.expr_to_id.insert(node, id);

        let span = match deps {
            DepBuild::Empty => (0, 0),
            DepBuild::Single(sym) => {
                let start =
                    u32::try_from(self.var_deps_pool.len()).expect("var_deps_pool overflow");
                self.var_deps_pool.push(sym);
                (start, 1)
            }
            DepBuild::Copy(child) => self.var_deps_span[child.0 as usize],
            DepBuild::Merge(left, right) => {
                let (ls, ll) = self.var_deps_span[left.0 as usize];
                let (rs, rl) = self.var_deps_span[right.0 as usize];
                if ll == 0 {
                    (rs, rl)
                } else if rl == 0 || left == right {
                    (ls, ll)
                } else {
                    let start =
                        u32::try_from(self.var_deps_pool.len()).expect("var_deps_pool overflow");
                    let ls_end = ls as usize + ll as usize;
                    let rs_end = rs as usize + rl as usize;
                    let mut i = ls as usize;
                    let mut j = rs as usize;
                    while i < ls_end && j < rs_end {
                        let a = self.var_deps_pool[i];
                        let b = self.var_deps_pool[j];
                        match a.cmp(&b) {
                            std::cmp::Ordering::Less => {
                                self.var_deps_pool.push(a);
                                i += 1;
                            }
                            std::cmp::Ordering::Greater => {
                                self.var_deps_pool.push(b);
                                j += 1;
                            }
                            std::cmp::Ordering::Equal => {
                                self.var_deps_pool.push(a);
                                i += 1;
                                j += 1;
                            }
                        }
                    }
                    while i < ls_end {
                        let v = self.var_deps_pool[i];
                        self.var_deps_pool.push(v);
                        i += 1;
                    }
                    while j < rs_end {
                        let v = self.var_deps_pool[j];
                        self.var_deps_pool.push(v);
                        j += 1;
                    }
                    let len = u32::try_from(self.var_deps_pool.len() - start as usize)
                        .expect("var_deps len overflow");
                    (start, len)
                }
            }
        };
        self.var_deps_span.push(span);
        id
    }
}

enum DepBuild {
    Empty,
    Single(SymId),
    Copy(ExprId),
    Merge(ExprId, ExprId),
}

/// Reverse-indexed pure-expression representative map keyed by [`ExprId`].
///
/// Supports $O(\text{dependents})$ invalidation per variable definition instead
/// of scanning every map entry's formatted string.
#[derive(Debug, Default, Clone)]
pub struct PureExprTable {
    entries: HashMap<ExprId, SymId>,
    by_operand_var: HashMap<SymId, Vec<ExprId>>,
    by_rep_var: HashMap<SymId, Vec<ExprId>>,
}

impl PureExprTable {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.by_operand_var.clear();
        self.by_rep_var.clear();
    }

    #[inline]
    pub fn get(&self, id: ExprId) -> Option<SymId> {
        self.entries.get(&id).copied()
    }

    /// Record `id -> rep` and update reverse operand/representative indexes.
    pub fn insert(&mut self, interner: &ExprInterner, id: ExprId, rep: SymId) {
        let prev = self.entries.insert(id, rep);
        if prev.is_none() {
            for &dep in interner.var_deps(id) {
                let list = self.by_operand_var.entry(dep).or_default();
                if list.last().copied() != Some(id) {
                    list.push(id);
                }
            }
        }
        if prev != Some(rep) {
            let reps = self.by_rep_var.entry(rep).or_default();
            if reps.last().copied() != Some(id) {
                reps.push(id);
            }
        }
    }

    /// Drop every cached expression that reads `name` as a `Var` operand.
    pub fn invalidate_operand_var(&mut self, interner: &ExprInterner, name: &str) {
        let Some(sym) = interner.lookup_sym(name) else {
            return;
        };
        if let Some(exprs) = self.by_operand_var.remove(&sym) {
            for id in exprs {
                self.entries.remove(&id);
            }
        }
    }

    /// Drop every mapping currently represented by `name`.
    pub fn invalidate_representative(&mut self, interner: &ExprInterner, name: &str) {
        let Some(sym) = interner.lookup_sym(name) else {
            return;
        };
        if let Some(exprs) = self.by_rep_var.remove(&sym) {
            for id in exprs {
                if self.entries.get(&id).copied() == Some(sym) {
                    self.entries.remove(&id);
                }
            }
        }
    }

    /// Drop entries whose operand reads `name` OR whose representative is `name`.
    pub fn invalidate_var_and_rep(&mut self, interner: &ExprInterner, name: &str) {
        self.invalidate_operand_var(interner, name);
        self.invalidate_representative(interner, name);
    }
}

/// Fast-path pureness check without allocating any string or key.
pub fn is_pure_keyable(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Const(_, _)
        | PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_) => true,
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. } => is_pure_keyable(inner),
        PreHirExpr::Binary { lhs, rhs, .. } => is_pure_keyable(lhs) && is_pure_keyable(rhs),
        PreHirExpr::Load { .. }
        | PreHirExpr::Call { .. }
        | PreHirExpr::AggregateCopy { .. }
        | PreHirExpr::Select { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::FieldAccess { .. } => false,
    }
}

fn nir_type_eq(a: &NirType, b: &NirType) -> bool {
    match (a, b) {
        (NirType::Unknown, NirType::Unknown) | (NirType::Bool, NirType::Bool) => true,
        (
            NirType::Int {
                bits: ab,
                signed: as_,
            },
            NirType::Int {
                bits: bb,
                signed: bs,
            },
        ) => ab == bb && as_ == bs,
        (NirType::Ptr(ai), NirType::Ptr(bi)) => nir_type_eq(ai, bi),
        (NirType::Aggregate { size: asz, .. }, NirType::Aggregate { size: bsz, .. }) => asz == bsz,
        (NirType::Float { bits: ab }, NirType::Float { bits: bb }) => ab == bb,
        _ => false,
    }
}

fn direct_pure_expr_eq(a: &PreHirExpr, b: &PreHirExpr, comm_budget: u8) -> Option<bool> {
    let eq = match (a, b) {
        (PreHirExpr::Const(av, at), PreHirExpr::Const(bv, bt)) => av == bv && nir_type_eq(at, bt),
        (PreHirExpr::Var(an), PreHirExpr::Var(bn))
        | (PreHirExpr::AddressOfGlobal(an), PreHirExpr::AddressOfGlobal(bn))
        | (PreHirExpr::AddressOfLocal(an), PreHirExpr::AddressOfLocal(bn)) => an == bn,
        (PreHirExpr::Cast { ty: at, expr: ae }, PreHirExpr::Cast { ty: bt, expr: be }) => {
            nir_type_eq(at, bt) && direct_pure_expr_eq(ae, be, comm_budget)?
        }
        (
            PreHirExpr::Unary {
                op: aop,
                expr: ae,
                ty: at,
            },
            PreHirExpr::Unary {
                op: bop,
                expr: be,
                ty: bt,
            },
        ) => aop == bop && nir_type_eq(at, bt) && direct_pure_expr_eq(ae, be, comm_budget)?,
        (
            PreHirExpr::PtrOffset {
                base: ab,
                offset: ao,
            },
            PreHirExpr::PtrOffset {
                base: bb,
                offset: bo,
            },
        ) => ao == bo && direct_pure_expr_eq(ab, bb, comm_budget)?,
        (
            PreHirExpr::Binary {
                op: aop,
                lhs: al,
                rhs: ar,
                ty: at,
            },
            PreHirExpr::Binary {
                op: bop,
                lhs: bl,
                rhs: br,
                ty: bt,
            },
        ) => {
            if aop != bop || !nir_type_eq(at, bt) {
                return Some(false);
            }
            if is_commutative(*aop) {
                if comm_budget == 0 {
                    return None;
                }
                let next_budget = comm_budget - 1;
                if direct_pure_expr_eq(al, bl, next_budget)?
                    && direct_pure_expr_eq(ar, br, next_budget)?
                {
                    true
                } else {
                    direct_pure_expr_eq(al, br, next_budget)?
                        && direct_pure_expr_eq(ar, bl, next_budget)?
                }
            } else {
                direct_pure_expr_eq(al, bl, comm_budget)?
                    && direct_pure_expr_eq(ar, br, comm_budget)?
            }
        }
        _ => return Some(false),
    };
    Some(eq)
}

/// Zero-string-allocation structural equality for pure [`PreHirExpr`] trees.
///
/// Matches the exact contract of `matches!((pure_expr_key(a), pure_expr_key(b)), (Some(ka), Some(kb)) if ka == kb)`.
pub fn pure_expr_eq(a: &PreHirExpr, b: &PreHirExpr) -> bool {
    if let Some(equal) = direct_pure_expr_eq(a, b, 4) {
        if !equal {
            return false;
        }
        // `direct_pure_expr_eq` verified every visited subtree is pure.
        return true;
    }
    let mut interner = ExprInterner::default();
    match (interner.intern_expr(a), interner.intern_expr(b)) {
        (Some(ia), Some(ib)) => ia == ib,
        _ => false,
    }
}

/// Canonical string key for a **pure** expression tree (no Load, Call, AggregateCopy, Index).
///
/// Retained for compatibility and differential testing; hot passes prefer
/// [`ExprInterner`] and [`PureExprTable`].
pub fn pure_expr_key(expr: &PreHirExpr) -> Option<PureExprKey> {
    match expr {
        PreHirExpr::Const(v, ty) => Some(format!("K({},{})", v, type_key(ty))),
        PreHirExpr::Var(name) => Some(format!("V({})", name)),
        PreHirExpr::AddressOfGlobal(name) => Some(format!("A({})", name)),
        PreHirExpr::AddressOfLocal(name) => Some(format!("L({})", name)),
        PreHirExpr::Cast { ty, expr: inner } => {
            let ik = pure_expr_key(inner)?;
            Some(format!("C({},{})", type_key(ty), ik))
        }
        PreHirExpr::Unary {
            op,
            expr: inner,
            ty,
        } => {
            let ik = pure_expr_key(inner)?;
            Some(format!("U({:?},{},{})", op, type_key(ty), ik))
        }
        PreHirExpr::Binary { op, lhs, rhs, ty } => {
            let lk = pure_expr_key(lhs)?;
            let rk = pure_expr_key(rhs)?;
            let (lk, rk) = if is_commutative(*op) && lk > rk {
                (rk, lk)
            } else {
                (lk, rk)
            };
            Some(format!("B({:?},{},{},{})", op, type_key(ty), lk, rk))
        }
        PreHirExpr::PtrOffset { base, offset } => {
            let bk = pure_expr_key(base)?;
            Some(format!("P({},{})", offset, bk))
        }
        PreHirExpr::Load { .. }
        | PreHirExpr::Call { .. }
        | PreHirExpr::AggregateCopy { .. }
        | PreHirExpr::Select { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::FieldAccess { .. } => None,
    }
}

pub fn type_key(ty: &NirType) -> String {
    match ty {
        NirType::Unknown => "?".to_string(),
        NirType::Bool => "b".to_string(),
        NirType::Int { bits, signed } => format!("i{}s{}", bits, if *signed { 1 } else { 0 }),
        NirType::Ptr(inner) => format!("p({})", type_key(inner)),
        NirType::Aggregate { size, .. } => format!("a{}", size),
        NirType::Float { bits } => format!("f{}", bits),
    }
}

pub fn is_commutative(op: PreHirBinaryOp) -> bool {
    matches!(
        op,
        PreHirBinaryOp::Add
            | PreHirBinaryOp::Mul
            | PreHirBinaryOp::And
            | PreHirBinaryOp::Or
            | PreHirBinaryOp::Xor
            | PreHirBinaryOp::Eq
            | PreHirBinaryOp::Ne
            | PreHirBinaryOp::LogicalAnd
            | PreHirBinaryOp::LogicalOr
    )
}

/// Remove map entries whose key string embeds `V(name)` for `name`.
pub fn invalidate_pure_map(map: &mut PureExprMap, defined_var: &str) {
    let marker = format!("V({})", defined_var);
    map.retain(|k, _| !k.contains(&marker));
}

#[cfg(test)]
#[path = "expr_key_parity_tests.rs"]
mod parity_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_key_distinguishes_pointer_pointee_types() {
        let ptr_u8 = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        let ptr_u64 = NirType::Ptr(Box::new(NirType::Int {
            bits: 64,
            signed: false,
        }));
        let expr_u8 = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Cast {
                ty: ptr_u8.clone(),
                expr: Box::new(PreHirExpr::Var("x".to_string())),
            }),
            rhs: Box::new(PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            ty: ptr_u8,
        };
        let expr_u64 = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Cast {
                ty: ptr_u64.clone(),
                expr: Box::new(PreHirExpr::Var("x".to_string())),
            }),
            rhs: Box::new(PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            ty: ptr_u64,
        };
        assert_ne!(pure_expr_key(&expr_u8), pure_expr_key(&expr_u64));
        assert!(!pure_expr_eq(&expr_u8, &expr_u64));
        let mut interner = ExprInterner::default();
        assert_ne!(
            interner.intern_expr(&expr_u8),
            interner.intern_expr(&expr_u64)
        );
    }
}
