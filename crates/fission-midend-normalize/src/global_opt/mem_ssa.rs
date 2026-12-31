/// Memory SSA construction for HIR functions.
///
/// Builds a lightweight overlay of memory access nodes:
///
/// - `MemDef`: a store to a memory location (lhs is `Deref` or `Index`).
/// - `MemUse`: a load from a memory location (`PreHirExpr::Load`).
/// - `MemPhi`: a virtual merge node at CFG join points (after `if`/`while`).
///
/// ## Alias Key
///
/// Each memory access is labelled with an `AliasKey`:
/// - **Stack slot** (`(stack, offset, size)`): accesses to a known stack
///   variable.  Two stack accesses with non-overlapping `[offset, offset+size)`
///   intervals are *no-alias*; identical intervals are *must-alias*.
/// - **Unknown** (`Unknown`): any access via a non-stack pointer is
///   conservatively treated as may-alias with all other unknowns.
///
/// ## Reaching-def chain
///
/// A simple dominator-based algorithm:
/// - Scan statements linearly; maintain a stack-frame map
///   `alias_key → latest MemDef index`.
/// - Loads use the most recent `MemDef` in the current linear path.
/// - At `if`/`while` branch points, fork the map; at merge points, emit a
///   `MemPhi` for keys whose reaching defs differ on the two paths.
///
/// ## Soundness
///
/// Only stack-slot-based accesses that do **not** escape (i.e., whose
/// address is never taken and passed to a `Call`) participate in
/// dead-store analysis.  All other accesses use `AliasKey::Unknown`,
/// which prevents removal.
///
/// References:
/// - LLVM `MemorySSA.h`: `MemoryDef`/`MemoryUse`/`MemoryPhi` design
/// - RetDec `reaching_definitions.h`: UD/DU chains
/// - LLVM `BasicAliasAnalysis.cpp`: stack-slot no-alias rule
use super::super::memory::{MemoryAccessClass, PartitionKey, partition_key_for_pointer_expr};
use crate::HashMap;
use crate::prelude::*;

/// Identifies a memory location for alias analysis.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AliasKey {
    /// A partitioned alias class rooted in canonical memory partitioning.
    Partition(PartitionKey),
    /// Any non-stack / unknown pointer — conservative may-alias bucket.
    Unknown,
}

impl AliasKey {
    fn is_precise_unstrided(p: &PartitionKey) -> bool {
        p.stride.is_none() && !matches!(p.effect_class, MemoryAccessClass::Unknown)
    }

    /// Return `true` if two keys definitely refer to the same location.
    pub fn is_must_alias(&self, other: &AliasKey) -> bool {
        match (self, other) {
            (AliasKey::Partition(a), AliasKey::Partition(b)) => {
                Self::is_precise_unstrided(a)
                    && Self::is_precise_unstrided(b)
                    && a.base_object == b.base_object
                    && a.offset_interval == b.offset_interval
            }
            _ => false,
        }
    }

    /// Return `true` if two keys definitely do NOT alias.
    pub fn is_no_alias(&self, other: &AliasKey) -> bool {
        match (self, other) {
            (AliasKey::Partition(a), AliasKey::Partition(b))
                if Self::is_precise_unstrided(a)
                    && Self::is_precise_unstrided(b)
                    && a.base_object == b.base_object =>
            {
                // Non-overlapping constant byte intervals on the same base object.
                a.offset_interval.1 <= b.offset_interval.0
                    || b.offset_interval.1 <= a.offset_interval.0
            }
            _ => false,
        }
    }
}

/// Build an address expression representing an indexed element access so
/// partition-based alias analysis preserves constant or strided index offsets.
pub(crate) fn index_access_ptr_expr(
    base: &PreHirExpr,
    index: &PreHirExpr,
    elem_ty: &NirType,
) -> PreHirExpr {
    PreHirExpr::Index {
        base: Box::new(base.clone()),
        index: Box::new(index.clone()),
        elem_ty: elem_ty.clone(),
    }
}

/// Build an address expression representing a struct/field access so
/// partition-based alias analysis preserves byte `offset`.
pub(crate) fn field_access_ptr_expr(
    base: &PreHirExpr,
    field_name: &str,
    offset: u32,
    ty: &NirType,
) -> PreHirExpr {
    PreHirExpr::FieldAccess {
        base: Box::new(base.clone()),
        field_name: field_name.to_string(),
        offset,
        ty: ty.clone(),
    }
}

/// A memory definition (store operation).
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct MemDef {
    pub id: usize,
    pub key: AliasKey,
    /// How many `MemUse` nodes reference this def.
    pub use_count: usize,
    /// True if any address of this slot escapes to a `Call` argument.
    pub may_escape: bool,
    /// True when emitted for a `FieldAccess` / `Index` store rather than a
    /// `Deref` (heritage rewrites only `Deref` stores).
    pub structured: bool,
}

/// A memory use (load or structured memory read operation).
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct MemUse {
    pub id: usize,
    pub key: AliasKey,
    pub reaching_def: Option<usize>,
    /// True when emitted for a `PreHirExpr::Load` (heritage consumes these in order).
    pub from_load: bool,
}

/// A virtual phi node at a CFG join point.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct MemPhi {
    pub id: usize,
    pub key: AliasKey,
    pub inputs: Vec<usize>, // MemDef/MemPhi ids
    pub use_count: usize,
    /// Preorder index of the structured control-flow merge node that emitted this phi.
    pub merge_site_id: usize,
}

/// Complete MemSSA for a function.
pub struct MemSsa {
    pub defs: Vec<MemDef>,
    pub uses: Vec<MemUse>,
    pub phis: Vec<MemPhi>,
}

/// Internal builder state.
struct Builder {
    defs: Vec<MemDef>,
    uses: Vec<MemUse>,
    phis: Vec<MemPhi>,
    /// Map from AliasKey → latest MemDef id at current linear point.
    reaching: HashMap<AliasKey, usize>,
    next_id: usize,
    next_merge_site: usize,
    /// Set of variable names whose address has been observed as a Call arg.
    escaped: crate::HashSet<String>,
    /// Variables that hold a pointer. A write through one reaches its pointee,
    /// not the slot the variable itself lives in, whatever the variable is
    /// named (`local_18` is a spilled parameter, not a stack array).
    pointer_vars: crate::HashSet<String>,
}

impl Builder {
    fn new(pointer_vars: crate::HashSet<String>) -> Self {
        Self {
            defs: Vec::new(),
            uses: Vec::new(),
            phis: Vec::new(),
            reaching: HashMap::default(),
            next_id: 0,
            next_merge_site: 0,
            escaped: crate::HashSet::default(),
            pointer_vars,
        }
    }

    fn alloc_id(&mut self) -> usize {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn alloc_merge_site(&mut self) -> usize {
        let id = self.next_merge_site;
        self.next_merge_site += 1;
        id
    }

    fn add_def(&mut self, key: AliasKey) -> usize {
        self.record_def(key, false)
    }

    fn add_structured_def(&mut self, key: AliasKey) -> usize {
        self.record_def(key, true)
    }

    fn record_def(&mut self, key: AliasKey, structured: bool) -> usize {
        let id = self.alloc_id();
        let may_escape = matches!(key, AliasKey::Unknown);
        self.reaching.insert(key.clone(), id);
        self.defs.push(MemDef {
            id,
            key,
            use_count: 0,
            may_escape,
            structured,
        });
        id
    }

    fn add_use(&mut self, key: AliasKey) {
        self.record_use(key, true);
    }

    fn add_structured_use(&mut self, key: AliasKey) {
        self.record_use(key, false);
    }

    fn record_use(&mut self, key: AliasKey, from_load: bool) {
        let id = self.alloc_id();
        let reaching_def = self.reaching.get(&key).copied();
        let mut matched_defs: Vec<usize> = Vec::new();
        if let Some(def_id) = reaching_def {
            matched_defs.push(def_id);
        }
        for (k, def_id) in &self.reaching {
            if !k.is_no_alias(&key) && !matched_defs.contains(def_id) {
                matched_defs.push(*def_id);
            }
        }
        for def_id in &matched_defs {
            if let Some(def) = self.defs.iter_mut().find(|d| d.id == *def_id) {
                def.use_count += 1;
            } else if let Some(phi) = self.phis.iter_mut().find(|p| p.id == *def_id) {
                phi.use_count += 1;
            }
        }
        self.uses.push(MemUse {
            id,
            key,
            reaching_def,
            from_load,
        });
    }

    fn scan_stmts(&mut self, stmts: &[PreHirStmt]) {
        for stmt in stmts {
            self.scan_stmt(stmt);
        }
    }

    fn scan_stmt(&mut self, stmt: &PreHirStmt) {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                // Scan rhs first for uses.
                self.scan_expr_uses(rhs);
                // Then record the def.
                match lhs {
                    PreHirLValue::Deref { ptr, ty } => {
                        let key = self.alias_key_for_ptr(ptr, nir_byte_size(ty));
                        self.add_def(key);
                    }
                    PreHirLValue::Index {
                        base,
                        index,
                        elem_ty,
                    } => {
                        let key = self.index_alias_key(base, index, elem_ty);
                        self.add_structured_def(key);
                    }
                    PreHirLValue::Var(_) => {} // Not a memory write.
                    PreHirLValue::FieldAccess {
                        base,
                        field_name,
                        offset,
                        ty,
                    } => {
                        let key = self.field_access_alias_key(base, field_name, *offset, ty);
                        self.add_structured_def(key);
                    }
                }
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let site_id = self.alloc_merge_site();
                self.scan_expr_uses(cond);
                // Fork reaching map.
                let saved = self.reaching.clone();
                self.scan_stmts(then_body);
                let then_reaching = std::mem::replace(&mut self.reaching, saved.clone());
                self.scan_stmts(else_body);
                let else_reaching = std::mem::take(&mut self.reaching);
                // Merge: emit MemPhi where defs differ.
                self.merge_reaching(site_id, then_reaching, else_reaching);
            }
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
                let site_id = self.alloc_merge_site();
                self.scan_expr_uses(cond);
                let saved = self.reaching.clone();
                self.scan_stmts(body);
                let body_reaching = std::mem::replace(&mut self.reaching, saved.clone());
                self.merge_reaching(site_id, body_reaching, saved);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                let site_id = self.alloc_merge_site();
                if let Some(s) = init {
                    self.scan_stmt(s);
                }
                if let Some(e) = cond {
                    self.scan_expr_uses(e);
                }
                let saved = self.reaching.clone();
                self.scan_stmts(body);
                if let Some(s) = update {
                    self.scan_stmt(s);
                }
                let body_reaching = std::mem::replace(&mut self.reaching, saved.clone());
                self.merge_reaching(site_id, body_reaching, saved);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                let site_id = self.alloc_merge_site();
                self.scan_expr_uses(expr);
                let saved = self.reaching.clone();
                let mut arm_reachings = Vec::new();
                for case in cases {
                    self.reaching = saved.clone();
                    self.scan_stmts(&case.body);
                    arm_reachings.push(std::mem::replace(&mut self.reaching, saved.clone()));
                }
                self.scan_stmts(default);
                let def_reaching = std::mem::take(&mut self.reaching);
                arm_reachings.push(def_reaching);
                // Merge all arms.
                self.reaching = saved;
                for arm in arm_reachings {
                    let curr = std::mem::take(&mut self.reaching);
                    self.merge_reaching(site_id, curr, arm);
                }
            }
            PreHirStmt::Block(stmts) => self.scan_stmts(stmts),
            PreHirStmt::Return(Some(e), _) => self.scan_expr_uses(e),
            PreHirStmt::Expr(e, _) => self.scan_expr_uses(e),
            _ => {}
        }
    }

    fn scan_expr_uses(&mut self, expr: &PreHirExpr) {
        match expr {
            PreHirExpr::Load { ptr, ty } => {
                // Record use before scanning ptr (so nested loads get their own uses).
                let key = self.alias_key_for_ptr(ptr, nir_byte_size(ty));
                self.add_use(key);
                self.scan_expr_uses(ptr);
            }
            PreHirExpr::AddressOfLocal(name) | PreHirExpr::AddressOfGlobal(name) => {
                // Taking a slot's address is where this function stops being
                // able to see what reads it. Whoever receives the address may
                // read the slot, so every store to it is live from here on --
                // and the address is usually taken precisely to hand it to a
                // callee that does.
                //
                // This became load-bearing when `&local_6` became
                // expressible: before, a taken address survived as arithmetic
                // on a register that no partition key matched, so no store
                // was ever attributed to the slot in the first place. `main`
                // passes `&local_6` to two callees, and its initialisation
                // was eliminated as dead the moment the address started
                // naming the slot.
                self.escaped.insert(name.clone());
            }
            PreHirExpr::Call { args, .. } => {
                for arg in args {
                    self.scan_expr_uses(arg);
                    if let PreHirExpr::PtrOffset { base, .. } = arg
                        && let PreHirExpr::Var(name) = base.as_ref()
                    {
                        self.escaped.insert(name.clone());
                    }
                }
            }
            PreHirExpr::Unary { expr: inner, .. } => self.scan_expr_uses(inner),
            PreHirExpr::Binary { lhs, rhs, .. } => {
                self.scan_expr_uses(lhs);
                self.scan_expr_uses(rhs);
            }
            PreHirExpr::Cast { expr: inner, .. } => self.scan_expr_uses(inner),
            PreHirExpr::PtrOffset { base, .. } => self.scan_expr_uses(base),
            PreHirExpr::Index {
                base,
                index,
                elem_ty,
            } => {
                let key = self.index_alias_key(base, index, elem_ty);
                self.add_structured_use(key);
                self.scan_expr_uses(base);
                self.scan_expr_uses(index);
            }
            PreHirExpr::AggregateCopy { src, size } => {
                let key = self.alias_key_for_ptr(src, *size);
                self.add_structured_use(key);
                self.scan_expr_uses(src);
            }
            PreHirExpr::FieldAccess {
                base,
                field_name,
                offset,
                ty,
            } => {
                let key = self.field_access_alias_key(base, field_name, *offset, ty);
                self.add_structured_use(key);
                self.scan_expr_uses(base);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                self.scan_expr_uses(cond);
                self.scan_expr_uses(then_expr);
                self.scan_expr_uses(else_expr);
            }
            _ => {}
        }
    }

    /// Compute an alias key for a pointer expression.
    fn alias_key_for_ptr(&self, ptr: &PreHirExpr, size: u32) -> AliasKey {
        // An address built on a variable that *holds a pointer* -- `p`,
        // `p + 8`, `(T *)p + i` -- names the pointee, not the stack slot `p`
        // lives in. Partitioning it by `p` would call a write through the
        // pointer a write to a local, and an unread local write is deleted.
        if self.is_based_on_pointer_variable(ptr) {
            return AliasKey::Unknown;
        }
        alias_key_for_pointer_expr(ptr, size)
    }

    fn index_alias_key(
        &self,
        base: &PreHirExpr,
        index: &PreHirExpr,
        elem_ty: &NirType,
    ) -> AliasKey {
        let ptr = index_access_ptr_expr(base, index, elem_ty);
        self.alias_key_for_ptr(&ptr, nir_byte_size(elem_ty))
    }

    fn field_access_alias_key(
        &self,
        base: &PreHirExpr,
        field_name: &str,
        offset: u32,
        ty: &NirType,
    ) -> AliasKey {
        // `p->field` where `p` is a pointer variable reads/writes `*p`'s pointee
        // rather than `p`'s own stack slot.
        let through_pointer = matches!(
            fission_midend_prehir::util::strip_casts(base),
            PreHirExpr::Var(ref name) if self.pointer_vars.contains(name)
        );
        if through_pointer {
            AliasKey::Unknown
        } else {
            let ptr = field_access_ptr_expr(base, field_name, offset, ty);
            self.alias_key_for_ptr(&ptr, nir_byte_size(ty))
        }
    }

    /// Whether the address expression is a pointer variable plus offsets.
    ///
    /// `Index` / `FieldAccess` address forms (see `index_access_ptr_expr`)
    /// are offsets from their `base`, so a pointer variable under them names
    /// the pointee too -- as the `base + index * size` form they replace did.
    fn is_based_on_pointer_variable(&self, expr: &PreHirExpr) -> bool {
        match expr {
            PreHirExpr::Var(name) => self.pointer_vars.contains(name),
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Index { base: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. } => self.is_based_on_pointer_variable(expr),
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add | PreHirBinaryOp::Sub,
                lhs,
                rhs,
                ..
            } => self.is_based_on_pointer_variable(lhs) || self.is_based_on_pointer_variable(rhs),
            _ => false,
        }
    }

    fn merge_reaching(
        &mut self,
        merge_site_id: usize,
        a: HashMap<AliasKey, usize>,
        b: HashMap<AliasKey, usize>,
    ) {
        // Union of all keys.
        let mut all_keys: crate::HashSet<AliasKey> = a.keys().cloned().collect();
        all_keys.extend(b.keys().cloned());
        for key in all_keys {
            let def_a = a.get(&key);
            let def_b = b.get(&key);
            match (def_a, def_b) {
                (Some(&da), Some(&db)) if da == db => {
                    self.reaching.insert(key, da);
                }
                (Some(&da), Some(&db)) => {
                    // Emit a MemPhi.
                    let phi_id = self.alloc_id();
                    self.phis.push(MemPhi {
                        id: phi_id,
                        key: key.clone(),
                        inputs: vec![da, db],
                        use_count: 0,
                        merge_site_id,
                    });
                    self.reaching.insert(key, phi_id);
                }
                (Some(&d), None) | (None, Some(&d)) => {
                    self.reaching.insert(key, d);
                }
                (None, None) => {}
            }
        }
    }

    fn finish(mut self) -> MemSsa {
        // Mark defs whose variable escaped.
        for def in &mut self.defs {
            if let AliasKey::Partition(key) = &def.key {
                let base = key
                    .base_object
                    .strip_prefix("&local ")
                    .or_else(|| key.base_object.strip_prefix("&global "))
                    .or_else(|| key.base_object.strip_prefix('&'))
                    .unwrap_or(&key.base_object);
                def.may_escape = !key.is_heritage_promotable() || self.escaped.contains(base);
            }
        }
        MemSsa {
            defs: self.defs,
            uses: self.uses,
            phis: self.phis,
        }
    }
}

/// Return the byte size of a `NirType`.
pub fn nir_byte_size(ty: &NirType) -> u32 {
    match ty {
        NirType::Bool => 1,
        NirType::Int { bits, .. } => bits.div_ceil(8),
        NirType::Ptr(_) => 8,
        NirType::Aggregate { size, .. } => *size,
        NirType::Vector(shape) => shape.bytes() as u32,
        NirType::Float { bits } => bits.div_ceil(8),
        NirType::Unknown => 8,
    }
}

/// Compute an [`AliasKey`] for a pointer expression and access size (bytes).
///
/// Used by MemSSA construction and by redundant-load elimination. Precision
/// comes from the canonical partition collector; everything else is conservatively
/// collapsed to [`AliasKey::Unknown`].
pub fn alias_key_for_pointer_expr(ptr: &PreHirExpr, size: u32) -> AliasKey {
    let access_ty = NirType::Aggregate {
        size,
        fields: vec![],
    };
    partition_key_for_pointer_expr(ptr, &access_ty)
        .map(AliasKey::Partition)
        .unwrap_or(AliasKey::Unknown)
}

/// Collect names assigned directly via `PreHirLValue::Var` anywhere in `stmts`.
///
/// A local variable that this function assigns holds a runtime value, not the
/// address of its own stack slot. Dereferencing `Var(name)` (even when `name`
/// carries a `local_` prefix and is still typed as `int64`) reaches whatever
/// memory that runtime pointer addresses, never this function's own stack slot.
fn collect_value_assigned_names(
    stmts: &[PreHirStmt],
    aggregates: &crate::HashSet<String>,
    out: &mut crate::HashSet<String>,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } => {
                if !aggregates.contains(name) {
                    out.insert(name.clone());
                }
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => {
                collect_value_assigned_names(body, aggregates, out);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_value_assigned_names(then_body, aggregates, out);
                collect_value_assigned_names(else_body, aggregates, out);
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(i) = init {
                    collect_value_assigned_names(std::slice::from_ref(i.as_ref()), aggregates, out);
                }
                if let Some(u) = update {
                    collect_value_assigned_names(std::slice::from_ref(u.as_ref()), aggregates, out);
                }
                collect_value_assigned_names(body, aggregates, out);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_value_assigned_names(&case.body, aggregates, out);
                }
                collect_value_assigned_names(default, aggregates, out);
            }
            _ => {}
        }
    }
}

/// Build MemSSA for a HIR function.
pub fn build_mem_ssa(func: &PreHirFunction) -> MemSsa {
    let aggregates: crate::HashSet<String> = func
        .locals
        .iter()
        .chain(func.params.iter())
        .filter(|binding| matches!(binding.ty, NirType::Aggregate { .. }))
        .map(|binding| binding.name.clone())
        .collect();
    let mut pointer_vars: crate::HashSet<String> = func
        .locals
        .iter()
        .chain(func.params.iter())
        .filter(|binding| {
            matches!(binding.ty, NirType::Ptr(_))
                || (binding.initializer.is_some() && !aggregates.contains(&binding.name))
        })
        .map(|binding| binding.name.clone())
        .collect();
    collect_value_assigned_names(&func.body, &aggregates, &mut pointer_vars);
    let mut builder = Builder::new(pointer_vars);
    // An address a declaration takes is as reachable as one the body takes. The
    // slot pass moves `&buf + 16` into an alias's initializer, after which no
    // statement names it, yet every access through the alias reaches `buf`.
    // Only the addresses are collected: an initializer is not a program point,
    // so it adds no def or use.
    for binding in func.params.iter().chain(func.locals.iter()) {
        if let Some(initializer) = &binding.initializer {
            super::licm::collect_address_taken_in_expr(initializer, &mut builder.escaped);
        }
    }
    builder.scan_stmts(&func.body);
    builder.finish()
}
