//! Pointer/scalar role recovery and address-contributor inference.

use super::*;
use crate::analysis::defuse::RootReachability;

#[derive(Default)]
struct BindingUseRole {
    address_use: bool,
    strong_scalar_use: bool,
    address_pointee_type: Option<NirType>,
}

#[derive(Default)]
pub(crate) struct ScalarInductionEvidence {
    bindings: HashSet<String>,
    address_uses: HashSet<String>,
}

impl ScalarInductionEvidence {
    fn preserves_scalar_role(&self, name: &str) -> bool {
        self.bindings.contains(name) && !self.address_uses.contains(name)
    }
}

fn scalar_role_type_for_function(func: &PreHirFunction) -> NirType {
    NirType::Int {
        bits: if func.is_64bit { 64 } else { 32 },
        signed: false,
    }
}

/// Bindings defined by integer negation and then advanced as a scalar loop
/// value can share a machine register with pointer-valued paths. Keep those
/// bindings out of the pointer promotions that are based only on address
/// provenance or pointer-comparison peers. Simple copies preserve the role.
pub(crate) fn scalar_induction_evidence(func: &PreHirFunction) -> ScalarInductionEvidence {
    fn negated_integer(expr: &PreHirExpr) -> bool {
        match expr {
            PreHirExpr::Cast { expr, .. } => negated_integer(expr),
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Neg,
                ty: NirType::Int { .. },
                ..
            } => true,
            _ => false,
        }
    }

    fn copied_variable(expr: &PreHirExpr) -> Option<&str> {
        match expr {
            PreHirExpr::Var(name) => Some(name),
            PreHirExpr::Cast { expr, .. } => copied_variable(expr),
            _ => None,
        }
    }

    fn negative_step_update(name: &str, expr: &PreHirExpr) -> bool {
        match expr {
            PreHirExpr::PtrOffset { base, offset } => {
                matches!(base.as_ref(), PreHirExpr::Var(base_name) if base_name == name)
                    && *offset < 0
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Sub,
                lhs,
                rhs,
                ..
            } => {
                matches!(lhs.as_ref(), PreHirExpr::Var(lhs_name) if lhs_name == name)
                    && matches!(rhs.as_ref(), PreHirExpr::Const(value, NirType::Int { .. }) if *value > 0)
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs,
                rhs,
                ..
            } => {
                matches!(lhs.as_ref(), PreHirExpr::Var(lhs_name) if lhs_name == name)
                    && matches!(rhs.as_ref(), PreHirExpr::Const(value, NirType::Int { .. }) if *value < 0)
            }
            _ => false,
        }
    }

    fn collect(
        stmts: &[PreHirStmt],
        negated: &mut HashSet<String>,
        stepped: &mut HashSet<String>,
        copies: &mut Vec<(String, String)>,
    ) {
        for stmt in stmts {
            match stmt {
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    rhs,
                    ..
                } => {
                    if negated_integer(rhs) {
                        negated.insert(name.clone());
                    }
                    if negative_step_update(name, rhs) {
                        stepped.insert(name.clone());
                    }
                    if let Some(source) = copied_variable(rhs) {
                        copies.push((name.clone(), source.to_owned()));
                    }
                }
                PreHirStmt::Block(body)
                | PreHirStmt::While { body, .. }
                | PreHirStmt::DoWhile { body, .. } => collect(body, negated, stepped, copies),
                PreHirStmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    collect(then_body, negated, stepped, copies);
                    collect(else_body, negated, stepped, copies);
                }
                PreHirStmt::For {
                    init, update, body, ..
                } => {
                    if let Some(init) = init {
                        collect(
                            std::slice::from_ref(init.as_ref()),
                            negated,
                            stepped,
                            copies,
                        );
                    }
                    if let Some(update) = update {
                        collect(
                            std::slice::from_ref(update.as_ref()),
                            negated,
                            stepped,
                            copies,
                        );
                    }
                    collect(body, negated, stepped, copies);
                }
                PreHirStmt::Switch { cases, default, .. } => {
                    for case in cases {
                        collect(&case.body, negated, stepped, copies);
                    }
                    collect(default, negated, stepped, copies);
                }
                _ => {}
            }
        }
    }

    let mut negated = HashSet::default();
    let mut stepped = HashSet::default();
    let mut copies = Vec::new();
    collect(&func.body, &mut negated, &mut stepped, &mut copies);
    let mut candidates: HashSet<String> = negated.intersection(&stepped).cloned().collect();
    // Copies only spread the role from a candidate, and a binding outside the
    // candidates keeps no scalar role whatever its uses are: with none, the
    // address uses below are never asked about.
    if candidates.is_empty() {
        return ScalarInductionEvidence::default();
    }
    let mut copied_targets: HashMap<&str, Vec<&str>> = HashMap::default();
    for (target, source) in &copies {
        copied_targets
            .entry(source.as_str())
            .or_default()
            .push(target.as_str());
    }
    let mut pending: Vec<String> = candidates.iter().cloned().collect();
    let mut next = 0;
    while next < pending.len() {
        let source = pending[next].clone();
        next += 1;
        if let Some(targets) = copied_targets.get(source.as_str()) {
            for target in targets {
                if candidates.insert((*target).to_owned()) {
                    pending.push((*target).to_owned());
                }
            }
        }
    }
    let mut roles = HashMap::default();
    collect_binding_use_roles_stmts(&func.body, &mut roles);
    let address_uses = roles
        .into_iter()
        .filter_map(|(name, role)| role.address_use.then_some(name))
        .collect();
    ScalarInductionEvidence {
        bindings: candidates,
        address_uses,
    }
}

/// The scalar-role override of pointer locals and then the address-role
/// override of the others, over one collection of the body's use roles:
/// both set binding types only, so the roles the second would collect from
/// the body are the ones the first read.
pub(super) fn apply_use_role_overrides_for_locals(
    func: &mut PreHirFunction,
    scalar_induction: &ScalarInductionEvidence,
) -> bool {
    let mut roles: HashMap<String, BindingUseRole> = HashMap::default();
    collect_binding_use_roles_stmts(&func.body, &mut roles);
    let scalar = apply_scalar_role_override_for_pointer_locals(func, &roles, scalar_induction);
    let address = apply_address_role_pointer_override_for_locals(func, &roles);
    scalar | address
}

fn apply_scalar_role_override_for_pointer_locals(
    func: &mut PreHirFunction,
    roles: &HashMap<String, BindingUseRole>,
    scalar_induction: &ScalarInductionEvidence,
) -> bool {
    let scalar_ty = scalar_role_type_for_function(func);
    let mut changed = false;

    for binding in &mut func.locals {
        if binding.surface_type_name.is_some() || !matches!(binding.ty, NirType::Ptr(_)) {
            continue;
        }
        let Some(role) = roles.get(&binding.name) else {
            continue;
        };
        if (role.strong_scalar_use || scalar_induction.preserves_scalar_role(&binding.name))
            && !role.address_use
        {
            binding.ty = scalar_ty.clone();
            changed = true;
        }
    }

    changed
}

fn default_address_pointee_type() -> NirType {
    NirType::Int {
        bits: 8,
        signed: false,
    }
}

fn binding_can_hold_pointer(binding: &PreHirBinding, pointer_bits: u32) -> bool {
    if binding.surface_type_name.is_some() {
        return false;
    }
    let is_stack_slot = matches!(binding.origin, Some(NirBindingOrigin::StackOffset(_)));
    match binding.ty {
        NirType::Unknown | NirType::Ptr(_) => true,
        NirType::Int { bits, .. } => !is_stack_slot || bits == pointer_bits,
        _ => false,
    }
}

fn apply_address_role_pointer_override_for_locals(
    func: &mut PreHirFunction,
    roles: &HashMap<String, BindingUseRole>,
) -> bool {
    let pointer_bits = if func.is_64bit { 64 } else { 32 };
    let mut changed = false;

    for binding in &mut func.locals {
        if !binding_can_hold_pointer(binding, pointer_bits) || matches!(binding.ty, NirType::Ptr(_))
        {
            continue;
        }
        let Some(role) = roles.get(&binding.name) else {
            continue;
        };
        if role.address_use {
            let pointee = role
                .address_pointee_type
                .clone()
                .filter(|ty| *ty != NirType::Unknown)
                .unwrap_or_else(default_address_pointee_type);
            binding.ty = NirType::Ptr(Box::new(pointee));
            changed = true;
        }
    }

    changed
}

pub(crate) fn transitive_address_pointer_locals(func: &PreHirFunction) -> HashMap<String, NirType> {
    let dependencies = DefinitionDependencyMap::build(&func.body);
    transitive_address_pointer_locals_with_dependencies(func, &dependencies)
}

/// Same as [`transitive_address_pointer_locals`], but takes an
/// already-built [`DefinitionDependencyMap`] instead of rebuilding one from
/// `func.body` -- the dependency graph reflects the HIR's *shape*, not
/// current binding types, so it stays valid across a caller's repeated
/// type-refinement rounds and only needs to be built once per body.
pub(crate) fn transitive_address_pointer_locals_with_dependencies(
    func: &PreHirFunction,
    dependencies: &DefinitionDependencyMap,
) -> HashMap<String, NirType> {
    let scalar_induction = scalar_induction_evidence(func);
    transitive_address_pointer_locals_with_evidence(func, dependencies, &scalar_induction)
}

pub(crate) fn transitive_address_pointer_locals_with_evidence(
    func: &PreHirFunction,
    dependencies: &DefinitionDependencyMap,
    scalar_induction: &ScalarInductionEvidence,
) -> HashMap<String, NirType> {
    let pointer_roots = pointer_param_roots(func);
    if pointer_roots.is_empty() {
        return HashMap::default();
    }
    transitive_address_pointer_locals_among(
        func,
        &dependencies.address_contributors(&func.body, &pointer_roots),
        scalar_induction,
    )
}

/// The parameters typed as pointers: the roots address provenance is traced
/// to.
fn pointer_param_roots(func: &PreHirFunction) -> HashSet<String> {
    func.params
        .iter()
        .filter(|binding| matches!(binding.ty, NirType::Ptr(_)))
        .map(|binding| binding.name.clone())
        .collect()
}

/// The locals that take a pointer type from `contributors`, the address
/// contributors of the function's pointer parameters.
pub(crate) fn transitive_address_pointer_locals_among(
    func: &PreHirFunction,
    contributors: &HashMap<String, NirType>,
    scalar_induction: &ScalarInductionEvidence,
) -> HashMap<String, NirType> {
    let local_names: HashSet<&str> = func
        .locals
        .iter()
        .map(|binding| binding.name.as_str())
        .collect();
    contributors
        .iter()
        .filter(|(name, _)| {
            local_names.contains(name.as_str()) && !scalar_induction.preserves_scalar_role(name)
        })
        .map(|(name, pointee)| (name.clone(), NirType::Ptr(Box::new(pointee.clone()))))
        .collect()
}

/// The address contributors of a function's pointer parameters, kept between
/// the questions of a caller that rewrites binding types and no statement.
///
/// They are a function of the body and of which parameters are pointers, so
/// one holder serves one body: whoever rewrites a statement starts another.
#[derive(Clone, Default)]
pub(crate) struct PointerParamAddressContributors {
    pointer_roots: Option<HashSet<String>>,
    contributors: HashMap<String, NirType>,
}

impl PointerParamAddressContributors {
    /// The address contributors of the parameters `func` types as pointers
    /// now. The body is walked only when they are not the parameters last
    /// asked about.
    pub(crate) fn of(
        &mut self,
        func: &PreHirFunction,
        dependencies: &DefinitionDependencyMap,
    ) -> &HashMap<String, NirType> {
        let pointer_roots = pointer_param_roots(func);
        if self.pointer_roots.as_ref() != Some(&pointer_roots) {
            self.contributors = if pointer_roots.is_empty() {
                HashMap::default()
            } else {
                #[cfg(test)]
                CONTRIBUTOR_WALKS.set(CONTRIBUTOR_WALKS.get() + 1);
                dependencies.address_contributors(&func.body, &pointer_roots)
            };
            self.pointer_roots = Some(pointer_roots);
        }
        &self.contributors
    }
}

#[cfg(test)]
thread_local! {
    /// How many bodies this thread walked for a
    /// [`PointerParamAddressContributors`].
    pub(crate) static CONTRIBUTOR_WALKS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

pub(super) fn apply_transitive_address_pointer_override_for_locals(
    func: &mut PreHirFunction,
    dependencies: &DefinitionDependencyMap,
    scalar_induction: &ScalarInductionEvidence,
) -> bool {
    let contributors =
        transitive_address_pointer_locals_with_evidence(func, dependencies, scalar_induction);
    if contributors.is_empty() {
        return false;
    }
    let pointer_bits = if func.is_64bit { 64 } else { 32 };
    let mut changed = false;
    for binding in &mut func.locals {
        if !binding_can_hold_pointer(binding, pointer_bits) {
            continue;
        }
        if let Some(pointer_ty) = contributors.get(&binding.name)
            && binding.ty != *pointer_ty
        {
            binding.ty = pointer_ty.clone();
            changed = true;
        }
    }
    changed
}

/// When a local is equality-compared with a pointer-typed value, promote that
/// local to the same pointer type.
///
/// A register can be reused for a computed end pointer and later compared with
/// a cursor. Comparing with a known pointer is strong evidence that the peer is
/// also a pointer of the same machine-word width.
pub(super) fn apply_pointer_compare_peer_override_for_locals(
    func: &mut PreHirFunction,
    scalar_induction: &ScalarInductionEvidence,
) -> bool {
    let promote = pointer_compare_peer_promotions_with_evidence(func, scalar_induction);
    if promote.is_empty() {
        return false;
    }
    let pointer_bits = if func.is_64bit { 64 } else { 32 };
    let mut changed = false;
    for binding in &mut func.locals {
        if !binding_can_hold_pointer(binding, pointer_bits) || matches!(binding.ty, NirType::Ptr(_))
        {
            continue;
        }
        if let Some(ptr_ty) = promote.get(&binding.name) {
            binding.ty = ptr_ty.clone();
            changed = true;
        }
    }
    changed
}

pub(crate) fn pointer_compare_peer_promotions(func: &PreHirFunction) -> HashMap<String, NirType> {
    let scalar_induction = scalar_induction_evidence(func);
    pointer_compare_peer_promotions_with_evidence(func, &scalar_induction)
}

pub(crate) fn pointer_compare_peer_promotions_with_evidence(
    func: &PreHirFunction,
    scalar_induction: &ScalarInductionEvidence,
) -> HashMap<String, NirType> {
    let types = collect_known_binding_types(func);
    let mut promote: HashMap<String, NirType> = HashMap::default();
    collect_pointer_compare_peer_promotions(&func.body, &types, &mut promote);
    promote.retain(|name, _| !scalar_induction.preserves_scalar_role(name));
    promote
}

fn collect_pointer_compare_peer_promotions(
    stmts: &[PreHirStmt],
    types: &HashMap<String, NirType>,
    out: &mut HashMap<String, NirType>,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Block(body) | PreHirStmt::While { body, .. } => {
                collect_pointer_compare_peer_promotions(body, types, out);
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                collect_pointer_compare_peer_promotions(body, types, out);
                collect_pointer_compare_peer_promotions_expr(cond, types, out);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_pointer_compare_peer_promotions_expr(cond, types, out);
                collect_pointer_compare_peer_promotions(then_body, types, out);
                collect_pointer_compare_peer_promotions(else_body, types, out);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    collect_pointer_compare_peer_promotions(std::slice::from_ref(init), types, out);
                }
                if let Some(cond) = cond {
                    collect_pointer_compare_peer_promotions_expr(cond, types, out);
                }
                if let Some(update) = update {
                    collect_pointer_compare_peer_promotions(
                        std::slice::from_ref(update),
                        types,
                        out,
                    );
                }
                collect_pointer_compare_peer_promotions(body, types, out);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                collect_pointer_compare_peer_promotions_expr(expr, types, out);
                for case in cases {
                    collect_pointer_compare_peer_promotions(&case.body, types, out);
                }
                collect_pointer_compare_peer_promotions(default, types, out);
            }
            PreHirStmt::Assign { rhs, .. } => {
                collect_pointer_compare_peer_promotions_expr(rhs, types, out);
            }
            PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
                collect_pointer_compare_peer_promotions_expr(expr, types, out);
            }
            _ => {}
        }
    }
}

fn collect_pointer_compare_peer_promotions_expr(
    expr: &PreHirExpr,
    types: &HashMap<String, NirType>,
    out: &mut HashMap<String, NirType>,
) {
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq | PreHirBinaryOp::Ne,
            lhs,
            rhs,
            ..
        } => {
            let lhs_ptr = pointer_type_of_expr(lhs, types);
            let rhs_ptr = pointer_type_of_expr(rhs, types);
            if let (Some(ptr_ty), PreHirExpr::Var(name)) = (lhs_ptr.as_ref(), rhs.as_ref()) {
                out.entry(name.clone()).or_insert_with(|| ptr_ty.clone());
            }
            if let (Some(ptr_ty), PreHirExpr::Var(name)) = (rhs_ptr.as_ref(), lhs.as_ref()) {
                out.entry(name.clone()).or_insert_with(|| ptr_ty.clone());
            }
            collect_pointer_compare_peer_promotions_expr(lhs, types, out);
            collect_pointer_compare_peer_promotions_expr(rhs, types, out);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_pointer_compare_peer_promotions_expr(lhs, types, out);
            collect_pointer_compare_peer_promotions_expr(rhs, types, out);
        }
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            collect_pointer_compare_peer_promotions_expr(expr, types, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_pointer_compare_peer_promotions_expr(cond, types, out);
            collect_pointer_compare_peer_promotions_expr(then_expr, types, out);
            collect_pointer_compare_peer_promotions_expr(else_expr, types, out);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_pointer_compare_peer_promotions_expr(arg, types, out);
            }
        }
        PreHirExpr::Load { ptr, .. }
        | PreHirExpr::PtrOffset { base: ptr, .. }
        | PreHirExpr::FieldAccess { base: ptr, .. }
        | PreHirExpr::AggregateCopy { src: ptr, .. } => {
            collect_pointer_compare_peer_promotions_expr(ptr, types, out);
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_pointer_compare_peer_promotions_expr(base, types, out);
            collect_pointer_compare_peer_promotions_expr(index, types, out);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
}

fn zero_initializer_aliases(func: &PreHirFunction) -> HashSet<String> {
    use crate::analysis::defuse::{DefUseMap, collect_address_taken_locals};

    // Only a local declared with a literal zero can be an alias, so without
    // one there is nothing for the definitions and escapes below to filter.
    if !func
        .locals
        .iter()
        .any(|binding| matches!(binding.initializer, Some(PreHirExpr::Const(0, _))))
    {
        return HashSet::default();
    }
    let definitions = DefUseMap::build(&func.body);
    let mut address_taken = collect_address_taken_locals(&func.body);
    let initializers = func
        .locals
        .iter()
        .chain(func.params.iter())
        .filter_map(|binding| binding.initializer.clone())
        .map(|expr| PreHirStmt::Expr(expr, Default::default()))
        .collect::<Vec<_>>();
    address_taken.extend(collect_address_taken_locals(&initializers));

    // A declaration initializer is an entry value, not a reaching-definition
    // fact for every use. Restrict this function-wide rewrite to immutable,
    // unexposed locals; SCCP owns use-specific constant propagation. Runtime
    // parameters do not acquire a constant value from initializer metadata.
    func.locals
        .iter()
        .filter(|binding| {
            !definitions.def_count.contains_key(&binding.name)
                && !address_taken.contains(&binding.name)
        })
        .filter_map(|binding| match binding.initializer.as_ref() {
            Some(PreHirExpr::Const(0, _)) => Some(binding.name.clone()),
            _ => None,
        })
        .collect()
}

pub(super) fn rewrite_scalar_zero_alias_assignments(func: &mut PreHirFunction) -> bool {
    let zero_aliases = zero_initializer_aliases(func);
    if zero_aliases.is_empty() {
        return false;
    }
    let binding_types = collect_known_binding_types(func);
    rewrite_scalar_zero_alias_stmts(&mut func.body, &binding_types, &zero_aliases)
}

fn rewrite_scalar_zero_alias_stmts(
    stmts: &mut [PreHirStmt],
    binding_types: &HashMap<String, NirType>,
    zero_aliases: &HashSet<String>,
) -> bool {
    let mut changed = false;
    for stmt in stmts {
        changed |= rewrite_scalar_zero_alias_stmt(stmt, binding_types, zero_aliases);
    }
    changed
}

fn rewrite_scalar_zero_alias_stmt(
    stmt: &mut PreHirStmt,
    binding_types: &HashMap<String, NirType>,
    zero_aliases: &HashSet<String>,
) -> bool {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(lhs),
            rhs,
            ..
        } => {
            let PreHirExpr::Var(src) = rhs else {
                return false;
            };
            let Some(lhs_ty) = binding_types.get(lhs.as_str()) else {
                return false;
            };
            if !matches!(lhs_ty, NirType::Int { .. }) || !zero_aliases.contains(src.as_str()) {
                return false;
            }
            *rhs = PreHirExpr::Const(0, lhs_ty.clone());
            true
        }
        PreHirStmt::Block(stmts) | PreHirStmt::While { body: stmts, .. } => {
            rewrite_scalar_zero_alias_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(stmts),
                binding_types,
                zero_aliases,
            )
        }
        PreHirStmt::DoWhile { body, .. } => rewrite_scalar_zero_alias_stmts(
            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
            binding_types,
            zero_aliases,
        ),
        PreHirStmt::For {
            init, update, body, ..
        } => {
            let mut changed = false;
            if let Some(init) = init {
                changed |= rewrite_scalar_zero_alias_stmt(init, binding_types, zero_aliases);
            }
            if let Some(update) = update {
                changed |= rewrite_scalar_zero_alias_stmt(update, binding_types, zero_aliases);
            }
            changed
                | rewrite_scalar_zero_alias_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    binding_types,
                    zero_aliases,
                )
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            rewrite_scalar_zero_alias_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                binding_types,
                zero_aliases,
            ) | rewrite_scalar_zero_alias_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                binding_types,
                zero_aliases,
            )
        }
        PreHirStmt::Switch { cases, default, .. } => {
            let mut changed = false;
            for case in cases {
                changed |= rewrite_scalar_zero_alias_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    binding_types,
                    zero_aliases,
                );
            }
            changed
                | rewrite_scalar_zero_alias_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    binding_types,
                    zero_aliases,
                )
        }
        _ => false,
    }
}

fn param_name_set(func: &PreHirFunction) -> HashSet<String> {
    func.params
        .iter()
        .filter(|param| param.surface_type_name.is_none())
        .map(|param| param.name.clone())
        .collect()
}

struct ParamPointerRoleContext<'a> {
    defs: &'a HashMap<String, DefEntry>,
    binding_types: &'a HashMap<String, NirType>,
    params: &'a HashSet<String>,
    address_params: &'a HashSet<String>,
    strong_scalar_params: &'a HashSet<String>,
}

#[derive(Default)]
struct StrongScalarParamRoots {
    all: HashSet<String>,
    shifts: HashSet<String>,
}

fn extend_first_def_param_roots(
    names: impl IntoIterator<Item = String>,
    defs: &HashMap<String, DefEntry>,
    params: &HashSet<String>,
    out: &mut HashSet<String>,
) {
    for name in names {
        collect_first_def_param_roots(&name, defs, params, &mut HashSet::default(), out);
    }
}

fn collect_strong_scalar_param_roots_stmts(
    stmts: &[PreHirStmt],
    dependencies: &HashMap<String, DefEntry>,
    binding_types: &HashMap<String, NirType>,
    params: &HashSet<String>,
    out: &mut StrongScalarParamRoots,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { rhs, .. }
            | PreHirStmt::Expr(rhs, _)
            | PreHirStmt::Return(Some(rhs), _) => {
                collect_strong_scalar_param_roots_expr(
                    rhs,
                    dependencies,
                    binding_types,
                    params,
                    out,
                );
            }
            PreHirStmt::Block(body) | PreHirStmt::While { body, .. } => {
                collect_strong_scalar_param_roots_stmts(
                    body,
                    dependencies,
                    binding_types,
                    params,
                    out,
                );
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                collect_strong_scalar_param_roots_stmts(
                    body,
                    dependencies,
                    binding_types,
                    params,
                    out,
                );
                collect_strong_scalar_param_roots_expr(
                    cond,
                    dependencies,
                    binding_types,
                    params,
                    out,
                );
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_strong_scalar_param_roots_expr(
                    cond,
                    dependencies,
                    binding_types,
                    params,
                    out,
                );
                collect_strong_scalar_param_roots_stmts(
                    then_body,
                    dependencies,
                    binding_types,
                    params,
                    out,
                );
                collect_strong_scalar_param_roots_stmts(
                    else_body,
                    dependencies,
                    binding_types,
                    params,
                    out,
                );
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    collect_strong_scalar_param_roots_stmts(
                        std::slice::from_ref(init),
                        dependencies,
                        binding_types,
                        params,
                        out,
                    );
                }
                if let Some(cond) = cond {
                    collect_strong_scalar_param_roots_expr(
                        cond,
                        dependencies,
                        binding_types,
                        params,
                        out,
                    );
                }
                if let Some(update) = update {
                    collect_strong_scalar_param_roots_stmts(
                        std::slice::from_ref(update),
                        dependencies,
                        binding_types,
                        params,
                        out,
                    );
                }
                collect_strong_scalar_param_roots_stmts(
                    body,
                    dependencies,
                    binding_types,
                    params,
                    out,
                );
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                collect_strong_scalar_param_roots_expr(
                    expr,
                    dependencies,
                    binding_types,
                    params,
                    out,
                );
                for case in cases {
                    collect_strong_scalar_param_roots_stmts(
                        &case.body,
                        dependencies,
                        binding_types,
                        params,
                        out,
                    );
                }
                collect_strong_scalar_param_roots_stmts(
                    default,
                    dependencies,
                    binding_types,
                    params,
                    out,
                );
            }
            PreHirStmt::VaStart { va_list, .. } => {
                collect_strong_scalar_param_roots_expr(
                    va_list,
                    dependencies,
                    binding_types,
                    params,
                    out,
                );
            }
            PreHirStmt::Return(None, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

/// Variables whose *value* feeds a shift/divide operand.
///
/// A variable that only forms the address of a `Load`/field/index operand is
/// dereferenced, not shifted: `((T *)p)->f / 64` shifts the loaded field and
/// says nothing about `p` being a scalar. Descending into those address
/// positions would let a scalar-role root override direct dereference
/// evidence and shrink the pointee recovered from observed field offsets.
fn collect_scalar_operand_vars(expr: &PreHirExpr, out: &mut HashSet<String>) {
    match expr {
        PreHirExpr::Load { .. }
        | PreHirExpr::FieldAccess { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::AggregateCopy { .. } => {}
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            collect_scalar_operand_vars(expr, out)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_scalar_operand_vars(lhs, out);
            collect_scalar_operand_vars(rhs, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_scalar_operand_vars(cond, out);
            collect_scalar_operand_vars(then_expr, out);
            collect_scalar_operand_vars(else_expr, out);
        }
        other => collect_expr_vars(other, out),
    }
}

fn is_pointer_difference(expr: &PreHirExpr, binding_types: &HashMap<String, NirType>) -> bool {
    let mut cur = expr;
    while let PreHirExpr::Cast {
        ty: NirType::Int { .. },
        expr: inner,
    } = cur
    {
        cur = inner.as_ref();
    }
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Sub,
        lhs,
        rhs,
        ..
    } = cur
    else {
        return false;
    };
    pointer_type_of_expr(lhs, binding_types).is_some()
        && pointer_type_of_expr(rhs, binding_types).is_some()
}

fn collect_strong_scalar_param_roots_expr(
    expr: &PreHirExpr,
    dependencies: &HashMap<String, DefEntry>,
    binding_types: &HashMap<String, NirType>,
    params: &HashSet<String>,
    out: &mut StrongScalarParamRoots,
) {
    match expr {
        PreHirExpr::Binary { op, lhs, rhs, .. } => {
            // Include `Div` to stay invariant under `div_mod`'s `Shr -> Div`
            // power-of-two rewrite; exclude `Mod` (just like `And`, which
            // `div_mod` rewrites to `Mod`), because alignment checks like
            // `ptr % 16` or reused carrier loads like `(acc + reused) % 256`
            // must not demote pointer parameters.
            if matches!(
                op,
                PreHirBinaryOp::Shl
                    | PreHirBinaryOp::Shr
                    | PreHirBinaryOp::Sar
                    | PreHirBinaryOp::Div
            ) {
                let mut names = HashSet::default();
                if !expr_has_first_def_pointer_type(lhs, dependencies)
                    && !is_pointer_difference(lhs, binding_types)
                {
                    collect_scalar_operand_vars(lhs, &mut names);
                }
                if !expr_has_first_def_pointer_type(rhs, dependencies) {
                    collect_scalar_operand_vars(rhs, &mut names);
                }
                let mut roots = HashSet::default();
                extend_first_def_param_roots(names, dependencies, params, &mut roots);
                out.all.extend(roots.iter().cloned());
                out.shifts.extend(roots);
            }
            if matches!(
                op,
                PreHirBinaryOp::Lt
                    | PreHirBinaryOp::Le
                    | PreHirBinaryOp::Gt
                    | PreHirBinaryOp::Ge
                    | PreHirBinaryOp::SLt
                    | PreHirBinaryOp::SLe
                    | PreHirBinaryOp::SGt
                    | PreHirBinaryOp::SGe
            ) {
                if expr_looks_integer_offset(lhs, binding_types)
                    && !expr_has_first_def_pointer_type(rhs, dependencies)
                {
                    let mut names = HashSet::default();
                    collect_expr_vars(rhs, &mut names);
                    extend_first_def_param_roots(names, dependencies, params, &mut out.all);
                }
                if expr_looks_integer_offset(rhs, binding_types)
                    && !expr_has_first_def_pointer_type(lhs, dependencies)
                {
                    let mut names = HashSet::default();
                    collect_expr_vars(lhs, &mut names);
                    extend_first_def_param_roots(names, dependencies, params, &mut out.all);
                }
            }
            collect_strong_scalar_param_roots_expr(lhs, dependencies, binding_types, params, out);
            collect_strong_scalar_param_roots_expr(rhs, dependencies, binding_types, params, out);
        }
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => {
            collect_strong_scalar_param_roots_expr(expr, dependencies, binding_types, params, out);
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_strong_scalar_param_roots_expr(base, dependencies, binding_types, params, out);
            collect_strong_scalar_param_roots_expr(index, dependencies, binding_types, params, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_strong_scalar_param_roots_expr(cond, dependencies, binding_types, params, out);
            collect_strong_scalar_param_roots_expr(
                then_expr,
                dependencies,
                binding_types,
                params,
                out,
            );
            collect_strong_scalar_param_roots_expr(
                else_expr,
                dependencies,
                binding_types,
                params,
                out,
            );
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_strong_scalar_param_roots_expr(
                    arg,
                    dependencies,
                    binding_types,
                    params,
                    out,
                );
            }
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
}

/// Collect parameters that appear as the integer-offset side of a pointer add.
///
/// The pointer-base side must have independent address-use evidence. This keeps
/// the classification fail-closed when both operands are merely pointer-sized.
fn collect_param_pointer_offset_params_stmts(
    stmts: &[PreHirStmt],
    context: &ParamPointerRoleContext<'_>,
    out: &mut HashSet<String>,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { rhs, .. }
            | PreHirStmt::Expr(rhs, _)
            | PreHirStmt::Return(Some(rhs), _) => {
                collect_param_pointer_offset_params_expr(rhs, context, out);
            }
            PreHirStmt::Block(body) | PreHirStmt::While { body, .. } => {
                collect_param_pointer_offset_params_stmts(body, context, out);
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                collect_param_pointer_offset_params_stmts(body, context, out);
                collect_param_pointer_offset_params_expr(cond, context, out);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_param_pointer_offset_params_expr(cond, context, out);
                collect_param_pointer_offset_params_stmts(then_body, context, out);
                collect_param_pointer_offset_params_stmts(else_body, context, out);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    collect_param_pointer_offset_params_stmts(
                        std::slice::from_ref(init),
                        context,
                        out,
                    );
                }
                if let Some(cond) = cond {
                    collect_param_pointer_offset_params_expr(cond, context, out);
                }
                if let Some(update) = update {
                    collect_param_pointer_offset_params_stmts(
                        std::slice::from_ref(update),
                        context,
                        out,
                    );
                }
                collect_param_pointer_offset_params_stmts(body, context, out);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                collect_param_pointer_offset_params_expr(expr, context, out);
                for case in cases {
                    collect_param_pointer_offset_params_stmts(&case.body, context, out);
                }
                collect_param_pointer_offset_params_stmts(default, context, out);
            }
            _ => {}
        }
    }
}

fn record_offset_param_from_expr(
    expr: &PreHirExpr,
    context: &ParamPointerRoleContext<'_>,
    out: &mut HashSet<String>,
) {
    if expr_has_first_def_pointer_type(expr, context.defs) {
        return;
    }
    let mut cur = expr;
    while let PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } = cur {
        cur = expr.as_ref();
    }
    let mut names = HashSet::default();
    collect_expr_vars(cur, &mut names);
    for name in names {
        let mut roots = HashSet::default();
        collect_first_def_param_roots(
            &name,
            context.defs,
            context.params,
            &mut HashSet::default(),
            &mut roots,
        );
        for param in roots {
            if !context.address_params.contains(&param)
                || context.strong_scalar_params.contains(&param)
            {
                out.insert(param);
            }
        }
    }
}

fn expr_is_pointer_base(expr: &PreHirExpr, context: &ParamPointerRoleContext<'_>) -> bool {
    let mut cur = expr;
    while let PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } = cur {
        cur = expr.as_ref();
    }
    let PreHirExpr::Var(name) = cur else {
        return false;
    };
    if !context.params.contains(name.as_str())
        && matches!(
            context.binding_types.get(name.as_str()),
            Some(NirType::Ptr(_))
        )
    {
        return true;
    }
    resolve_alias_to_param(name, context.defs, context.params, &mut HashSet::default())
        .is_some_and(|param| context.address_params.contains(&param))
}

fn collect_param_pointer_offset_params_expr(
    expr: &PreHirExpr,
    context: &ParamPointerRoleContext<'_>,
    out: &mut HashSet<String>,
) {
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs,
            rhs,
            ..
        } => {
            if expr_is_pointer_base(lhs, context) {
                record_offset_param_from_expr(rhs, context, out);
            }
            if expr_is_pointer_base(rhs, context) {
                record_offset_param_from_expr(lhs, context, out);
            }
            collect_param_pointer_offset_params_expr(lhs, context, out);
            collect_param_pointer_offset_params_expr(rhs, context, out);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_param_pointer_offset_params_expr(lhs, context, out);
            collect_param_pointer_offset_params_expr(rhs, context, out);
        }
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            collect_param_pointer_offset_params_expr(expr, context, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_param_pointer_offset_params_expr(cond, context, out);
            collect_param_pointer_offset_params_expr(then_expr, context, out);
            collect_param_pointer_offset_params_expr(else_expr, context, out);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_param_pointer_offset_params_expr(arg, context, out);
            }
        }
        PreHirExpr::Load { ptr, .. }
        | PreHirExpr::PtrOffset { base: ptr, .. }
        | PreHirExpr::FieldAccess { base: ptr, .. }
        | PreHirExpr::AggregateCopy { src: ptr, .. } => {
            collect_param_pointer_offset_params_expr(ptr, context, out);
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_param_pointer_offset_params_expr(base, context, out);
            collect_param_pointer_offset_params_expr(index, context, out);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
}

fn resolve_alias_to_param(
    name: &str,
    defs: &HashMap<String, DefEntry>,
    params: &HashSet<String>,
    visited: &mut HashSet<String>,
) -> Option<String> {
    if !visited.insert(name.to_string()) {
        return None;
    }
    if params.contains(name) {
        return Some(name.to_string());
    }
    match defs.get(name) {
        Some(DefEntry::Alias(src)) => resolve_alias_to_param(src, defs, params, visited),
        Some(DefEntry::TypedAlias { source, .. }) => {
            resolve_alias_to_param(source, defs, params, visited)
        }
        _ => None,
    }
}

fn expr_has_first_def_pointer_type(expr: &PreHirExpr, defs: &HashMap<String, DefEntry>) -> bool {
    fn binding_has_pointer_type(
        name: &str,
        defs: &HashMap<String, DefEntry>,
        visited: &mut HashSet<String>,
    ) -> bool {
        if !visited.insert(name.to_string()) {
            return false;
        }
        match defs.get(name) {
            Some(DefEntry::Known(NirType::Ptr(_)))
            | Some(DefEntry::TypedAlias {
                ty: NirType::Ptr(_),
                ..
            })
            | Some(DefEntry::Derived {
                ty: NirType::Ptr(_),
                ..
            }) => true,
            Some(DefEntry::Alias(source)) | Some(DefEntry::TypedAlias { source, .. }) => {
                binding_has_pointer_type(source, defs, visited)
            }
            _ => false,
        }
    }

    match expr {
        PreHirExpr::Var(name) => binding_has_pointer_type(name, defs, &mut HashSet::default()),
        PreHirExpr::Cast {
            ty: NirType::Ptr(_),
            ..
        } => true,
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            expr_has_first_def_pointer_type(expr, defs)
        }
        _ => false,
    }
}

fn collect_first_def_param_roots(
    name: &str,
    defs: &HashMap<String, DefEntry>,
    params: &HashSet<String>,
    visited: &mut HashSet<String>,
    out: &mut HashSet<String>,
) {
    if !visited.insert(name.to_string()) {
        return;
    }
    if params.contains(name) {
        out.insert(name.to_string());
        return;
    }
    match defs.get(name) {
        Some(DefEntry::Alias(source)) | Some(DefEntry::TypedAlias { source, .. }) => {
            collect_first_def_param_roots(source, defs, params, visited, out);
        }
        Some(DefEntry::Derived { sources, .. }) => {
            for source in sources {
                collect_first_def_param_roots(source, defs, params, visited, out);
            }
        }
        Some(DefEntry::Known(_)) | None => {}
    }
}

fn pointer_type_of_expr(
    expr: &PreHirExpr,
    binding_types: &HashMap<String, NirType>,
) -> Option<NirType> {
    match expr {
        PreHirExpr::Var(name) => binding_types.get(name).and_then(|ty| match ty {
            NirType::Ptr(_) => Some(ty.clone()),
            _ => None,
        }),
        PreHirExpr::AddressOfGlobal(_) => Some(NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }))),
        PreHirExpr::AddressOfLocal(name) => Some(NirType::Ptr(Box::new(
            binding_types.get(name).cloned().unwrap_or(NirType::Unknown),
        ))),
        PreHirExpr::Cast {
            ty: NirType::Ptr(_),
            ..
        } => Some(expr_type(expr)),
        PreHirExpr::PtrOffset { base, .. } => pointer_type_of_expr(base, binding_types),
        PreHirExpr::Load { ptr: base, ty } => {
            if matches!(ty, NirType::Ptr(_)) {
                Some(ty.clone())
            } else if let Some(NirType::Ptr(inner)) = pointer_type_of_expr(base, binding_types) {
                if matches!(*inner, NirType::Ptr(_)) {
                    Some(*inner)
                } else {
                    None
                }
            } else {
                None
            }
        }
        PreHirExpr::Index { base, elem_ty, .. } => {
            if matches!(elem_ty, NirType::Ptr(_)) {
                Some(elem_ty.clone())
            } else if let Some(NirType::Ptr(inner)) = pointer_type_of_expr(base, binding_types) {
                if matches!(*inner, NirType::Ptr(_)) {
                    Some(*inner)
                } else {
                    None
                }
            } else {
                None
            }
        }
        PreHirExpr::FieldAccess { ty, .. } => {
            if matches!(ty, NirType::Ptr(_)) {
                Some(ty.clone())
            } else {
                None
            }
        }
        PreHirExpr::Select {
            then_expr,
            else_expr,
            ty,
            ..
        } => {
            if matches!(ty, NirType::Ptr(_)) {
                Some(ty.clone())
            } else {
                pointer_type_of_expr(then_expr, binding_types)
                    .or_else(|| pointer_type_of_expr(else_expr, binding_types))
            }
        }
        _ => None,
    }
}

struct ParamPointerCandidateContext<'a> {
    defs: &'a HashMap<String, DefEntry>,
    dependencies: &'a DefinitionDependencyMap,
    binding_types: &'a HashMap<String, NirType>,
    params: &'a HashSet<String>,
    pointer_bits: u32,
    /// Address-provenance closure over `params`, built the first time a query
    /// needs it and shared by every later one in the walk (`params` is fixed
    /// for the whole walk; the closure used to be rebuilt per dereference).
    address_reachability: std::cell::OnceCell<RootReachability<'a>>,
}

fn param_pointer_candidates_from_expr(
    expr: &PreHirExpr,
    context: &ParamPointerCandidateContext<'_>,
    out: &mut HashMap<String, NirType>,
) {
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs,
            rhs,
            ..
        } => {
            // Pointer plus integer yields a pointer. Do not promote the peer
            // operand merely because the other side has pointer evidence;
            // recurse so nested address uses still contribute.
            //
            // Previously both sides were typed as the pointer when either side
            // was pointer-typed, which forced `len: uchar *` and broke callers
            // that pass an integer length.
            param_pointer_candidates_from_expr(lhs, context, out);
            param_pointer_candidates_from_expr(rhs, context, out);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            param_pointer_candidates_from_expr(lhs, context, out);
            param_pointer_candidates_from_expr(rhs, context, out);
        }
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            param_pointer_candidates_from_expr(expr, context, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            param_pointer_candidates_from_expr(cond, context, out);
            param_pointer_candidates_from_expr(then_expr, context, out);
            param_pointer_candidates_from_expr(else_expr, context, out);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                param_pointer_candidates_from_expr(arg, context, out);
            }
        }
        PreHirExpr::Load { ptr, ty } => {
            // Param used as a load address is a pointer to the loaded type.
            record_param_pointer_from_address_expr(ptr, ty, context, out);
            param_pointer_candidates_from_expr(ptr, context, out);
        }
        PreHirExpr::PtrOffset { base: ptr, .. }
        | PreHirExpr::FieldAccess { base: ptr, .. }
        | PreHirExpr::AggregateCopy { src: ptr, .. } => {
            param_pointer_candidates_from_expr(ptr, context, out);
        }
        PreHirExpr::Index { base, index, .. } => {
            param_pointer_candidates_from_expr(base, context, out);
            param_pointer_candidates_from_expr(index, context, out);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
}

fn record_param_pointer_from_address_expr(
    addr: &PreHirExpr,
    pointee: &NirType,
    context: &ParamPointerCandidateContext<'_>,
    out: &mut HashMap<String, NirType>,
) {
    match addr {
        PreHirExpr::Var(name) => {
            let mut roots = HashSet::default();
            collect_first_def_param_roots(
                name,
                context.defs,
                context.params,
                &mut HashSet::default(),
                &mut roots,
            );
            if roots.is_empty() {
                let fallback = context
                    .address_reachability
                    .get_or_init(|| context.dependencies.address_reachability(context.params))
                    .roots_reaching(name);
                if fallback.len() == 1 {
                    roots.extend(fallback);
                }
            }
            for param in roots {
                out.entry(param)
                    .or_insert_with(|| NirType::Ptr(Box::new(pointee.clone())));
            }
        }
        // Load *(base + index): the integer-offset side stays scalar; the other
        // side (often a stack param buffer) is the pointer base.
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs,
            rhs,
            ..
        } => {
            let lhs_ptr = pointer_type_of_expr(lhs, context.binding_types).is_some();
            let rhs_ptr = pointer_type_of_expr(rhs, context.binding_types).is_some();
            let lhs_int = expr_looks_integer_offset(lhs, context.binding_types);
            let rhs_int = expr_looks_integer_offset(rhs, context.binding_types);
            if rhs_int && !lhs_ptr {
                let mut offset_vars = HashSet::default();
                collect_expr_vars(rhs, &mut offset_vars);
                let mut base_out = HashMap::default();
                record_param_pointer_from_address_expr(lhs, pointee, context, &mut base_out);
                for (param, ty) in base_out {
                    if !offset_vars.contains(&param) {
                        out.entry(param).or_insert(ty);
                    }
                }
            }
            if lhs_int && !rhs_ptr {
                let mut offset_vars = HashSet::default();
                collect_expr_vars(lhs, &mut offset_vars);
                let mut base_out = HashMap::default();
                record_param_pointer_from_address_expr(rhs, pointee, context, &mut base_out);
                for (param, ty) in base_out {
                    if !offset_vars.contains(&param) {
                        out.entry(param).or_insert(ty);
                    }
                }
            }
            // Neither side known: prefer Var that aliases a param when the other
            // is a non-param local (common: buf + i).
            if !lhs_int && !rhs_int {
                if matches!(rhs.as_ref(), PreHirExpr::Var(n) if !context.params.contains(n.as_str()))
                {
                    record_param_pointer_from_address_expr(lhs, pointee, context, out);
                }
                if matches!(lhs.as_ref(), PreHirExpr::Var(n) if !context.params.contains(n.as_str()))
                {
                    record_param_pointer_from_address_expr(rhs, pointee, context, out);
                }
            }
        }
        PreHirExpr::Cast { ty, expr } => {
            if matches!(ty, NirType::Bool | NirType::Float { .. })
                || matches!(ty, NirType::Int { bits, .. } if *bits < context.pointer_bits)
                || extends_narrower_than_pointer(expr, context)
            {
                return;
            }
            record_param_pointer_from_address_expr(expr, pointee, context, out);
        }
        _ => {}
    }
}

/// `expr` is an integer narrower than a pointer, so a cast that widens it to
/// pointer width is an extended index (`movsxd`), never an address: `(long)(int)p`
/// and `(long)p` with `p` an `int` are the same value. Without this, dropping a
/// redundant inner `(int)` would turn the `int` into an address root.
fn extends_narrower_than_pointer(
    expr: &PreHirExpr,
    context: &ParamPointerCandidateContext<'_>,
) -> bool {
    let ty = match expr {
        PreHirExpr::Var(name) => context.binding_types.get(name.as_str()).cloned(),
        other => Some(expr_type(other)),
    };
    matches!(ty, Some(NirType::Int { bits, .. }) if bits < context.pointer_bits)
}

fn expr_looks_integer_offset(expr: &PreHirExpr, binding_types: &HashMap<String, NirType>) -> bool {
    match expr {
        PreHirExpr::Const(_, _) => true,
        PreHirExpr::Var(name) => matches!(
            binding_types.get(name.as_str()),
            Some(NirType::Int { .. } | NirType::Bool)
        ),
        PreHirExpr::Cast {
            ty: NirType::Int { .. },
            ..
        } => true,
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            expr_looks_integer_offset(expr, binding_types)
        }
        PreHirExpr::Binary {
            op:
                PreHirBinaryOp::Add | PreHirBinaryOp::Sub | PreHirBinaryOp::Mul | PreHirBinaryOp::Shl,
            lhs,
            rhs,
            ..
        } => {
            expr_looks_integer_offset(lhs, binding_types)
                || expr_looks_integer_offset(rhs, binding_types)
        }
        _ => false,
    }
}

fn param_pointer_candidates_from_lvalue(
    lhs: &PreHirLValue,
    context: &ParamPointerCandidateContext<'_>,
    out: &mut HashMap<String, NirType>,
) {
    match lhs {
        PreHirLValue::Var(_) => {}
        PreHirLValue::Deref { ptr, ty } => {
            record_param_pointer_from_address_expr(ptr, ty, context, out);
            param_pointer_candidates_from_expr(ptr, context, out);
        }
        PreHirLValue::FieldAccess { base: ptr, .. } => {
            param_pointer_candidates_from_expr(ptr, context, out);
        }
        PreHirLValue::Index { base, index, .. } => {
            param_pointer_candidates_from_expr(base, context, out);
            param_pointer_candidates_from_expr(index, context, out);
        }
    }
}

fn collect_param_pointer_candidates_stmts(
    stmts: &[PreHirStmt],
    context: &ParamPointerCandidateContext<'_>,
    out: &mut HashMap<String, NirType>,
) {
    for stmt in stmts {
        collect_param_pointer_candidates_stmt(stmt, context, out);
    }
}

fn collect_param_pointer_candidates_stmt(
    stmt: &PreHirStmt,
    context: &ParamPointerCandidateContext<'_>,
    out: &mut HashMap<String, NirType>,
) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            param_pointer_candidates_from_lvalue(lhs, context, out);
            param_pointer_candidates_from_expr(rhs, context, out);
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            param_pointer_candidates_from_expr(expr, context, out);
        }
        PreHirStmt::VaStart { va_list, .. } => {
            param_pointer_candidates_from_expr(va_list, context, out);
        }
        PreHirStmt::Block(stmts) | PreHirStmt::While { body: stmts, .. } => {
            collect_param_pointer_candidates_stmts(stmts, context, out);
        }
        PreHirStmt::DoWhile { body, cond, .. } => {
            collect_param_pointer_candidates_stmts(body, context, out);
            param_pointer_candidates_from_expr(cond, context, out);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                collect_param_pointer_candidates_stmt(init, context, out);
            }
            if let Some(cond) = cond {
                param_pointer_candidates_from_expr(cond, context, out);
            }
            if let Some(update) = update {
                collect_param_pointer_candidates_stmt(update, context, out);
            }
            collect_param_pointer_candidates_stmts(body, context, out);
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            param_pointer_candidates_from_expr(cond, context, out);
            collect_param_pointer_candidates_stmts(then_body, context, out);
            collect_param_pointer_candidates_stmts(else_body, context, out);
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            param_pointer_candidates_from_expr(expr, context, out);
            for case in cases {
                collect_param_pointer_candidates_stmts(&case.body, context, out);
            }
            collect_param_pointer_candidates_stmts(default, context, out);
        }
        PreHirStmt::Return(None, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

/// Whether the definition facts a step is handed (`scan_def_types`, the
/// [`DefinitionDependencyMap`]) were collected from the body as it is now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BodyFacts {
    /// No statement they read has been rewritten since they were collected.
    Current,
    /// A step in between rewrote an assignment, or the caller cannot tell.
    MayBeStale,
}

/// What one walk of the body says about the parameters: the pointer type each
/// address parameter is dereferenced at, and the parameters that stay scalar.
struct ParamPointerRoles {
    candidates: HashMap<String, NirType>,
    address_params: HashSet<String>,
    scalar_params: HashSet<String>,
}

/// The parameter roles of `func.body` under the given definition facts and
/// binding types. It reads nothing else, so two calls that agree on those
/// return the same roles.
fn param_pointer_roles(
    func: &PreHirFunction,
    params: &HashSet<String>,
    defs: &HashMap<String, DefEntry>,
    dependencies: &DefinitionDependencyMap,
    binding_types: &HashMap<String, NirType>,
) -> ParamPointerRoles {
    let pointer_bits = if func.is_64bit { 64 } else { 32 };
    let mut candidates = HashMap::default();
    let candidate_context = ParamPointerCandidateContext {
        defs,
        dependencies,
        binding_types,
        params,
        pointer_bits,
        address_reachability: Default::default(),
    };
    collect_param_pointer_candidates_stmts(&func.body, &candidate_context, &mut candidates);
    let address_params: HashSet<String> = candidates.keys().cloned().collect();
    let mut strong_scalar_roots = StrongScalarParamRoots::default();
    collect_strong_scalar_param_roots_stmts(
        &func.body,
        defs,
        binding_types,
        params,
        &mut strong_scalar_roots,
    );
    let strong_scalar_params = strong_scalar_roots.all;
    let shift_scalar_params = strong_scalar_roots.shifts;
    let role_context = ParamPointerRoleContext {
        defs,
        binding_types,
        params,
        address_params: &address_params,
        strong_scalar_params: &strong_scalar_params,
    };
    // Parameters used as the integer side of pointer arithmetic stay scalar
    // even when weaker propagation would otherwise classify them as pointers.
    let mut offset_params = HashSet::default();
    collect_param_pointer_offset_params_stmts(&func.body, &role_context, &mut offset_params);
    let mut scalar_params = strong_scalar_params;
    scalar_params.extend(offset_params);
    for address_param in &address_params {
        if !shift_scalar_params.contains(address_param) {
            scalar_params.remove(address_param);
        }
    }
    ParamPointerRoles {
        candidates,
        address_params,
        scalar_params,
    }
}

/// The definition facts of `func.body` as it is now.
fn definition_facts(func: &PreHirFunction) -> (HashMap<String, DefEntry>, DefinitionDependencyMap) {
    let mut defs: HashMap<String, DefEntry> = HashMap::default();
    scan_def_types(&func.body, &mut defs);
    (defs, DefinitionDependencyMap::build(&func.body))
}

/// The parameter roles of `func` as it is now: fresh definition facts, the
/// binding types of this moment. `None` without a parameter to classify.
fn current_param_pointer_roles(func: &PreHirFunction) -> Option<ParamPointerRoles> {
    let params = param_name_set(func);
    if params.is_empty() {
        return None;
    }
    let binding_types = collect_known_binding_types(func);
    let (defs, dependencies) = definition_facts(func);
    Some(param_pointer_roles(
        func,
        &params,
        &defs,
        &dependencies,
        &binding_types,
    ))
}

/// Type the parameters the body dereferences as pointers, then demote the
/// ones it uses as integer offsets.
///
/// `defs` and `dependencies` are the caller's; `facts` says whether they
/// still describe `func.body`. The demotion classifies the parameters of the
/// function as it is after the promotion, from fresh facts. When the caller's
/// facts are current and the promotion changed no type, that is the
/// classification the promotion has just made, and it is used again instead
/// of being collected a second time.
pub(super) fn apply_address_contributor_param_pointer_types(
    func: &mut PreHirFunction,
    defs: &HashMap<String, DefEntry>,
    dependencies: &DefinitionDependencyMap,
    facts: BodyFacts,
) -> bool {
    debug_assert!(
        facts != BodyFacts::Current || {
            let (fresh_defs, fresh_dependencies) = definition_facts(func);
            *defs == fresh_defs && *dependencies == fresh_dependencies
        },
        "definition facts called current are not those of the body"
    );
    let Some((roles, promoted)) = promote_address_params(func, defs, dependencies) else {
        return false;
    };
    let demoted = if facts == BodyFacts::Current && !promoted {
        debug_assert!(
            current_param_pointer_roles(func)
                .is_some_and(|current| current.scalar_params == roles.scalar_params),
            "the roles used again are not the ones the function has now"
        );
        demote_scalar_params(func, &roles.scalar_params)
    } else {
        demote_pointer_offset_params(func)
    };
    promoted | demoted
}

/// Give each parameter the body dereferences the pointer type it is
/// dereferenced at, unless its role is scalar. Returns the roles collected
/// from `func` under the given facts and whether a parameter changed type;
/// `None` without a parameter to classify.
fn promote_address_params(
    func: &mut PreHirFunction,
    defs: &HashMap<String, DefEntry>,
    dependencies: &DefinitionDependencyMap,
) -> Option<(ParamPointerRoles, bool)> {
    let params = param_name_set(func);
    if params.is_empty() {
        return None;
    }
    let pointer_bits = if func.is_64bit { 64 } else { 32 };
    let binding_types = collect_known_binding_types(func);
    let roles = param_pointer_roles(func, &params, defs, dependencies, &binding_types);
    static DIAG_ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *DIAG_ENABLED.get_or_init(|| std::env::var_os("FISSION_PREVIEW_DIAG").is_some()) {
        let mut address_params: Vec<_> = roles.address_params.iter().cloned().collect();
        let mut scalar_params: Vec<_> = roles.scalar_params.iter().cloned().collect();
        address_params.sort_unstable();
        scalar_params.sort_unstable();
        eprintln!(
            "[DIAG] param_pointer_roles fn={} address={address_params:?} scalar={scalar_params:?}",
            func.name
        );
    }
    let mut promoted = false;
    for param in &mut func.params {
        if roles.scalar_params.contains(&param.name) {
            continue;
        }
        let Some(ptr_ty) = roles.candidates.get(&param.name) else {
            continue;
        };
        if binding_can_hold_pointer(param, pointer_bits) && !matches!(param.ty, NirType::Ptr(_)) {
            param.ty = ptr_ty.clone();
            promoted = true;
        }
    }
    Some((roles, promoted))
}

#[cfg(test)]
thread_local! {
    /// How many demotions on this thread classified the parameters afresh.
    static FRESH_DEMOTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Demote formal params that are used as integer offsets in pointer adds.
///
/// Runs as a late cleanup so later type passes cannot leave an offset parameter
/// pointer-typed after register reuse.
fn demote_pointer_offset_params(func: &mut PreHirFunction) -> bool {
    #[cfg(test)]
    FRESH_DEMOTIONS.set(FRESH_DEMOTIONS.get() + 1);
    let Some(roles) = current_param_pointer_roles(func) else {
        return false;
    };
    demote_scalar_params(func, &roles.scalar_params)
}

/// Give every pointer-typed parameter in `scalar_params` the machine-word
/// integer type, unless the surface names its type.
fn demote_scalar_params(func: &mut PreHirFunction, scalar_params: &HashSet<String>) -> bool {
    if scalar_params.is_empty() {
        return false;
    }
    let scalar_bits = if func.is_64bit { 64 } else { 32 };
    let mut changed = false;
    for param in &mut func.params {
        if !scalar_params.contains(&param.name) {
            continue;
        }
        if param.surface_type_name.is_none() && matches!(param.ty, NirType::Ptr(_)) {
            param.ty = NirType::Int {
                bits: scalar_bits,
                signed: false,
            };
            changed = true;
        }
    }
    changed
}

fn collect_word_load_pointer_names(expr: &PreHirExpr, out: &mut HashMap<String, u32>) {
    match expr {
        PreHirExpr::Load {
            ptr,
            ty: NirType::Int {
                bits,
                signed: false,
            },
        } if *bits > 8 => {
            let mut names = HashSet::default();
            collect_expr_vars(ptr, &mut names);
            for name in names {
                out.entry(name).or_insert(*bits);
            }
        }
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            collect_word_load_pointer_names(expr, out);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_word_load_pointer_names(lhs, out);
            collect_word_load_pointer_names(rhs, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_word_load_pointer_names(cond, out);
            collect_word_load_pointer_names(then_expr, out);
            collect_word_load_pointer_names(else_expr, out);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_word_load_pointer_names(arg, out);
            }
        }
        PreHirExpr::Load { ptr, .. }
        | PreHirExpr::PtrOffset { base: ptr, .. }
        | PreHirExpr::FieldAccess { base: ptr, .. }
        | PreHirExpr::AggregateCopy { src: ptr, .. } => {
            collect_word_load_pointer_names(ptr, out);
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_word_load_pointer_names(base, out);
            collect_word_load_pointer_names(index, out);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
}

fn collect_signed_neutral_load_contexts_stmts(
    stmts: &[PreHirStmt],
    candidates: &mut HashMap<String, u32>,
    blockers: &mut HashSet<String>,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { rhs, .. }
            | PreHirStmt::Expr(rhs, _)
            | PreHirStmt::Return(Some(rhs), _) => {
                collect_signed_neutral_load_contexts_expr(rhs, candidates, blockers);
            }
            PreHirStmt::Block(body) | PreHirStmt::While { body, .. } => {
                collect_signed_neutral_load_contexts_stmts(body, candidates, blockers);
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                collect_signed_neutral_load_contexts_stmts(body, candidates, blockers);
                collect_signed_neutral_load_contexts_expr(cond, candidates, blockers);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_signed_neutral_load_contexts_expr(cond, candidates, blockers);
                collect_signed_neutral_load_contexts_stmts(then_body, candidates, blockers);
                collect_signed_neutral_load_contexts_stmts(else_body, candidates, blockers);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    collect_signed_neutral_load_contexts_stmts(
                        std::slice::from_ref(init),
                        candidates,
                        blockers,
                    );
                }
                if let Some(cond) = cond {
                    collect_signed_neutral_load_contexts_expr(cond, candidates, blockers);
                }
                if let Some(update) = update {
                    collect_signed_neutral_load_contexts_stmts(
                        std::slice::from_ref(update),
                        candidates,
                        blockers,
                    );
                }
                collect_signed_neutral_load_contexts_stmts(body, candidates, blockers);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                collect_signed_neutral_load_contexts_expr(expr, candidates, blockers);
                for case in cases {
                    collect_signed_neutral_load_contexts_stmts(&case.body, candidates, blockers);
                }
                collect_signed_neutral_load_contexts_stmts(default, candidates, blockers);
            }
            PreHirStmt::VaStart { va_list, .. } => {
                collect_signed_neutral_load_contexts_expr(va_list, candidates, blockers);
            }
            PreHirStmt::Return(None, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

fn collect_signed_neutral_load_contexts_expr(
    expr: &PreHirExpr,
    candidates: &mut HashMap<String, u32>,
    blockers: &mut HashSet<String>,
) {
    match expr {
        PreHirExpr::Binary { op, lhs, rhs, ty } => {
            if matches!(
                (op, ty),
                (
                    PreHirBinaryOp::Add | PreHirBinaryOp::Sub | PreHirBinaryOp::Mul,
                    NirType::Int { signed: true, .. }
                )
            ) {
                collect_word_load_pointer_names(lhs, candidates);
                collect_word_load_pointer_names(rhs, candidates);
            }
            if matches!(
                op,
                PreHirBinaryOp::Div
                    | PreHirBinaryOp::Mod
                    | PreHirBinaryOp::And
                    | PreHirBinaryOp::Or
                    | PreHirBinaryOp::Xor
                    | PreHirBinaryOp::Shr
                    | PreHirBinaryOp::Lt
                    | PreHirBinaryOp::Le
                    | PreHirBinaryOp::Gt
                    | PreHirBinaryOp::Ge
            ) {
                let mut unsigned_loads = HashMap::default();
                collect_word_load_pointer_names(lhs, &mut unsigned_loads);
                collect_word_load_pointer_names(rhs, &mut unsigned_loads);
                blockers.extend(unsigned_loads.into_keys());
            }
            collect_signed_neutral_load_contexts_expr(lhs, candidates, blockers);
            collect_signed_neutral_load_contexts_expr(rhs, candidates, blockers);
        }
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            collect_signed_neutral_load_contexts_expr(expr, candidates, blockers);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_signed_neutral_load_contexts_expr(cond, candidates, blockers);
            collect_signed_neutral_load_contexts_expr(then_expr, candidates, blockers);
            collect_signed_neutral_load_contexts_expr(else_expr, candidates, blockers);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_signed_neutral_load_contexts_expr(arg, candidates, blockers);
            }
        }
        PreHirExpr::Load { ptr, .. }
        | PreHirExpr::PtrOffset { base: ptr, .. }
        | PreHirExpr::FieldAccess { base: ptr, .. }
        | PreHirExpr::AggregateCopy { src: ptr, .. } => {
            collect_signed_neutral_load_contexts_expr(ptr, candidates, blockers);
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_signed_neutral_load_contexts_expr(base, candidates, blockers);
            collect_signed_neutral_load_contexts_expr(index, candidates, blockers);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
}

pub(super) fn promote_signed_neutral_word_load_pointees(
    func: &mut PreHirFunction,
    dependencies: &DefinitionDependencyMap,
) -> bool {
    let mut candidates = HashMap::default();
    let mut blockers = HashSet::default();
    collect_signed_neutral_load_contexts_stmts(&func.body, &mut candidates, &mut blockers);
    if candidates.is_empty() {
        return false;
    }

    let params: HashSet<String> = func.params.iter().map(|param| param.name.clone()).collect();
    let mut promoted = HashMap::default();
    let reachability = dependencies.dependency_reachability(&params);
    for (name, bits) in candidates {
        if blockers.contains(&name) {
            continue;
        }
        promoted.entry(name.clone()).or_insert(bits);
        for path_name in reachability.nodes_reaching(&name) {
            if !blockers.contains(&path_name) {
                promoted.entry(path_name).or_insert(bits);
            }
        }
    }

    let mut changed = false;
    for binding in func.params.iter_mut().chain(func.locals.iter_mut()) {
        let Some(bits) = promoted.get(&binding.name) else {
            continue;
        };
        if binding.surface_type_name.is_none()
            && matches!(
                binding.ty,
                NirType::Ptr(ref pointee)
                    if matches!(
                        pointee.as_ref(),
                        NirType::Int {
                            bits: pointee_bits,
                            signed: false,
                        } if pointee_bits == bits
                    )
            )
        {
            binding.ty = NirType::Ptr(Box::new(NirType::Int {
                bits: *bits,
                signed: true,
            }));
            changed = true;
        }
    }
    changed
}

fn mark_address_use(
    expr: &PreHirExpr,
    pointee_ty: Option<&NirType>,
    roles: &mut HashMap<String, BindingUseRole>,
) {
    fn mark_root(
        expr: &PreHirExpr,
        pointee_ty: Option<&NirType>,
        roles: &mut HashMap<String, BindingUseRole>,
    ) {
        match expr {
            PreHirExpr::Var(name) => {
                let role = roles.entry(name.clone()).or_default();
                role.address_use = true;
                if let Some(ty) = pointee_ty
                    && *ty != NirType::Unknown
                {
                    role.address_pointee_type.get_or_insert_with(|| ty.clone());
                }
            }
            PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
                mark_root(expr, pointee_ty, roles);
            }
            PreHirExpr::PtrOffset { base, .. }
            | PreHirExpr::FieldAccess { base, .. }
            | PreHirExpr::AggregateCopy { src: base, .. } => {
                mark_root(base, pointee_ty, roles);
            }
            PreHirExpr::Index { base, .. } => mark_root(base, pointee_ty, roles),
            PreHirExpr::Binary { .. }
            | PreHirExpr::Select { .. }
            | PreHirExpr::Call { .. }
            | PreHirExpr::Load { .. }
            | PreHirExpr::Const(_, _)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_) => {}
        }
    }

    mark_root(expr, pointee_ty, roles);
    collect_binding_use_roles_expr(expr, roles);
}

fn mark_strong_scalar_use(expr: &PreHirExpr, roles: &mut HashMap<String, BindingUseRole>) {
    let mut cur = expr;
    while let PreHirExpr::Cast {
        ty: NirType::Int { .. },
        expr: inner,
    } = cur
    {
        cur = inner.as_ref();
    }
    if let PreHirExpr::Var(name) = cur {
        roles.entry(name.clone()).or_default().strong_scalar_use = true;
    }
    collect_binding_use_roles_expr(expr, roles);
}

fn scalar_role_op(op: PreHirBinaryOp) -> bool {
    matches!(
        op,
        PreHirBinaryOp::Div
            | PreHirBinaryOp::Mod
            | PreHirBinaryOp::And
            | PreHirBinaryOp::Or
            | PreHirBinaryOp::Xor
            | PreHirBinaryOp::Shl
            | PreHirBinaryOp::Shr
            | PreHirBinaryOp::Sar
    )
}

fn offset_temp_base(expr: &PreHirExpr) -> Option<&str> {
    match expr {
        PreHirExpr::Cast { expr, .. } => offset_temp_base(expr),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add | PreHirBinaryOp::Sub,
            lhs,
            rhs,
            ..
        } if matches!(rhs.as_ref(), PreHirExpr::Const(_, _)) => match lhs.as_ref() {
            PreHirExpr::Var(name) => Some(name),
            PreHirExpr::Cast { .. } => offset_temp_base(lhs),
            _ => None,
        },
        _ => None,
    }
}

/// `(temp, cursor)` pairs for `temp = (T *)(cursor +/- k)` where `cursor` is
/// itself advanced by a constant step (`cursor = cursor +/- k`): the walking
/// cursor shape. A base without that step (an index, a one-shot offset) says
/// nothing about being a pointer and is not returned.
pub(crate) fn collect_offset_temp_bases(stmts: &[PreHirStmt], out: &mut Vec<(String, String)>) {
    let mut raw = Vec::new();
    collect_offset_temp_bases_raw(stmts, &mut raw);
    if raw.is_empty() {
        return;
    }
    let mut stepped = HashSet::default();
    collect_constant_stepped_names(stmts, &mut stepped);
    out.extend(raw.into_iter().filter(|(_, base)| stepped.contains(base)));
}

fn collect_constant_stepped_names(stmts: &[PreHirStmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } => {
                if offset_temp_base(rhs) == Some(name.as_str()) {
                    out.insert(name.clone());
                }
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => collect_constant_stepped_names(body, out),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_constant_stepped_names(then_body, out);
                collect_constant_stepped_names(else_body, out);
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    collect_constant_stepped_names(std::slice::from_ref(init.as_ref()), out);
                }
                if let Some(update) = update {
                    collect_constant_stepped_names(std::slice::from_ref(update.as_ref()), out);
                }
                collect_constant_stepped_names(body, out);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_constant_stepped_names(&case.body, out);
                }
                collect_constant_stepped_names(default, out);
            }
            _ => {}
        }
    }
}

fn collect_offset_temp_bases_raw(stmts: &[PreHirStmt], out: &mut Vec<(String, String)>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(temp),
                rhs,
                ..
            } => {
                if let Some(base) = offset_temp_base(rhs)
                    && base != temp
                {
                    out.push((temp.clone(), base.to_owned()));
                }
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => collect_offset_temp_bases_raw(body, out),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_offset_temp_bases_raw(then_body, out);
                collect_offset_temp_bases_raw(else_body, out);
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    collect_offset_temp_bases_raw(std::slice::from_ref(init.as_ref()), out);
                }
                if let Some(update) = update {
                    collect_offset_temp_bases_raw(std::slice::from_ref(update.as_ref()), out);
                }
                collect_offset_temp_bases_raw(body, out);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_offset_temp_bases_raw(&case.body, out);
                }
                collect_offset_temp_bases_raw(default, out);
            }
            _ => {}
        }
    }
}

fn collect_binding_use_roles_stmts(
    stmts: &[PreHirStmt],
    roles: &mut HashMap<String, BindingUseRole>,
) {
    for stmt in stmts {
        collect_binding_use_roles_stmt(stmt, roles);
    }
}

fn collect_binding_use_roles_stmt(stmt: &PreHirStmt, roles: &mut HashMap<String, BindingUseRole>) {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(lhs),
            rhs: PreHirExpr::PtrOffset { base, offset },
            ..
        } if *offset < 0
            && matches!(base.as_ref(), PreHirExpr::Var(base_name) if base_name == lhs) =>
        {
            // A negative self-offset update does not by itself prove that the
            // register is a pointer base. Its other uses establish whether it
            // is an address or a scalar induction value.
        }
        PreHirStmt::Assign { lhs, rhs, .. } => {
            collect_binding_use_roles_lvalue(lhs, roles);
            collect_binding_use_roles_expr(rhs, roles);
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            collect_binding_use_roles_expr(expr, roles);
        }
        PreHirStmt::VaStart { va_list, .. } => collect_binding_use_roles_expr(va_list, roles),
        PreHirStmt::Block(stmts) => collect_binding_use_roles_stmts(stmts, roles),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            collect_binding_use_roles_expr(cond, roles);
            collect_binding_use_roles_stmts(then_body, roles);
            collect_binding_use_roles_stmts(else_body, roles);
        }
        PreHirStmt::While { cond, body, .. } => {
            collect_binding_use_roles_expr(cond, roles);
            collect_binding_use_roles_stmts(body, roles);
        }
        PreHirStmt::DoWhile { body, cond, .. } => {
            collect_binding_use_roles_stmts(body, roles);
            collect_binding_use_roles_expr(cond, roles);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                collect_binding_use_roles_stmt(init, roles);
            }
            if let Some(cond) = cond {
                collect_binding_use_roles_expr(cond, roles);
            }
            if let Some(update) = update {
                collect_binding_use_roles_stmt(update, roles);
            }
            collect_binding_use_roles_stmts(body, roles);
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            collect_binding_use_roles_expr(expr, roles);
            for case in cases {
                collect_binding_use_roles_stmts(&case.body, roles);
            }
            collect_binding_use_roles_stmts(default, roles);
        }
        PreHirStmt::Return(None, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

fn collect_binding_use_roles_lvalue(
    lhs: &PreHirLValue,
    roles: &mut HashMap<String, BindingUseRole>,
) {
    match lhs {
        PreHirLValue::Var(_) => {}
        PreHirLValue::Deref { ptr, ty } => mark_address_use(ptr, Some(ty), roles),
        PreHirLValue::Index {
            base,
            index,
            elem_ty,
        } => {
            mark_address_use(base, Some(elem_ty), roles);
            collect_binding_use_roles_expr(index, roles);
        }
        PreHirLValue::FieldAccess { base, .. } => mark_address_use(base, None, roles),
    }
}

fn collect_binding_use_roles_expr(expr: &PreHirExpr, roles: &mut HashMap<String, BindingUseRole>) {
    match expr {
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            collect_binding_use_roles_expr(expr, roles);
        }
        PreHirExpr::Binary { op, lhs, rhs, .. } => {
            if scalar_role_op(*op) {
                mark_strong_scalar_use(lhs, roles);
                mark_strong_scalar_use(rhs, roles);
            } else {
                collect_binding_use_roles_expr(lhs, roles);
                collect_binding_use_roles_expr(rhs, roles);
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_binding_use_roles_expr(cond, roles);
            collect_binding_use_roles_expr(then_expr, roles);
            collect_binding_use_roles_expr(else_expr, roles);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_binding_use_roles_expr(arg, roles);
            }
        }
        PreHirExpr::Load { ptr, ty } => mark_address_use(ptr, Some(ty), roles),
        PreHirExpr::PtrOffset { base, .. } => mark_address_use(base, None, roles),
        PreHirExpr::Index {
            base,
            index,
            elem_ty,
        } => {
            mark_address_use(base, Some(elem_ty), roles);
            collect_binding_use_roles_expr(index, roles);
        }
        PreHirExpr::FieldAccess { base, .. } => mark_address_use(base, None, roles),
        PreHirExpr::AggregateCopy { src, .. } => mark_address_use(src, None, roles),
    }
}

#[cfg(test)]
mod param_role_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(name: &str, ty: NirType, origin: NirBindingOrigin) -> PreHirBinding {
        PreHirBinding {
            name: name.to_owned(),
            ty,
            surface_type_name: None,
            origin: Some(origin),
            initializer: None,
        }
    }

    #[test]
    fn unsigned_power_of_two_div_preserves_scalar_param_role_like_shift() {
        let i64_ty = NirType::Int {
            bits: 64,
            signed: true,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u8_ptr = NirType::Ptr(Box::new(u8_ty.clone()));
        let mut func = PreHirFunction {
            name: "param_div_scalar".to_owned(),
            params: vec![
                binding("param_1", i64_ty.clone(), NirBindingOrigin::ParamIndex(0)),
                binding("param_4", i64_ty.clone(), NirBindingOrigin::ParamIndex(3)),
            ],
            locals: vec![
                binding("rbx", NirType::Unknown, NirBindingOrigin::Temp),
                binding("p", NirType::Unknown, NirBindingOrigin::Temp),
                binding("q", NirType::Unknown, NirBindingOrigin::Temp),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("rbx".to_owned()),
                    rhs: PreHirExpr::Var("param_1".to_owned()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("p".to_owned()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Cast {
                            ty: u8_ptr,
                            expr: Box::new(PreHirExpr::Binary {
                                op: PreHirBinaryOp::Add,
                                lhs: Box::new(PreHirExpr::Var("param_4".to_owned())),
                                rhs: Box::new(PreHirExpr::Var("rbx".to_owned())),
                                ty: i64_ty.clone(),
                            }),
                        }),
                        ty: u8_ty,
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("q".to_owned()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Div,
                        lhs: Box::new(PreHirExpr::Cast {
                            ty: u64_ty.clone(),
                            expr: Box::new(PreHirExpr::Binary {
                                op: PreHirBinaryOp::Sub,
                                lhs: Box::new(PreHirExpr::Binary {
                                    op: PreHirBinaryOp::Sub,
                                    lhs: Box::new(PreHirExpr::Var("param_4".to_owned())),
                                    rhs: Box::new(PreHirExpr::Var("rbx".to_owned())),
                                    ty: i64_ty.clone(),
                                }),
                                rhs: Box::new(PreHirExpr::Const(4, i64_ty)),
                                ty: u64_ty.clone(),
                            }),
                        }),
                        rhs: Box::new(PreHirExpr::Const(16, u64_ty.clone())),
                        ty: u64_ty,
                    },
                },
            ],
            is_64bit: true,
            ..Default::default()
        };

        super::apply_type_inference_pass(&mut func);
        assert!(
            !matches!(func.params[0].ty, NirType::Ptr(_)),
            "param_1 must not be promoted to a pointer: {:?}",
            func.params[0].ty
        );
        assert!(
            !matches!(func.params[1].ty, NirType::Ptr(_)),
            "param_4 used in `(u64)(param_4 - rbx - 4) / 16` must stay scalar: {:?}",
            func.params[1].ty
        );
    }

    #[test]
    fn cast_wrapped_div_operand_keeps_scalar_role_on_local() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let u32_ptr = NirType::Ptr(Box::new(NirType::Int {
            bits: 32,
            signed: false,
        }));
        let mut func = PreHirFunction {
            name: "local_div_cast_scalar".to_owned(),
            params: vec![],
            locals: vec![
                binding("x", u32_ptr, NirBindingOrigin::Temp),
                binding("y", NirType::Unknown, NirBindingOrigin::Temp),
            ],
            body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("y".to_owned()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Div,
                    lhs: Box::new(PreHirExpr::Cast {
                        ty: u64_ty.clone(),
                        expr: Box::new(PreHirExpr::Var("x".to_owned())),
                    }),
                    rhs: Box::new(PreHirExpr::Const(16, u64_ty.clone())),
                    ty: u64_ty.clone(),
                },
            }],
            is_64bit: true,
            ..Default::default()
        };

        assert!(super::apply_type_inference_pass(&mut func));
        assert_eq!(func.locals[0].ty, u64_ty);
    }

    #[test]
    fn pointer_difference_divided_by_constant_keeps_pointer_params() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let i64_ty = NirType::Int {
            bits: 64,
            signed: true,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u32_ptr = NirType::Ptr(Box::new(u32_ty.clone()));
        let mut func = PreHirFunction {
            name: "ptr_diff_div".to_owned(),
            params: vec![
                binding("begin", u32_ptr.clone(), NirBindingOrigin::ParamIndex(0)),
                binding("end", u32_ptr.clone(), NirBindingOrigin::ParamIndex(1)),
            ],
            locals: vec![
                binding("v1", NirType::Unknown, NirBindingOrigin::Temp),
                binding("v2", NirType::Unknown, NirBindingOrigin::Temp),
                binding("count", NirType::Unknown, NirBindingOrigin::Temp),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("v1".to_owned()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("begin".to_owned())),
                        ty: u32_ty.clone(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("v2".to_owned()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("end".to_owned())),
                        ty: u32_ty,
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("count".to_owned()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Div,
                        lhs: Box::new(PreHirExpr::Binary {
                            op: PreHirBinaryOp::Sub,
                            lhs: Box::new(PreHirExpr::Var("end".to_owned())),
                            rhs: Box::new(PreHirExpr::Var("begin".to_owned())),
                            ty: i64_ty,
                        }),
                        rhs: Box::new(PreHirExpr::Const(4, u64_ty.clone())),
                        ty: u64_ty,
                    },
                },
            ],
            is_64bit: true,
            ..Default::default()
        };

        super::apply_type_inference_pass(&mut func);
        assert_eq!(func.params[0].ty, u32_ptr);
        assert_eq!(func.params[1].ty, u32_ptr);
    }
    /// `((T *)p)->f / 64`: the divide scales the *loaded field*, so a root that
    /// only appears in the load address must keep its dereference evidence.
    #[test]
    fn divide_of_loaded_field_keeps_dereferenced_param_a_pointer() {
        let i64_ty = NirType::Int {
            bits: 64,
            signed: true,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u32_ptr = NirType::Ptr(Box::new(u32_ty.clone()));
        let field = |offset: i64| PreHirExpr::Load {
            ptr: Box::new(PreHirExpr::Cast {
                ty: u32_ptr.clone(),
                expr: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("param_1".to_owned())),
                    rhs: Box::new(PreHirExpr::Const(offset, i64_ty.clone())),
                    ty: i64_ty.clone(),
                }),
            }),
            ty: u32_ty.clone(),
        };
        let mut func = PreHirFunction {
            name: "div_of_loaded_field".to_owned(),
            params: vec![binding(
                "param_1",
                i64_ty.clone(),
                NirBindingOrigin::ParamIndex(0),
            )],
            locals: vec![
                binding("a", NirType::Unknown, NirBindingOrigin::Temp),
                binding("b", NirType::Unknown, NirBindingOrigin::Temp),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("a".to_owned()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Div,
                        lhs: Box::new(field(32)),
                        rhs: Box::new(PreHirExpr::Const(64, u32_ty.clone())),
                        ty: u32_ty.clone(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("b".to_owned()),
                    rhs: field(24),
                },
            ],
            is_64bit: true,
            ..Default::default()
        };

        super::apply_type_inference_pass(&mut func);
        assert!(
            matches!(func.params[0].ty, NirType::Ptr(_)),
            "a param only dereferenced under a divide must stay a pointer: {:?}",
            func.params[0].ty
        );
    }

    /// `t = (u8 *)(r - 1); *t = c; r = r - 1`: a walking cursor whose only
    /// dereference goes through the offset temporary is a pointer, even when
    /// the same register is also subtracted as an integer length.
    #[test]
    fn dereferenced_stepped_cursor_stays_a_pointer_despite_integer_uses() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u8_ptr = NirType::Ptr(Box::new(u8_ty.clone()));
        let step = |name: &str| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_owned()),
            rhs: PreHirExpr::Binary {
                op: PreHirBinaryOp::Sub,
                lhs: Box::new(PreHirExpr::Var("cur".to_owned())),
                rhs: Box::new(PreHirExpr::Const(1, u64_ty.clone())),
                ty: u64_ty.clone(),
            },
        };
        let mut func = PreHirFunction {
            name: "stepped_cursor".to_owned(),
            params: vec![],
            locals: vec![
                binding("cur", u64_ty.clone(), NirBindingOrigin::Temp),
                binding("end", u64_ty.clone(), NirBindingOrigin::Temp),
                binding("t", NirType::Unknown, NirBindingOrigin::Temp),
                binding("len", NirType::Unknown, NirBindingOrigin::Temp),
                binding("misalign", NirType::Unknown, NirBindingOrigin::Temp),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("cur".to_owned()),
                    rhs: PreHirExpr::Const(4096, u64_ty.clone()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("end".to_owned()),
                    rhs: PreHirExpr::Const(4100, u64_ty.clone()),
                },
                step("t"),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(PreHirExpr::Cast {
                            ty: u8_ptr.clone(),
                            expr: Box::new(PreHirExpr::Var("t".to_owned())),
                        }),
                        ty: u8_ty.clone(),
                    },
                    rhs: PreHirExpr::Const(48, u8_ty.clone()),
                },
                step("cur"),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("len".to_owned()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Sub,
                        lhs: Box::new(PreHirExpr::Var("end".to_owned())),
                        rhs: Box::new(PreHirExpr::Var("cur".to_owned())),
                        ty: u64_ty.clone(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("misalign".to_owned()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(PreHirExpr::Var("cur".to_owned())),
                        rhs: Box::new(PreHirExpr::Const(7, u64_ty.clone())),
                        ty: u64_ty.clone(),
                    },
                },
            ],
            is_64bit: true,
            ..Default::default()
        };

        // Two rounds of the def-driven and use-driven passes, as the
        // type-signature fixed point runs them.
        for _ in 0..2 {
            super::apply_type_inference_pass(&mut func);
            crate::types::apply_use_driven_type_infer_pass(&mut func);
        }
        assert!(
            matches!(func.locals[0].ty, NirType::Ptr(_)),
            "dereferenced, constant-stepped cursor must stay a pointer: {:?}",
            func.locals[0].ty
        );
    }
    /// Negative control: the same offset temporary over a base that is never
    /// stepped (an index used once) gives no pointer evidence for the base.
    #[test]
    fn dereferenced_offset_temp_over_unstepped_base_is_not_a_cursor() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let mut func = PreHirFunction {
            name: "unstepped_base".to_owned(),
            params: vec![],
            locals: vec![
                binding("idx", u64_ty.clone(), NirBindingOrigin::Temp),
                binding("t", NirType::Unknown, NirBindingOrigin::Temp),
                binding("m", NirType::Unknown, NirBindingOrigin::Temp),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("idx".to_owned()),
                    rhs: PreHirExpr::Const(4096, u64_ty.clone()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("t".to_owned()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Sub,
                        lhs: Box::new(PreHirExpr::Var("idx".to_owned())),
                        rhs: Box::new(PreHirExpr::Const(1, u64_ty.clone())),
                        ty: u64_ty.clone(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(PreHirExpr::Cast {
                            ty: NirType::Ptr(Box::new(u8_ty.clone())),
                            expr: Box::new(PreHirExpr::Var("t".to_owned())),
                        }),
                        ty: u8_ty.clone(),
                    },
                    rhs: PreHirExpr::Const(48, u8_ty),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("m".to_owned()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(PreHirExpr::Var("idx".to_owned())),
                        rhs: Box::new(PreHirExpr::Const(7, u64_ty.clone())),
                        ty: u64_ty.clone(),
                    },
                },
            ],
            is_64bit: true,
            ..Default::default()
        };

        for _ in 0..2 {
            super::apply_type_inference_pass(&mut func);
            crate::types::apply_use_driven_type_infer_pass(&mut func);
        }
        assert!(
            !matches!(func.locals[0].ty, NirType::Ptr(_)),
            "an unstepped base must not become a pointer: {:?}",
            func.locals[0].ty
        );
    }
}
