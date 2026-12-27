//! Use-driven backward type propagation pass.
//!
//! `apply_type_inference_pass` (type_infer.rs) propagates types forward from
//! *definition* sites: if `x = (int32)...` then `x.ty = Int32`.  It cannot
//! infer types from *use* sites because `expr_type(PreHirExpr::Var(_)) = Unknown`.
//!
//! This pass performs the complementary backward-direction inference:
//!
//! 1. Walk every expression and statement to collect **use-site constraints**:
//!    - `Load { ptr: Var(x), ty }` → x must be a pointer to ty
//!    - `Deref { ptr: Var(x), ty }` (lvalue store destination) → same
//!    - `Index { base: Var(x), elem_ty }` (array lvalue) → x is `Ptr(elem_ty)`
//!    - `Binary { op: SLt|SLe, lhs: Var(x), ty }` → x is a signed integer
//!    - `Binary { op: Lt|Le, lhs: Var(x), ty }` → x is an unsigned integer
//!    - `Call { target: x }` → x must be an indirect-code pointer
//!    - `Return(Var(x))` + known function return type → x gets the return type
//!    - `Assign rhs = Cast(T, Var(x))` → x gets type T (the cast source)
//!
//! 2. Merge all collected constraints into `PreHirBinding.ty` for locals and
//!    params that are still `Unknown`.  Constraints are only *strengthened*
//!    (Unknown → Ptr → Int with signedness), never weakened.
//!
//! 3. Iterate until convergence (usually 1–2 rounds via the var-chain alias
//!    mechanism).
//!
//! This pass is binary-independent and heuristic-free.  It is placed right
//! after `apply_type_inference_pass` so that the def-driven types it computed
//! can serve as additional seeds for backward propagation.

mod alias_constraints;
mod binding_roles;
mod byte_index_accumulators;
mod collect_constraints;
mod constraints;
mod copy_constraints;
mod expression_types;
mod operator_constraints;
mod use_promotions;

#[cfg(test)]
mod tests;

use crate::HashMap;
use crate::analysis::defuse::DefinitionDependencyMap;
use crate::prelude::*;
use crate::types::type_infer::PointerParamAddressContributors;
use alias_constraints::{
    propagate_logical_shift_constraints_through_aliases,
    propagate_signed_byte_ptr_constraints_through_aliases,
};
use binding_roles::{
    BindingUseRole, collect_binding_use_roles, restore_scalar_only_pointer_locals,
    should_skip_pointer_constraint_for_scalar_local,
};
use byte_index_accumulators::narrow_byte_index_accumulators;
use collect_constraints::collect_constraints;
use constraints::{UseConstraint, merge_constraint};
use expression_types::collect_known_binding_types;
use use_promotions::{
    apply_body_use_promotions, promote_return_signedness_from_returns,
    promote_unknown_call_return_type,
};

struct TypeStateHasher(u64, u64);

impl TypeStateHasher {
    #[inline]
    fn new() -> Self {
        Self(0xcbf29ce484222325, 0x9e3779b97f4a7c15)
    }

    #[inline]
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0 ^ v).wrapping_mul(0x100000001b3);
        self.0 ^= self.0 >> 33;
        self.1 = (self.1 ^ v).wrapping_mul(0x517cc1b727220a95);
        self.1 = self.1.rotate_left(17) ^ self.0;
    }

    #[inline]
    fn write_str(&mut self, s: &str) {
        self.write_u64(s.len() as u64);
        for chunk in s.as_bytes().chunks(8) {
            let mut word = 0u64;
            for (i, &b) in chunk.iter().enumerate() {
                word |= u64::from(b) << (i * 8);
            }
            self.write_u64(word);
        }
    }

    fn write_nir_type(&mut self, ty: &NirType) {
        match ty {
            NirType::Unknown => self.write_u64(0),
            NirType::Bool => self.write_u64(1),
            NirType::Int { bits, signed } => {
                self.write_u64(2);
                self.write_u64(u64::from(*bits));
                self.write_u64(u64::from(*signed));
            }
            NirType::Ptr(pointee) => {
                self.write_u64(3);
                self.write_nir_type(pointee);
            }
            NirType::Aggregate { size, fields } => {
                self.write_u64(4);
                self.write_u64(u64::from(*size));
                self.write_u64(fields.len() as u64);
                for field in fields {
                    self.write_u64(u64::from(field.offset));
                    self.write_nir_type(&field.ty);
                    self.write_str(&field.name);
                }
            }
            NirType::Vector(shape) => {
                self.write_u64(6);
                self.write_u64(u64::from(shape.lane().tag()));
                self.write_u64(shape.lanes() as u64);
            }
            NirType::Float { bits } => {
                self.write_u64(5);
                self.write_u64(u64::from(*bits));
            }
        }
    }
}

fn type_state_fingerprint(func: &PreHirFunction) -> (u64, u64) {
    let mut h = TypeStateHasher::new();
    h.write_nir_type(&func.return_type);
    h.write_u64(func.params.len() as u64);
    for binding in &func.params {
        h.write_str(&binding.name);
        h.write_nir_type(&binding.ty);
    }
    h.write_u64(func.locals.len() as u64);
    for binding in &func.locals {
        h.write_str(&binding.name);
        h.write_nir_type(&binding.ty);
    }
    (h.0, h.1)
}

fn propagate_address_use_to_offset_bases(
    body: &[PreHirStmt],
    roles: &mut HashMap<String, BindingUseRole>,
) {
    let mut temps = Vec::new();
    super::type_infer::collect_offset_temp_bases(body, &mut temps);
    let mut changed = true;
    while changed {
        changed = false;
        for (temp, base) in &temps {
            if roles.get(temp).is_some_and(|role| role.address_use) {
                let base_role = roles.entry(base.clone()).or_default();
                if !base_role.address_use {
                    base_role.address_use = true;
                    changed = true;
                }
            }
        }
    }
}

/// Apply the use-driven backward type inference pass.
///
/// Iterates to convergence (typically 1–2 rounds).  Returns `true` if any
/// binding type changed.
pub fn apply_use_driven_type_infer_pass(func: &mut PreHirFunction) -> bool {
    use_driven_type_infer_rounds(func).0
}

/// What one round of the pass reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RoundOutcome {
    /// The type-flow step rewrote a binding type.
    flow_changed: bool,
    /// Any step of the round rewrote a type.
    changed: bool,
}

/// [`apply_use_driven_type_infer_pass`], and how many rounds its loop ran.
fn use_driven_type_infer_rounds(func: &mut PreHirFunction) -> (bool, usize) {
    if func.body.is_empty() {
        return (false, 0);
    }
    if func.params.is_empty() && func.locals.is_empty() {
        let mut changed = false;
        changed |= promote_unknown_call_return_type(func);
        changed |= promote_return_signedness_from_returns(func);
        return (changed, 0);
    }
    let before_fp = type_state_fingerprint(func);
    let dependencies = DefinitionDependencyMap::build(&func.body);
    // `func.body`'s shape (as opposed to binding types) never changes across
    // this function's rounds below -- every sub-pass in the loop only
    // rewrites `.ty` fields, never statements/expressions -- so the use-role
    // classification (which reads only expression shape: Deref/Index/Load
    // context vs. arithmetic context) is round-invariant. Computing it once
    // here instead of on every round (and again inside
    // `restore_scalar_only_pointer_locals`, which used to rebuild its own
    // copy) turns up to 8 full-body walks per call into 1.
    let mut roles = HashMap::<String, BindingUseRole>::default();
    collect_binding_use_roles(&func.body, &mut roles);
    // A temporary formed as `t = (T *)(x +/- k)` that is dereferenced makes `x`
    // the address base (same fact `pointer_roles` derives for the def-driven
    // overrides), so `x` is not mistaken for a scalar-only local here.
    propagate_address_use_to_offset_bases(&func.body, &mut roles);
    let flow_graph = super::type_flow::TypeFlowGraph::build(func);
    // A Var RHS has no expression type, but a proven operation-local COPY
    // still defines a pointer. Do not erase that value's type merely because
    // a null check or the reused carrier's scalar fact supplies a scalar use.
    for name in super::type_flow::pointer_copy_value_definitions_with_graph(func, &flow_graph) {
        let role = roles.entry(name).or_default();
        role.pointer_value_definition = true;
        role.non_pointer_value_definition = false;
    }
    let scalar_induction = super::type_infer::scalar_induction_evidence(func);
    let mut flow_changed = false;
    let mut any_round_changed = false;
    // The address contributors of the pointer parameters last asked about.
    // No step of a round rewrites a statement, so one holder serves every
    // round, and inside a round both of its readers: the constraint merge
    // and the scalar-only restore.
    let mut pointer_param_contributors = PointerParamAddressContributors::default();
    // One round. It reads the binding types, the return type and the facts
    // built above, and writes nothing but those types.
    let run_round = |func: &mut PreHirFunction,
                     pointer_param_contributors: &mut PointerParamAddressContributors|
     -> RoundOutcome {
        let current_flow_changed =
            super::type_flow::apply_type_flow_pass_with_graph(func, &flow_graph);
        let mut constraints: HashMap<String, Vec<UseConstraint>> = HashMap::default();
        let known_binding_types = collect_known_binding_types(func);
        let address_contributors = pointer_param_contributors.of(func, &dependencies);
        collect_constraints(
            &func.body,
            &func.return_type,
            &known_binding_types,
            &mut constraints,
        );
        propagate_logical_shift_constraints_through_aliases(&func.body, &mut constraints);
        propagate_signed_byte_ptr_constraints_through_aliases(
            &func.body,
            &known_binding_types,
            &mut constraints,
        );

        let pointer_bits = if func.is_64bit { 64 } else { 32 };
        let mut round_changed = current_flow_changed;
        for binding in func.locals.iter_mut().chain(func.params.iter_mut()) {
            if let Some(constraints_for) = constraints.get(&binding.name) {
                for constraint in constraints_for {
                    // A view-derived logical-shift fact yields to any signed
                    // use of the same binding at that width.
                    if let UseConstraint::LogicalShiftViewUnsigned { bits } = constraint
                        && constraints_for.iter().any(|other| {
                            matches!(other, UseConstraint::Signed { bits: signed } if signed == bits)
                        })
                    {
                        continue;
                    }
                    // A bare logical-shift use is what keeps C `>>` logical,
                    // so a signed type copied in from another binding at that
                    // width yields to it. Merging is order-dependent (signed
                    // promotes unsigned, the shift fact demotes signed), and a
                    // copy-derived `Exact(int)` merged after the shift fact
                    // would undo it and print `x >>= 1` on an `int`.
                    if let UseConstraint::Exact(NirType::Int { bits, signed: true }) = constraint
                        && constraints_for.iter().any(|other| {
                            matches!(other, UseConstraint::LogicalShiftUnsigned { bits: shift } if shift == bits)
                        })
                    {
                        continue;
                    }
                    if should_skip_pointer_constraint_for_scalar_local(
                        binding,
                        constraint,
                        &roles,
                        address_contributors,
                    ) {
                        continue;
                    }
                    let restricted;
                    let constraint = match constraint {
                        UseConstraint::Ptr(element) => {
                            let pointer = NirType::Ptr(Box::new(element.clone()));
                            match flow_graph.integer_viewed().restrict(&binding.name, pointer) {
                                NirType::Ptr(element) => {
                                    restricted = UseConstraint::Ptr(*element);
                                    &restricted
                                }
                                _ => constraint,
                            }
                        }
                        UseConstraint::SignedBytePtr => {
                            let pointer = NirType::Ptr(Box::new(NirType::Int {
                                bits: 8,
                                signed: true,
                            }));
                            match flow_graph.integer_viewed().restrict(&binding.name, pointer) {
                                NirType::Ptr(element)
                                    if matches!(
                                        element.as_ref(),
                                        NirType::Int {
                                            bits: 8,
                                            signed: true
                                        }
                                    ) =>
                                {
                                    constraint
                                }
                                NirType::Ptr(element) => {
                                    restricted = UseConstraint::Ptr(*element);
                                    &restricted
                                }
                                _ => constraint,
                            }
                        }
                        UseConstraint::Exact(ty) => {
                            restricted = UseConstraint::Exact(
                                flow_graph
                                    .integer_viewed()
                                    .restrict(&binding.name, ty.clone()),
                            );
                            &restricted
                        }
                        _ => constraint,
                    };
                    round_changed |= merge_constraint(binding, constraint, pointer_bits);
                }
            }
        }
        round_changed |= promote_unknown_call_return_type(func);
        round_changed |= promote_return_signedness_from_returns(func);
        round_changed |= apply_body_use_promotions(func, &constraints, &roles);
        round_changed |= restore_scalar_only_pointer_locals(
            func,
            &constraints,
            &roles,
            &dependencies,
            &scalar_induction,
            pointer_param_contributors,
        );
        round_changed |= narrow_byte_index_accumulators(func);
        RoundOutcome {
            flow_changed: current_flow_changed,
            changed: round_changed,
        }
    };
    let mut rounds = 0;
    let mut round_start_fp = before_fp;
    // Iterate to convergence (alias chains may require multiple rounds).
    for _ in 0..4 {
        rounds += 1;
        let round = run_round(func, &mut pointer_param_contributors);
        flow_changed |= round.flow_changed;
        any_round_changed |= round.changed;
        if !round.changed {
            break;
        }
        // A step can set a type that a later step of the same round sets
        // back (the flow step makes a local a pointer, the scalar-only
        // restore makes it an integer again), so a round may report a
        // change and still end on the types it started from. A round is a
        // function of those types alone, so every remaining round would
        // repeat this one: the same flags, the same types.
        let round_end_fp = type_state_fingerprint(func);
        if round_end_fp == round_start_fp {
            debug_assert!(
                {
                    let mut replayed = func.clone();
                    let again = run_round(&mut replayed, &mut pointer_param_contributors.clone());
                    again == round && replayed == *func
                },
                "a round that ends on its starting types must repeat itself"
            );
            break;
        }
        round_start_fp = round_end_fp;
    }
    (
        flow_changed || (any_round_changed && type_state_fingerprint(func) != before_fp),
        rounds,
    )
}

#[cfg(test)]
mod use_type_infer_perf_tests {
    use super::*;

    #[test]
    fn type_flow_graph_reuse_matches_standalone_pass_and_copy_defs() {
        let mk_func = || PreHirFunction {
            name: "copy_flow".to_string(),
            params: vec![PreHirBinding {
                name: "p0".to_string(),
                ty: NirType::Ptr(Box::new(NirType::Int {
                    bits: 32,
                    signed: false,
                })),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: vec![
                PreHirBinding {
                    name: "v1".to_string(),
                    ty: NirType::Unknown,
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::Temp),
                    initializer: None,
                },
                PreHirBinding {
                    name: "v2".to_string(),
                    ty: NirType::Unknown,
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::Temp),
                    initializer: None,
                },
            ],
            body: vec![
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var("v1".to_string()),
                    rhs: PreHirExpr::Var("p0".to_string()),
                    origin: StmtOrigin::NONE,
                },
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var("v2".to_string()),
                    rhs: PreHirExpr::Var("v1".to_string()),
                    origin: StmtOrigin::NONE,
                },
            ],
            ..Default::default()
        };

        let mut f_standalone = mk_func();
        let mut f_graph = mk_func();
        let graph = super::super::type_flow::TypeFlowGraph::build(&f_graph);

        assert_eq!(
            super::super::type_flow::pointer_copy_value_definitions(&f_standalone),
            super::super::type_flow::pointer_copy_value_definitions_with_graph(&f_graph, &graph),
        );
        assert_eq!(
            super::super::type_flow::apply_type_flow_pass(&mut f_standalone),
            super::super::type_flow::apply_type_flow_pass_with_graph(&mut f_graph, &graph),
        );
        assert_eq!(f_standalone, f_graph);
    }

    #[test]
    fn empty_body_and_empty_bindings_fast_paths_preserve_promotions() {
        let mut empty = PreHirFunction {
            name: "empty".to_string(),
            return_type: NirType::Unknown,
            body: Vec::new(),
            ..Default::default()
        };
        assert!(!apply_use_driven_type_infer_pass(&mut empty));

        let mut no_bindings = PreHirFunction {
            name: "no_bindings".to_string(),
            is_64bit: true,
            return_type: NirType::Unknown,
            body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Call {
                    origin: None,
                    target: "callee".to_string(),
                    args: Vec::new(),
                    ty: NirType::Unknown,
                }),
                StmtOrigin::NONE,
            )],
            ..Default::default()
        };
        assert!(apply_use_driven_type_infer_pass(&mut no_bindings));
        assert_eq!(
            no_bindings.return_type,
            NirType::Int {
                bits: 64,
                signed: false
            }
        );
        assert!(!apply_use_driven_type_infer_pass(&mut no_bindings));
    }
}
