//! Operation-edge type propagation for PreHIR bindings.
//!
//! This is the owner-local counterpart to Ghidra's `TypeOp::propagateType` /
//! `ActionInferTypes::propagateTypeEdge` design.  PreHIR is not full SSA, so the
//! graph is deliberately limited to operations whose C type relation is
//! invariant across lowering: COPY, LOAD, STORE, INDEX, and explicit CAST.

use crate::prelude::*;
use crate::{HashMap, HashSet};
use std::collections::VecDeque;

mod entry_value_types;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EvidenceStrength {
    StorageWidth,
    Binding,
    Semantic,
    Locked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TypeFact {
    ty: NirType,
    strength: EvidenceStrength,
    locked: bool,
}

impl TypeFact {
    fn unknown() -> Self {
        Self {
            ty: NirType::Unknown,
            strength: EvidenceStrength::StorageWidth,
            locked: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TypeFlowEdge {
    Copy {
        lhs: String,
        rhs: String,
    },
    /// A typed operation immediately defines the input of this COPY. Unlike
    /// a binding-wide COPY, this fact belongs to that value of a reused name.
    CopyValue {
        output: String,
        ty: NirType,
    },
    Load {
        pointer: String,
        offset: i64,
        value: String,
        access_ty: NirType,
    },
    Store {
        pointer: String,
        offset: i64,
        value: String,
        access_ty: NirType,
    },
    PointerAccess {
        pointer: String,
        offset: i64,
        access_ty: NirType,
    },
    Cast {
        output: String,
        ty: NirType,
    },
    /// `output = lhs <op> rhs` (`op` one of Add/Sub). Ghidra's
    /// `TypeOpIntAdd`/`TypeOpPtradd`/`TypeOpPtrsub` counterpart: pointer
    /// arithmetic is common enough (`p + i`, `p - 1`) that leaving it
    /// entirely to the separate `ptr_arith.rs` post-pass means a pointer
    /// that pass never got to see (because an *earlier* stage misclassified
    /// it) can't be recovered. Folding it into this same fixed point lets a
    /// later-discovered pointer fact retroactively fix the arithmetic
    /// result's type, same as any other edge here.
    Arithmetic {
        output: String,
        lhs: Option<String>,
        rhs: Option<String>,
        op: PreHirBinaryOp,
    },
}

impl TypeFlowEdge {
    fn endpoints(&self) -> [Option<&str>; 3] {
        match self {
            Self::Copy { lhs, rhs } => [Some(lhs.as_str()), Some(rhs.as_str()), None],
            Self::Load { pointer, value, .. } | Self::Store { pointer, value, .. } => {
                [Some(pointer.as_str()), Some(value.as_str()), None]
            }
            Self::PointerAccess { pointer, .. } => [Some(pointer.as_str()), None, None],
            Self::Cast { output, .. } | Self::CopyValue { output, .. } => {
                [Some(output.as_str()), None, None]
            }
            Self::Arithmetic {
                output, lhs, rhs, ..
            } => [Some(output.as_str()), lhs.as_deref(), rhs.as_deref()],
        }
    }
}

pub(super) struct TypeFlowGraph {
    edges: Vec<TypeFlowEdge>,
    incident: HashMap<String, Vec<usize>>,
    address_nodes: HashSet<String>,
    /// Names a `+` or `-` takes directly as an operand.
    arithmetic_operands: HashSet<String>,
    definition_counts: HashMap<String, usize>,
    self_referential: HashSet<String>,
    address_taken: HashSet<String>,
    stable_locals: HashSet<String>,
    has_copy_value: bool,
    /// Bindings that must not turn into a float (`integer_viewed_memory`).
    integer_viewed: super::integer_viewed_memory::IntegerViewed,
}

/// The names a `+` or `-` anywhere in `stmts` takes directly as an operand. On
/// a pointer such an operator counts elements of the pointee.
fn collect_arithmetic_operands(stmts: &[PreHirStmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                match lhs {
                    PreHirLValue::Var(_) => {}
                    PreHirLValue::Deref { ptr: expr, .. }
                    | PreHirLValue::FieldAccess { base: expr, .. } => {
                        collect_arithmetic_operands_expr(expr, out);
                    }
                    PreHirLValue::Index { base, index, .. } => {
                        collect_arithmetic_operands_expr(base, out);
                        collect_arithmetic_operands_expr(index, out);
                    }
                }
                collect_arithmetic_operands_expr(rhs, out);
            }
            PreHirStmt::VaStart { va_list: expr, .. }
            | PreHirStmt::Expr(expr, _)
            | PreHirStmt::Return(Some(expr), _) => collect_arithmetic_operands_expr(expr, out),
            PreHirStmt::Block(body) => collect_arithmetic_operands(body, out),
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
                collect_arithmetic_operands_expr(cond, out);
                collect_arithmetic_operands(body, out);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_arithmetic_operands_expr(cond, out);
                collect_arithmetic_operands(then_body, out);
                collect_arithmetic_operands(else_body, out);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                for part in [init, update].into_iter().flatten() {
                    collect_arithmetic_operands(std::slice::from_ref(part.as_ref()), out);
                }
                if let Some(cond) = cond {
                    collect_arithmetic_operands_expr(cond, out);
                }
                collect_arithmetic_operands(body, out);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                collect_arithmetic_operands_expr(expr, out);
                for case in cases {
                    collect_arithmetic_operands(&case.body, out);
                }
                collect_arithmetic_operands(default, out);
            }
            PreHirStmt::Return(None, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

fn collect_arithmetic_operands_expr(expr: &PreHirExpr, out: &mut HashSet<String>) {
    match expr {
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::Const(_, _) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => {
            collect_arithmetic_operands_expr(expr, out)
        }
        PreHirExpr::Binary { op, lhs, rhs, .. } => {
            for operand in [lhs, rhs] {
                if matches!(op, PreHirBinaryOp::Add | PreHirBinaryOp::Sub)
                    && let Some(name) = direct_var(operand)
                {
                    out.insert(name.to_owned());
                }
                collect_arithmetic_operands_expr(operand, out);
            }
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_arithmetic_operands_expr(arg, out);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_arithmetic_operands_expr(base, out);
            collect_arithmetic_operands_expr(index, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_arithmetic_operands_expr(cond, out);
            collect_arithmetic_operands_expr(then_expr, out);
            collect_arithmetic_operands_expr(else_expr, out);
        }
    }
}

fn collect_addr_taken_expr(expr: &PreHirExpr, out: &mut HashSet<String>) {
    match expr {
        PreHirExpr::AddressOfLocal(name) => {
            if !out.contains(name) {
                out.insert(name.clone());
            }
        }
        PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(_, _) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => collect_addr_taken_expr(expr, out),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_addr_taken_expr(lhs, out);
            collect_addr_taken_expr(rhs, out);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_addr_taken_expr(arg, out);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_addr_taken_expr(base, out);
            collect_addr_taken_expr(index, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_addr_taken_expr(cond, out);
            collect_addr_taken_expr(then_expr, out);
            collect_addr_taken_expr(else_expr, out);
        }
    }
}

fn collect_graph_facts(
    stmts: &[PreHirStmt],
    edges: &mut Vec<TypeFlowEdge>,
    definition_counts: &mut HashMap<String, usize>,
    self_referential: &mut HashSet<String>,
    address_taken: &mut HashSet<String>,
) {
    for pair in stmts.windows(2) {
        if let (
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(carrier),
                rhs: PreHirExpr::Call { ty, .. },
                ..
            },
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(output),
                rhs: PreHirExpr::Var(source),
                ..
            },
        ) = (&pair[0], &pair[1])
        {
            if carrier == source && matches!(ty, NirType::Ptr(_)) {
                edges.push(TypeFlowEdge::CopyValue {
                    output: output.clone(),
                    ty: ty.clone(),
                });
            }
        }
    }
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                collect_assignment_edges(lhs, rhs, edges);
                match lhs {
                    PreHirLValue::Var(name) => {
                        if let Some(count) = definition_counts.get_mut(name) {
                            *count += 1;
                        } else {
                            definition_counts.insert(name.clone(), 1);
                        }
                        if expr_mentions_var(rhs, name) && !self_referential.contains(name) {
                            self_referential.insert(name.clone());
                        }
                    }
                    PreHirLValue::Deref { ptr, .. } => collect_addr_taken_expr(ptr, address_taken),
                    PreHirLValue::FieldAccess { base, .. } => {
                        collect_addr_taken_expr(base, address_taken);
                    }
                    PreHirLValue::Index { base, index, .. } => {
                        collect_addr_taken_expr(base, address_taken);
                        collect_addr_taken_expr(index, address_taken);
                    }
                }
                collect_addr_taken_expr(rhs, address_taken);
            }
            PreHirStmt::VaStart { va_list: expr, .. }
            | PreHirStmt::Expr(expr, _)
            | PreHirStmt::Return(Some(expr), _) => collect_addr_taken_expr(expr, address_taken),
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => collect_graph_facts(
                body,
                edges,
                definition_counts,
                self_referential,
                address_taken,
            ),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_addr_taken_expr(cond, address_taken);
                collect_graph_facts(
                    then_body,
                    edges,
                    definition_counts,
                    self_referential,
                    address_taken,
                );
                collect_graph_facts(
                    else_body,
                    edges,
                    definition_counts,
                    self_referential,
                    address_taken,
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
                    collect_graph_facts(
                        std::slice::from_ref(init.as_ref()),
                        edges,
                        definition_counts,
                        self_referential,
                        address_taken,
                    );
                }
                if let Some(cond) = cond {
                    collect_addr_taken_expr(cond, address_taken);
                }
                if let Some(update) = update {
                    collect_graph_facts(
                        std::slice::from_ref(update.as_ref()),
                        edges,
                        definition_counts,
                        self_referential,
                        address_taken,
                    );
                }
                collect_graph_facts(
                    body,
                    edges,
                    definition_counts,
                    self_referential,
                    address_taken,
                );
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                collect_addr_taken_expr(expr, address_taken);
                for case in cases {
                    collect_graph_facts(
                        &case.body,
                        edges,
                        definition_counts,
                        self_referential,
                        address_taken,
                    );
                }
                collect_graph_facts(
                    default,
                    edges,
                    definition_counts,
                    self_referential,
                    address_taken,
                );
            }
            _ => {}
        }
    }
}

impl TypeFlowGraph {
    /// The bindings whose type must not turn into a float.
    pub(super) fn integer_viewed(&self) -> &super::integer_viewed_memory::IntegerViewed {
        &self.integer_viewed
    }

    pub(super) fn build(func: &PreHirFunction) -> Self {
        let mut edges = Vec::new();
        let mut definition_counts = HashMap::default();
        let mut self_referential = HashSet::default();
        let mut address_taken = HashSet::default();
        collect_graph_facts(
            &func.body,
            &mut edges,
            &mut definition_counts,
            &mut self_referential,
            &mut address_taken,
        );
        let param_names: HashSet<&str> = func.params.iter().map(|p| p.name.as_str()).collect();
        let stable_locals = func
            .locals
            .iter()
            .filter(|binding| {
                binding.initializer.is_none()
                    && !address_taken.contains(&binding.name)
                    && !param_names.contains(binding.name.as_str())
                    && definition_counts.get(&binding.name).copied() == Some(1)
                    && binding_is_safe_for_backward_refine(
                        &binding.name,
                        &definition_counts,
                        &self_referential,
                    )
            })
            .map(|binding| binding.name.clone())
            .collect();
        let mut address_nodes = HashSet::default();
        let mut incident: HashMap<String, Vec<usize>> = HashMap::default();
        let mut has_copy_value = false;
        for (edge_index, edge) in edges.iter().enumerate() {
            match edge {
                TypeFlowEdge::Load { pointer, .. }
                | TypeFlowEdge::Store { pointer, .. }
                | TypeFlowEdge::PointerAccess { pointer, .. } => {
                    if !address_nodes.contains(pointer) {
                        address_nodes.insert(pointer.clone());
                    }
                }
                TypeFlowEdge::CopyValue { .. } => has_copy_value = true,
                _ => {}
            }
            for endpoint in edge.endpoints().into_iter().flatten() {
                if let Some(list) = incident.get_mut(endpoint) {
                    list.push(edge_index);
                } else {
                    incident.insert(endpoint.to_owned(), vec![edge_index]);
                }
            }
        }
        let mut arithmetic_operands = HashSet::default();
        collect_arithmetic_operands(&func.body, &mut arithmetic_operands);
        Self {
            edges,
            incident,
            address_nodes,
            arithmetic_operands,
            definition_counts,
            self_referential,
            address_taken,
            stable_locals,
            has_copy_value,
            integer_viewed: super::integer_viewed_memory::integer_viewed_memory(func),
        }
    }
}

static UNKNOWN_TYPE_FACT: TypeFact = TypeFact {
    ty: NirType::Unknown,
    strength: EvidenceStrength::StorageWidth,
    locked: false,
};

struct TypeFlowState {
    pointer_bits: u32,
    facts: HashMap<String, TypeFact>,
    queue: VecDeque<String>,
    queued: HashSet<String>,
}

impl TypeFlowState {
    fn safe_for_backward_refine(graph: &TypeFlowGraph, name: &str) -> bool {
        binding_is_safe_for_backward_refine(name, &graph.definition_counts, &graph.self_referential)
    }

    fn from_function_and_graph(
        func: &PreHirFunction,
        graph: &TypeFlowGraph,
    ) -> (Self, Vec<TypeFlowEdge>, HashMap<String, Vec<usize>>) {
        let mut state = Self {
            pointer_bits: if func.is_64bit { 64 } else { 32 },
            facts: HashMap::default(),
            queue: VecDeque::new(),
            queued: HashSet::default(),
        };
        let mut extra_edges = Vec::new();
        let mut extra_incident: HashMap<String, Vec<usize>> = HashMap::default();
        fission_midend_core::operand_metatypes::with_operand_metatype_names(|metatype_seeded| {
            for binding in func.params.iter().chain(func.locals.iter()) {
                let locked = binding.surface_type_name.is_some();
                let strength = if locked {
                    EvidenceStrength::Locked
                } else if metatype_seeded.contains(&binding.name) {
                    EvidenceStrength::Semantic
                } else {
                    EvidenceStrength::Binding
                };
                state.facts.insert(
                    binding.name.clone(),
                    TypeFact {
                        ty: binding.ty.clone(),
                        strength,
                        locked,
                    },
                );
            }
            for (input, ty) in entry_value_types::pointer_input_uses_with_escaped(
                func,
                &graph.definition_counts,
                &metatype_seeded,
                &graph.address_taken,
            ) {
                let idx = extra_edges.len();
                if let Some(list) = extra_incident.get_mut(&input) {
                    list.push(idx);
                } else {
                    extra_incident.insert(input.clone(), vec![idx]);
                }
                extra_edges.push(TypeFlowEdge::Cast { output: input, ty });
            }
        });
        state.queue.reserve(state.facts.len());
        state.queued.reserve(state.facts.len());
        for node in state.facts.keys() {
            if state.queued.insert(node.clone()) {
                state.queue.push_back(node.clone());
            }
        }
        (state, extra_edges, extra_incident)
    }

    fn enqueue(&mut self, name: &str) {
        if !self.queued.contains(name) {
            let owned = name.to_owned();
            self.queued.insert(owned.clone());
            self.queue.push_back(owned);
        }
    }

    fn fact(&self, name: &str) -> &TypeFact {
        self.facts.get(name).unwrap_or(&UNKNOWN_TYPE_FACT)
    }

    fn refine(&mut self, graph: &TypeFlowGraph, name: &str, mut candidate: TypeFact) -> bool {
        candidate.ty = graph.integer_viewed.restrict(name, candidate.ty);
        let current = self.fact(name);
        if graph.address_nodes.contains(name)
            && matches!(current.ty, NirType::Ptr(_))
            && !matches!(candidate.ty, NirType::Ptr(_))
        {
            return false;
        }
        // A `+` written on a pointer to a byte counts bytes. A wider element
        // type would leave the text and multiply what it reaches.
        if graph.arithmetic_operands.contains(name)
            && widens_byte_element(&current.ty, &candidate.ty, self.pointer_bits)
        {
            return false;
        }
        let Some(refined) = refine_fact(current, &candidate, self.pointer_bits) else {
            return false;
        };
        if let Some(slot) = self.facts.get_mut(name) {
            *slot = refined;
        } else {
            self.facts.insert(name.to_owned(), refined);
        }
        self.enqueue(name);
        true
    }

    fn seed_storage_relation(
        &mut self,
        graph: &TypeFlowGraph,
        pointer: &str,
        value: &str,
        access_ty: &NirType,
    ) {
        let storage_value = TypeFact {
            ty: access_ty.clone(),
            strength: EvidenceStrength::StorageWidth,
            locked: false,
        };
        let storage_pointer = TypeFact {
            ty: NirType::Ptr(Box::new(access_ty.clone())),
            strength: EvidenceStrength::StorageWidth,
            locked: false,
        };
        self.refine(graph, value, storage_value);
        if Self::safe_for_backward_refine(graph, pointer) {
            self.refine(graph, pointer, storage_pointer);
        }
    }

    fn propagate_edge(&mut self, graph: &TypeFlowGraph, edge: &TypeFlowEdge) {
        match edge {
            TypeFlowEdge::Copy { lhs, rhs } => {
                // A binding-wide COPY equality requires one value lifetime on
                // both sides. A later pointer definition of a reused source
                // must not refine an earlier scalar copy destination, just as
                // a later destination value must not refine the source.
                if Self::safe_for_backward_refine(graph, lhs)
                    && Self::safe_for_backward_refine(graph, rhs)
                {
                    let rhs_fact = self.fact(rhs).clone();
                    self.refine(
                        graph,
                        lhs,
                        TypeFact {
                            locked: false,
                            ..rhs_fact
                        },
                    );
                    let lhs_fact = self.fact(lhs).clone();
                    self.refine(
                        graph,
                        rhs,
                        TypeFact {
                            locked: false,
                            ..lhs_fact
                        },
                    );
                }
            }
            TypeFlowEdge::Load {
                pointer,
                offset,
                value,
                access_ty,
            }
            | TypeFlowEdge::Store {
                pointer,
                offset,
                value,
                access_ty,
            } => {
                if *offset == 0 {
                    self.seed_storage_relation(graph, pointer, value, access_ty);
                }
                let pointer_fact = self.fact(pointer).clone();
                let value_fact = self.fact(value).clone();
                if *offset == 0 {
                    if let NirType::Ptr(ref pointee) = pointer_fact.ty {
                        self.refine(
                            graph,
                            value,
                            TypeFact {
                                ty: pointee.as_ref().clone(),
                                // A pointer declaration constrains the access
                                // width, but a conflicting semantic value needs a
                                // cast rather than having its own type overwritten.
                                // Lock strength protects the pointer node only and
                                // must not leak across the operation edge.
                                strength: pointer_fact.strength.min(EvidenceStrength::Binding),
                                locked: false,
                            },
                        );
                    }
                } else if let NirType::Ptr(pointee) = &pointer_fact.ty {
                    if let NirType::Aggregate { fields, .. } = pointee.as_ref() {
                        if let Some(f) = fields.iter().find(|f| f.offset as i64 == *offset) {
                            self.refine(
                                graph,
                                value,
                                TypeFact {
                                    ty: f.ty.clone(),
                                    strength: pointer_fact.strength.min(EvidenceStrength::Binding),
                                    locked: false,
                                },
                            );
                        }
                    }
                }
                // `pointer == value` is the in-place pointer-chase idiom
                // (`x = *x`, reusing one temp for both the address being
                // dereferenced and the loaded result). `value_fact` above is
                // then a snapshot of `pointer`'s own pre-load fact, not an
                // independent signal -- wrapping it back onto `pointer` as
                // `Ptr(value_fact.ty)` re-derives "x is a pointer to its own
                // prior type", which never converges: each solver pass adds
                // one more `Ptr(...)` layer around the same node forever.
                if *offset == 0
                    && pointer != value
                    && Self::safe_for_backward_refine(graph, pointer)
                    && value_fact.ty != NirType::Unknown
                    && type_bits(&value_fact.ty, self.pointer_bits)
                        == type_bits(access_ty, self.pointer_bits)
                {
                    // Do not demote an aggregate pointer to a scalar pointer
                    if !matches!(
                        pointer_fact.ty,
                        NirType::Ptr(ref p) if matches!(**p, NirType::Aggregate { .. })
                    ) {
                        self.refine(
                            graph,
                            pointer,
                            TypeFact {
                                ty: NirType::Ptr(Box::new(value_fact.ty)),
                                strength: value_fact.strength.max(EvidenceStrength::Semantic),
                                locked: false,
                            },
                        );
                    }
                }
            }
            TypeFlowEdge::PointerAccess {
                pointer,
                offset,
                access_ty,
            } => {
                if *offset == 0 && Self::safe_for_backward_refine(graph, pointer) {
                    let pointer_fact = self.fact(pointer);
                    if !matches!(
                        pointer_fact.ty,
                        NirType::Ptr(ref p) if matches!(**p, NirType::Aggregate { .. })
                    ) {
                        self.refine(
                            graph,
                            pointer,
                            TypeFact {
                                ty: NirType::Ptr(Box::new(access_ty.clone())),
                                strength: EvidenceStrength::StorageWidth,
                                locked: false,
                            },
                        );
                    }
                }
            }
            TypeFlowEdge::CopyValue { output, ty } => {
                if graph.stable_locals.contains(output) {
                    self.refine(
                        graph,
                        output,
                        TypeFact {
                            ty: ty.clone(),
                            strength: EvidenceStrength::Semantic,
                            locked: false,
                        },
                    );
                }
            }
            TypeFlowEdge::Cast { output, ty } => {
                self.refine(
                    graph,
                    output,
                    TypeFact {
                        ty: ty.clone(),
                        strength: EvidenceStrength::Semantic,
                        locked: false,
                    },
                );
            }
            TypeFlowEdge::Arithmetic {
                output,
                lhs,
                rhs,
                op,
            } => {
                let lhs_fact = lhs.as_deref().map(|n| self.fact(n));
                let rhs_fact = rhs.as_deref().map(|n| self.fact(n));
                let lhs_ptr = lhs_fact
                    .as_ref()
                    .filter(|f| matches!(f.ty, NirType::Ptr(_)));
                let rhs_ptr = rhs_fact
                    .as_ref()
                    .filter(|f| matches!(f.ty, NirType::Ptr(_)));
                // Add commutes (`p + i` or `i + p`); Sub only propagates from
                // the left (`p - i = p`, mirroring C -- `i - p` isn't valid
                // pointer arithmetic, and `p - p` is an integer difference,
                // not a pointer, so bail whenever *both* sides look like
                // pointers).
                let source = match op {
                    PreHirBinaryOp::Add => lhs_ptr.or(rhs_ptr),
                    PreHirBinaryOp::Sub if rhs_ptr.is_none() => lhs_ptr,
                    _ => None,
                };
                if let Some(source) = source {
                    let source_ty = source.ty.clone();
                    let source_strength = source.strength.max(EvidenceStrength::Semantic);
                    self.refine(
                        graph,
                        output,
                        TypeFact {
                            ty: source_ty,
                            strength: source_strength,
                            locked: false,
                        },
                    );
                }
            }
        }
    }

    fn solve(
        mut self,
        graph: &TypeFlowGraph,
        extra_edges: &[TypeFlowEdge],
        extra_incident: &HashMap<String, Vec<usize>>,
    ) -> HashMap<String, TypeFact> {
        while let Some(node) = self.queue.pop_front() {
            self.queued.remove(&node);
            if let Some(indices) = graph.incident.get(&node) {
                for &edge_index in indices {
                    self.propagate_edge(graph, &graph.edges[edge_index]);
                }
            }
            if !extra_incident.is_empty()
                && let Some(indices) = extra_incident.get(&node)
            {
                for &edge_index in indices {
                    self.propagate_edge(graph, &extra_edges[edge_index]);
                }
            }
        }
        self.facts
    }
}

pub(super) fn binding_is_safe_for_backward_refine(
    name: &str,
    definition_counts: &HashMap<String, usize>,
    self_referential: &HashSet<String>,
) -> bool {
    definition_counts.get(name).copied().unwrap_or(0) <= 1 && !self_referential.contains(name)
}

fn type_bits(ty: &NirType, pointer_bits: u32) -> Option<u32> {
    match ty {
        NirType::Bool => Some(8),
        NirType::Int { bits, .. } | NirType::Float { bits } => Some(*bits),
        NirType::Ptr(_) => Some(pointer_bits),
        NirType::Aggregate { size, .. } => Some(size.saturating_mul(8)),
        NirType::Vector(shape) => Some((shape.bytes() * 8) as u32),
        NirType::Unknown => None,
    }
}

fn type_specificity(ty: &NirType) -> u8 {
    match ty {
        NirType::Unknown => 0,
        NirType::Int { signed: false, .. } => 1,
        NirType::Int { signed: true, .. } => 2,
        NirType::Float { .. } | NirType::Bool => 3,
        // Saturating: candidates are capped at MAX_PTR_NESTING_DEPTH, but a
        // seeded binding type comes from other passes and is not.
        NirType::Ptr(pointee) => type_specificity(pointee).saturating_add(4),
        NirType::Aggregate { .. } | NirType::Vector(_) => 8,
    }
}

fn compatible_width(current: &NirType, candidate: &NirType, pointer_bits: u32) -> bool {
    match (
        type_bits(current, pointer_bits),
        type_bits(candidate, pointer_bits),
    ) {
        (Some(current), Some(candidate)) => current == candidate,
        _ => true,
    }
}

/// Real C pointer types are never nested this deep; anything beyond this is
/// the solver chasing a cycle in the type-flow graph (a Load/Store edge
/// pair, or a longer multi-variable chain, feeding a node's own fact back
/// into itself and re-wrapping it each solver pass). Rejecting the update
/// once the cap is hit stops the cycle from growing further without having
/// to special-case every graph shape that can produce one.
/// Shared with `constraint.rs`, whose unifier has the same cycle hazard.
pub(super) const MAX_PTR_NESTING_DEPTH: u32 = 8;

pub(super) fn ptr_nesting_depth(ty: &NirType) -> u32 {
    match ty {
        NirType::Ptr(inner) => 1 + ptr_nesting_depth(inner),
        _ => 0,
    }
}

fn widens_byte_element(current: &NirType, candidate: &NirType, pointer_bits: u32) -> bool {
    let (NirType::Ptr(current), NirType::Ptr(candidate)) = (current, candidate) else {
        return false;
    };
    type_bits(current, pointer_bits) == Some(8)
        && type_bits(candidate, pointer_bits).is_some_and(|bits| bits > 8)
}

fn refine_fact(current: &TypeFact, candidate: &TypeFact, pointer_bits: u32) -> Option<TypeFact> {
    if current.locked || candidate.ty == NirType::Unknown {
        return None;
    }
    if ptr_nesting_depth(&candidate.ty) > MAX_PTR_NESTING_DEPTH {
        return None;
    }
    if current.ty == candidate.ty {
        if candidate.strength > current.strength {
            return Some(TypeFact {
                ty: current.ty.clone(),
                strength: candidate.strength,
                locked: current.locked,
            });
        }
        return None;
    }
    if current.ty == NirType::Unknown {
        return Some(TypeFact {
            ty: candidate.ty.clone(),
            strength: candidate.strength,
            locked: false,
        });
    }
    // Distinct vector shapes (or scalar/vector) are not interchangeable
    // merely because their storage widths happen to agree.
    if current.ty.contains_vector() || candidate.ty.contains_vector() {
        return None;
    }
    if !compatible_width(&current.ty, &candidate.ty, pointer_bits) {
        return None;
    }
    let stronger_evidence = candidate.strength > current.strength;
    // Equal evidence for a truth value and an integer of the same width means
    // the binding carries both kinds of value (`al = x == 0` on one path,
    // `al = (uchar)p` on another). The integer holds both; `bool` truncates
    // the other definition to 0/1, so it is never the more specific choice.
    let more_specific = candidate.strength == current.strength
        && match (&current.ty, &candidate.ty) {
            (NirType::Bool, NirType::Int { .. }) => true,
            (NirType::Int { .. }, NirType::Bool) => false,
            _ => type_specificity(&candidate.ty) > type_specificity(&current.ty),
        };
    (stronger_evidence || more_specific).then(|| TypeFact {
        ty: candidate.ty.clone(),
        strength: candidate.strength,
        locked: false,
    })
}

fn direct_var(expr: &PreHirExpr) -> Option<&str> {
    match expr {
        PreHirExpr::Var(name) => Some(name),
        _ => None,
    }
}

fn direct_pointer_var_and_offset(expr: &PreHirExpr) -> Option<(&str, i64)> {
    match expr {
        PreHirExpr::Var(name) => Some((name, 0)),
        PreHirExpr::Cast { expr, .. } => direct_pointer_var_and_offset(expr),
        PreHirExpr::PtrOffset { base, offset } => {
            let (name, inner_offset) = direct_pointer_var_and_offset(base)?;
            Some((name, inner_offset + offset))
        }
        _ => None,
    }
}

fn collect_assignment_edges(lhs: &PreHirLValue, rhs: &PreHirExpr, edges: &mut Vec<TypeFlowEdge>) {
    match lhs {
        PreHirLValue::Var(lhs_name) => match rhs {
            PreHirExpr::Var(rhs_name) => edges.push(TypeFlowEdge::Copy {
                lhs: lhs_name.clone(),
                rhs: rhs_name.clone(),
            }),
            PreHirExpr::Load { ptr, ty } => {
                if let Some((pointer, offset)) = direct_pointer_var_and_offset(ptr) {
                    edges.push(TypeFlowEdge::Load {
                        pointer: pointer.to_owned(),
                        offset,
                        value: lhs_name.clone(),
                        access_ty: ty.clone(),
                    });
                }
            }
            PreHirExpr::Index { base, elem_ty, .. } => {
                if let Some((pointer, offset)) = direct_pointer_var_and_offset(base) {
                    edges.push(TypeFlowEdge::Load {
                        pointer: pointer.to_owned(),
                        offset,
                        value: lhs_name.clone(),
                        access_ty: elem_ty.clone(),
                    });
                }
            }
            PreHirExpr::Cast { ty, .. } => edges.push(TypeFlowEdge::Cast {
                output: lhs_name.clone(),
                ty: ty.clone(),
            }),
            PreHirExpr::Binary {
                op: op @ (PreHirBinaryOp::Add | PreHirBinaryOp::Sub),
                lhs: bin_lhs,
                rhs: bin_rhs,
                ..
            } => {
                edges.push(TypeFlowEdge::Arithmetic {
                    output: lhs_name.clone(),
                    lhs: direct_var(bin_lhs).map(str::to_owned),
                    rhs: direct_var(bin_rhs).map(str::to_owned),
                    op: *op,
                });
                // Keep the generic width/signedness hint too, for the plain
                // (non-pointer) integer-arithmetic case: the Arithmetic edge
                // above is a no-op unless one operand resolves to a pointer,
                // and `type_specificity` already ranks Ptr above these scalar
                // hints so the two edges don't fight when both fire.
                let ty = expr_type(rhs);
                if ty != NirType::Unknown {
                    edges.push(TypeFlowEdge::Cast {
                        output: lhs_name.clone(),
                        ty,
                    });
                }
            }
            _ => {
                let ty = expr_type(rhs);
                if ty != NirType::Unknown {
                    edges.push(TypeFlowEdge::Cast {
                        output: lhs_name.clone(),
                        ty,
                    });
                }
            }
        },
        PreHirLValue::Deref { ptr, ty } => {
            if let Some((pointer, offset)) = direct_pointer_var_and_offset(ptr) {
                if let Some(value) = direct_var(rhs) {
                    edges.push(TypeFlowEdge::Store {
                        pointer: pointer.to_owned(),
                        offset,
                        value: value.to_owned(),
                        access_ty: ty.clone(),
                    });
                } else {
                    edges.push(TypeFlowEdge::PointerAccess {
                        pointer: pointer.to_owned(),
                        offset,
                        access_ty: ty.clone(),
                    });
                }
            }
        }
        PreHirLValue::Index { base, elem_ty, .. } => {
            if let Some((pointer, offset)) = direct_pointer_var_and_offset(base) {
                if let Some(value) = direct_var(rhs) {
                    edges.push(TypeFlowEdge::Store {
                        pointer: pointer.to_owned(),
                        offset,
                        value: value.to_owned(),
                        access_ty: elem_ty.clone(),
                    });
                } else {
                    edges.push(TypeFlowEdge::PointerAccess {
                        pointer: pointer.to_owned(),
                        offset,
                        access_ty: elem_ty.clone(),
                    });
                }
            }
        }
        PreHirLValue::FieldAccess { .. } => {}
    }
}

fn collect_edges(stmts: &[PreHirStmt], edges: &mut Vec<TypeFlowEdge>) {
    for pair in stmts.windows(2) {
        if let (
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(carrier),
                rhs: PreHirExpr::Call { ty, .. },
                ..
            },
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(output),
                rhs: PreHirExpr::Var(source),
                ..
            },
        ) = (&pair[0], &pair[1])
        {
            if carrier == source && matches!(ty, NirType::Ptr(_)) {
                edges.push(TypeFlowEdge::CopyValue {
                    output: output.clone(),
                    ty: ty.clone(),
                });
            }
        }
    }
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => collect_assignment_edges(lhs, rhs, edges),
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => collect_edges(body, edges),
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    collect_edges(std::slice::from_ref(init.as_ref()), edges);
                }
                if let Some(update) = update {
                    collect_edges(std::slice::from_ref(update.as_ref()), edges);
                }
                collect_edges(body, edges);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_edges(then_body, edges);
                collect_edges(else_body, edges);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_edges(&case.body, edges);
                }
                collect_edges(default, edges);
            }
            _ => {}
        }
    }
}

pub(super) fn collect_definition_counts(stmts: &[PreHirStmt], counts: &mut HashMap<String, usize>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } => *counts.entry(name.clone()).or_default() += 1,
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => collect_definition_counts(body, counts),
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    collect_definition_counts(std::slice::from_ref(init.as_ref()), counts);
                }
                if let Some(update) = update {
                    collect_definition_counts(std::slice::from_ref(update.as_ref()), counts);
                }
                collect_definition_counts(body, counts);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_definition_counts(then_body, counts);
                collect_definition_counts(else_body, counts);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_definition_counts(&case.body, counts);
                }
                collect_definition_counts(default, counts);
            }
            _ => {}
        }
    }
}

/// Names assigned from an expression that (recursively) reads their own
/// current value -- `p = p->next`, `x = *(x + 8)`, `n = f(n)` -- the
/// loop-carried-cursor idiom. `collect_definition_counts` sees exactly one
/// `Assign` node for these (the statement is textually written once, even
/// though it executes with a new value on every loop iteration it's
/// embedded in), so def-count alone can't distinguish this from a genuinely
/// single-valued binding. Treated the same as a multi-def name by every
/// backward-refine guard in this module.
pub(super) fn collect_self_referential_bindings(stmts: &[PreHirStmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } if expr_mentions_var(rhs, name) => {
                out.insert(name.clone());
            }
            _ => {}
        }
        match stmt {
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => collect_self_referential_bindings(body, out),
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    collect_self_referential_bindings(std::slice::from_ref(init.as_ref()), out);
                }
                if let Some(update) = update {
                    collect_self_referential_bindings(std::slice::from_ref(update.as_ref()), out);
                }
                collect_self_referential_bindings(body, out);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_self_referential_bindings(then_body, out);
                collect_self_referential_bindings(else_body, out);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_self_referential_bindings(&case.body, out);
                }
                collect_self_referential_bindings(default, out);
            }
            _ => {}
        }
    }
}

fn expr_mentions_var(expr: &PreHirExpr, name: &str) -> bool {
    match expr {
        PreHirExpr::Var(v) => v == name,
        PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => expr_mentions_var(expr, name),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            expr_mentions_var(lhs, name) || expr_mentions_var(rhs, name)
        }
        PreHirExpr::Index { base, index, .. } => {
            expr_mentions_var(base, name) || expr_mentions_var(index, name)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_mentions_var(cond, name)
                || expr_mentions_var(then_expr, name)
                || expr_mentions_var(else_expr, name)
        }
        PreHirExpr::Call { args, .. } => args.iter().any(|arg| expr_mentions_var(arg, name)),
    }
}

pub use fission_midend_core::operand_metatypes::{
    set_operand_metatype_names, snapshot_operand_metatype_names,
};

pub(super) fn apply_type_flow_pass(func: &mut PreHirFunction) -> bool {
    let graph = TypeFlowGraph::build(func);
    apply_type_flow_pass_with_graph(func, &graph)
}

pub(super) fn apply_type_flow_pass_with_graph(
    func: &mut PreHirFunction,
    graph: &TypeFlowGraph,
) -> bool {
    let (state, extra_edges, extra_incident) = TypeFlowState::from_function_and_graph(func, graph);
    let solved = state.solve(graph, &extra_edges, &extra_incident);
    let mut changed = false;
    for binding in func.params.iter_mut().chain(func.locals.iter_mut()) {
        let Some(fact) = solved.get(&binding.name) else {
            continue;
        };
        if binding.surface_type_name.is_none()
            && fact.ty != NirType::Unknown
            && binding.ty != fact.ty
        {
            binding.ty = fact.ty.clone();
            changed = true;
        }
    }
    changed
}

/// Definition-role evidence for consumers of TypeFlow's operation-local COPY
/// proof. Keep lifetime, escape, width and lock admission in this owner.
pub(super) fn pointer_copy_value_definitions(func: &PreHirFunction) -> HashSet<String> {
    let graph = TypeFlowGraph::build(func);
    pointer_copy_value_definitions_with_graph(func, &graph)
}

pub(super) fn pointer_copy_value_definitions_with_graph(
    func: &PreHirFunction,
    graph: &TypeFlowGraph,
) -> HashSet<String> {
    if !graph.has_copy_value || graph.stable_locals.is_empty() {
        return HashSet::default();
    }
    let pointer_bits = if func.is_64bit { 64 } else { 32 };
    let mut initial_facts: HashMap<&str, (&NirType, bool)> = HashMap::default();
    for binding in func.params.iter().chain(func.locals.iter()) {
        if graph.stable_locals.contains(&binding.name) {
            initial_facts.insert(
                binding.name.as_str(),
                (&binding.ty, binding.surface_type_name.is_some()),
            );
        }
    }
    graph
        .edges
        .iter()
        .filter_map(|edge| {
            let TypeFlowEdge::CopyValue { output, ty } = edge else {
                return None;
            };
            if !graph.stable_locals.contains(output) {
                return None;
            }
            let (fact_ty, locked) = initial_facts
                .get(output.as_str())
                .copied()
                .unwrap_or((&NirType::Unknown, false));
            (!locked && compatible_width(fact_ty, ty, pointer_bits)).then(|| output.clone())
        })
        .collect()
}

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

    fn function(
        params: Vec<PreHirBinding>,
        locals: Vec<PreHirBinding>,
        body: Vec<PreHirStmt>,
    ) -> PreHirFunction {
        PreHirFunction {
            name: "type_flow".to_owned(),
            params,
            locals,
            body,
            is_64bit: true,
            ..Default::default()
        }
    }

    /// musl `memchr`: the low lane of the scan pointer is also where
    /// `setz al` leaves a truth value. Both definitions are equal evidence;
    /// whichever the solver saw first, the lane stays a byte, because a `bool`
    /// declaration truncated the pointer's low byte to 0 or 1.
    #[test]
    fn a_binding_defined_as_both_a_truth_value_and_a_byte_stays_a_byte() {
        let byte = NirType::Int {
            bits: 8,
            signed: false,
        };
        let word = NirType::Int {
            bits: 64,
            signed: false,
        };
        let truth = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("lane".into()),
            rhs: PreHirExpr::Binary {
                op: PreHirBinaryOp::Eq,
                lhs: Box::new(PreHirExpr::Var("x".into())),
                rhs: Box::new(PreHirExpr::Const(0, word.clone())),
                ty: NirType::Bool,
            },
        };
        let low_byte = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("lane".into()),
            rhs: PreHirExpr::Cast {
                ty: byte.clone(),
                expr: Box::new(PreHirExpr::Var("x".into())),
            },
        };
        for body in [vec![truth.clone(), low_byte.clone()], vec![low_byte, truth]] {
            let mut func = function(
                vec![],
                vec![
                    binding("x", word.clone(), NirBindingOrigin::Temp),
                    binding("lane", byte.clone(), NirBindingOrigin::Temp),
                ],
                body,
            );
            apply_type_flow_pass(&mut func);
            let lane = func.locals.iter().find(|b| b.name == "lane").unwrap();
            assert_eq!(lane.ty, byte, "{:?}", func.body);
        }
    }

    fn copy_lifetime_fixture(source_update: PreHirStmt) -> PreHirFunction {
        let word = NirType::Int {
            bits: 64,
            signed: false,
        };
        let scalar = NirType::Int {
            bits: 32,
            signed: true,
        };
        function(
            vec![],
            vec![
                binding("carrier", word.clone(), NirBindingOrigin::Temp),
                binding("saved", scalar, NirBindingOrigin::Temp),
            ],
            vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("carrier".into()),
                    rhs: PreHirExpr::Const(0, word),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("saved".into()),
                    rhs: PreHirExpr::Var("carrier".into()),
                },
                source_update,
            ],
        )
    }

    fn operation_copy_fixture() -> PreHirFunction {
        let word = NirType::Int {
            bits: 64,
            signed: false,
        };
        function(
            vec![],
            vec![
                binding("carrier", word.clone(), NirBindingOrigin::Temp),
                binding("saved", word.clone(), NirBindingOrigin::Temp),
            ],
            vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("carrier".into()),
                    rhs: PreHirExpr::Call {
                        origin: None,
                        target: "produce_pointer".into(),
                        args: vec![],
                        ty: NirType::Ptr(Box::new(NirType::Unknown)),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("saved".into()),
                    rhs: PreHirExpr::Var("carrier".into()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("carrier".into()),
                    rhs: PreHirExpr::Const(1, word),
                },
            ],
        )
    }

    fn entry_use_fixture(bits: u32) -> PreHirFunction {
        let word = NirType::Int {
            bits,
            signed: false,
        };
        let byte_pointer = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        let mut func = function(
            vec![
                binding("input", word.clone(), NirBindingOrigin::ParamIndex(0)),
                binding("bound", byte_pointer, NirBindingOrigin::ParamIndex(1)),
            ],
            vec![
                binding("carrier", word.clone(), NirBindingOrigin::Temp),
                binding("peer", word.clone(), NirBindingOrigin::Temp),
            ],
            vec![
                entry_copy("carrier", "input"),
                entry_copy("peer", "bound"),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: entry_relation("carrier", "peer"),
                    then_body: vec![].into(),
                    else_body: vec![].into(),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("carrier".into()),
                    rhs: PreHirExpr::Const(7, word),
                },
            ],
        );
        func.is_64bit = bits == 64;
        func
    }

    fn entry_copy(lhs: &str, rhs: &str) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(lhs.into()),
            rhs: PreHirExpr::Var(rhs.into()),
        }
    }

    fn entry_relation(lhs: &str, rhs: &str) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Lt,
            lhs: Box::new(PreHirExpr::Var(lhs.into())),
            rhs: Box::new(PreHirExpr::Var(rhs.into())),
            ty: NirType::Bool,
        }
    }

    #[test]
    fn entry_use_comparison_preserves_value_before_carrier_reuse_and_converges() {
        for bits in [32, 64] {
            let mut func = entry_use_fixture(bits);
            let body = func.body.clone();
            assert!(apply_type_flow_pass(&mut func));
            assert_eq!(func.params[0].ty, func.params[1].ty);
            assert_eq!(func.body, body);
            assert!(!apply_type_flow_pass(&mut func));
            let mut nested = entry_use_fixture(bits);
            nested.body = vec![PreHirStmt::Block(nested.body.into())];
            apply_type_flow_pass(&mut nested);
            assert_eq!(nested.params[0].ty, func.params[0].ty);
        }
    }

    #[test]
    fn entry_use_address_is_not_the_loaded_value() {
        let mut func = entry_use_fixture(64);
        let word = NirType::Int {
            bits: 64,
            signed: false,
        };
        let byte = NirType::Int {
            bits: 8,
            signed: false,
        };
        func.body = vec![
            entry_copy("carrier", "input"),
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Var("carrier".into())),
                    ty: byte.clone(),
                },
                rhs: PreHirExpr::Const(0, byte.clone()),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("carrier".into()),
                rhs: PreHirExpr::Const(0, word.clone()),
            },
        ];
        apply_type_flow_pass(&mut func);
        assert_eq!(func.params[0].ty, NirType::Ptr(Box::new(byte.clone())));
        // A load returns a new word. A later dereference of that loaded word
        // must not add a second pointee to the original address.
        let mut loaded = entry_use_fixture(64);
        loaded.body = vec![
            entry_copy("carrier", "input"),
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("carrier".into()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("carrier".into())),
                    ty: word.clone(),
                },
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Var("carrier".into())),
                    ty: byte,
                },
                rhs: PreHirExpr::Const(0, word.clone()),
            },
        ];
        apply_type_flow_pass(&mut loaded);
        assert_eq!(loaded.params[0].ty, NirType::Ptr(Box::new(word)));
    }

    #[test]
    fn entry_use_declines_kills_and_region_boundaries() {
        let barriers = vec![
            PreHirStmt::Label("join".into()),
            PreHirStmt::Goto("target".into()),
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("condition".into()),
                then_body: vec![].into(),
                else_body: vec![].into(),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("carrier".into()),
                rhs: PreHirExpr::Const(
                    0,
                    NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                ),
            },
        ];
        for barrier in barriers {
            let mut func = entry_use_fixture(64);
            let original = func.params[0].ty.clone();
            func.body.insert(2, barrier);
            apply_type_flow_pass(&mut func);
            assert_eq!(func.params[0].ty, original);
        }
        let mut looped = entry_use_fixture(64);
        let condition = entry_relation("carrier", "peer");
        looped.body = vec![
            entry_copy("carrier", "input"),
            entry_copy("peer", "bound"),
            PreHirStmt::While {
                origin: Default::default(),
                cond: condition,
                body: vec![].into(),
            },
        ];
        let original = looped.params[0].ty.clone();
        apply_type_flow_pass(&mut looped);
        assert_eq!(looped.params[0].ty, original);
    }

    #[test]
    fn entry_use_declines_locks_width_metatypes_writes_and_escape() {
        for mode in 0..6 {
            let mut func = entry_use_fixture(64);
            let mut metatypes = HashSet::default();
            match mode {
                0 => func.params[0].surface_type_name = Some("uintptr_t".into()),
                1 => {
                    func.params[0].ty = NirType::Int {
                        bits: 32,
                        signed: false,
                    }
                }
                2 => {
                    metatypes.insert("input".into());
                }
                3 => func.body.push(entry_copy("input", "carrier")),
                4 => func.body.push(PreHirStmt::Expr(
                    PreHirExpr::AddressOfLocal("input".into()),
                    Default::default(),
                )),
                _ => func.body.insert(
                    1,
                    PreHirStmt::Expr(
                        PreHirExpr::AddressOfLocal("carrier".into()),
                        Default::default(),
                    ),
                ),
            }
            let mut definitions = HashMap::default();
            collect_definition_counts(&func.body, &mut definitions);
            assert!(
                entry_value_types::pointer_input_uses(&func, &definitions, &metatypes).is_empty()
            );
        }
    }

    #[test]
    fn entry_use_declines_scalar_operations_and_conflicting_pointees() {
        for expr in [
            PreHirExpr::Cast {
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
                expr: Box::new(PreHirExpr::Var("input".into())),
            },
            PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs: Box::new(PreHirExpr::Var("input".into())),
                rhs: Box::new(PreHirExpr::Const(
                    1,
                    NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                )),
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
            },
        ] {
            let mut func = entry_use_fixture(64);
            let original = func.params[0].ty.clone();
            func.body.push(PreHirStmt::Expr(expr, Default::default()));
            apply_type_flow_pass(&mut func);
            assert_eq!(func.params[0].ty, original);
        }
        let mut conflicting = entry_use_fixture(64);
        conflicting.body.push(PreHirStmt::Expr(
            PreHirExpr::Load {
                ptr: Box::new(PreHirExpr::Var("input".into())),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
            },
            Default::default(),
        ));
        let mut definitions = HashMap::default();
        collect_definition_counts(&conflicting.body, &mut definitions);
        assert!(
            entry_value_types::pointer_input_uses(&conflicting, &definitions, &HashSet::default())
                .is_empty()
        );
    }

    #[test]
    fn operation_copy_preserves_pointer_value_before_carrier_reuse() {
        let mut func = operation_copy_fixture();
        for _ in 0..4 {
            apply_type_flow_pass(&mut func);
        }
        assert_eq!(func.locals[1].ty, NirType::Ptr(Box::new(NirType::Unknown)));
        // Also inside a nested statement list, with no cross-boundary proof.
        let mut nested = operation_copy_fixture();
        nested.body = vec![PreHirStmt::Block(std::mem::take(&mut nested.body).into())];
        apply_type_flow_pass(&mut nested);
        assert_eq!(nested.locals[1].ty, func.locals[1].ty);
    }

    #[test]
    fn operation_copy_does_not_cross_statement_or_control_boundaries() {
        let barriers = vec![
            PreHirStmt::Label("join".into()),
            PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: "unknown_effect".into(),
                    args: vec![],
                    ty: NirType::Unknown,
                },
                Default::default(),
            ),
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("condition".into()),
                then_body: vec![].into(),
                else_body: vec![].into(),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("carrier".into()),
                rhs: PreHirExpr::Const(
                    1,
                    NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                ),
            },
        ];
        for barrier in barriers {
            let mut func = operation_copy_fixture();
            func.body.insert(1, barrier);
            apply_type_flow_pass(&mut func);
            assert!(!matches!(func.locals[1].ty, NirType::Ptr(_)));
        }
    }

    #[test]
    fn operation_copy_requires_stable_unexposed_local() {
        for case in 0..7 {
            let mut func = operation_copy_fixture();
            match case {
                0 => func.body.push(PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("saved".into()),
                    rhs: PreHirExpr::Const(1, func.locals[1].ty.clone()),
                }),
                1 => func.body.push(PreHirStmt::Expr(
                    PreHirExpr::AddressOfLocal("saved".into()),
                    Default::default(),
                )),
                2 => {
                    func.locals[1].initializer =
                        Some(PreHirExpr::Const(1, func.locals[1].ty.clone()))
                }
                3 => {
                    let saved = func.locals.remove(1);
                    func.params.push(saved);
                }
                4 => func.locals[1].surface_type_name = Some("size_t".into()),
                5 => {
                    func.locals[1].ty = NirType::Int {
                        bits: 32,
                        signed: false,
                    }
                }
                6 => {
                    func.body[1] = PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("carrier".into()),
                        rhs: PreHirExpr::Var("carrier".into()),
                    }
                }
                _ => unreachable!(),
            }
            apply_type_flow_pass(&mut func);
            let saved = func
                .locals
                .iter()
                .chain(func.params.iter())
                .find(|b| b.name == "saved")
                .unwrap();
            assert!(!matches!(saved.ty, NirType::Ptr(_)), "case {case}");
        }
    }

    #[test]
    fn operation_copy_does_not_treat_scalar_call_width_as_pointer_evidence() {
        let mut func = operation_copy_fixture();
        let PreHirStmt::Assign {
            rhs: PreHirExpr::Call { ty, .. },
            ..
        } = &mut func.body[0]
        else {
            unreachable!()
        };
        *ty = NirType::Unknown;
        apply_type_flow_pass(&mut func);
        assert!(!matches!(func.locals[1].ty, NirType::Ptr(_)));
    }

    #[test]
    fn copy_lifetime_does_not_forward_later_pointer_result() {
        let mut func = copy_lifetime_fixture(PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("carrier".into()),
            rhs: PreHirExpr::Call {
                origin: None,
                target: "produce_pointer".into(),
                args: vec![],
                ty: NirType::Ptr(Box::new(NirType::Unknown)),
            },
        });
        for _ in 0..4 {
            apply_type_flow_pass(&mut func);
        }
        assert_eq!(
            func.locals[1].ty,
            NirType::Int {
                bits: 32,
                signed: true
            }
        );
    }

    #[test]
    fn copy_lifetime_counts_nested_source_redefinition() {
        let mut func = copy_lifetime_fixture(PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("condition".into()),
            then_body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("carrier".into()),
                rhs: PreHirExpr::AddressOfGlobal("object".into()),
            }]
            .into(),
            else_body: vec![].into(),
        });
        apply_type_flow_pass(&mut func);
        assert!(!matches!(func.locals[1].ty, NirType::Ptr(_)));
    }

    #[test]
    fn copy_lifetime_keeps_explicit_pointer_cast_evidence() {
        let mut func = copy_lifetime_fixture(PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("carrier".into()),
            rhs: PreHirExpr::Call {
                origin: None,
                target: "produce_pointer".into(),
                args: vec![],
                ty: NirType::Ptr(Box::new(NirType::Unknown)),
            },
        });
        let pointer = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        // The explicit pointer cast has machine-word storage width.
        func.locals[1].ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        func.body[1] = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("saved".into()),
            rhs: PreHirExpr::Cast {
                ty: pointer.clone(),
                expr: Box::new(PreHirExpr::Var("carrier".into())),
            },
        };
        apply_type_flow_pass(&mut func);
        assert_eq!(func.locals[1].ty, pointer);
    }

    #[test]
    fn copy_lifetime_does_not_forward_self_referential_source() {
        let pointer = NirType::Ptr(Box::new(NirType::Int {
            bits: 32,
            signed: false,
        }));
        let scalar = NirType::Int {
            bits: 32,
            signed: true,
        };
        let mut func = function(
            vec![],
            vec![
                binding("carrier", pointer.clone(), NirBindingOrigin::Temp),
                binding("saved", scalar.clone(), NirBindingOrigin::Temp),
            ],
            vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("saved".into()),
                    rhs: PreHirExpr::Var("carrier".into()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("carrier".into()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("carrier".into())),
                        ty: pointer,
                    },
                },
            ],
        );
        apply_type_flow_pass(&mut func);
        assert_eq!(func.locals[1].ty, scalar);
    }

    #[test]
    fn semantic_store_refines_long_pointer_alias_chain_without_round_cap() {
        let uint = NirType::Int {
            bits: 32,
            signed: false,
        };
        let float = NirType::Float { bits: 32 };
        let uint_ptr = NirType::Ptr(Box::new(uint.clone()));
        let mut locals = (0..8)
            .map(|index| {
                binding(
                    &format!("alias_{index}"),
                    uint_ptr.clone(),
                    NirBindingOrigin::Temp,
                )
            })
            .collect::<Vec<_>>();
        locals.push(binding("value", float.clone(), NirBindingOrigin::Temp));
        let mut body = vec![PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("alias_0".to_owned()),
            rhs: PreHirExpr::Var("out".to_owned()),
        }];
        for index in 1..8 {
            body.push(PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var(format!("alias_{index}")),
                rhs: PreHirExpr::Var(format!("alias_{}", index - 1)),
            });
        }
        body.push(PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::Var("alias_7".to_owned())),
                ty: uint,
            },
            rhs: PreHirExpr::Var("value".to_owned()),
        });
        let mut func = function(
            vec![binding("out", uint_ptr, NirBindingOrigin::ParamIndex(0))],
            locals,
            body,
        );

        assert!(apply_type_flow_pass(&mut func));
        let expected = NirType::Ptr(Box::new(float));
        assert_eq!(func.params[0].ty, expected);
        assert!(
            func.locals
                .iter()
                .filter(|binding| binding.name.starts_with("alias_"))
                .all(|binding| binding.ty == expected)
        );
    }

    #[test]
    fn refine_fact_rejects_pointer_nesting_beyond_cap() {
        let mut deep = NirType::Unknown;
        for _ in 0..(MAX_PTR_NESTING_DEPTH + 2) {
            deep = NirType::Ptr(Box::new(deep));
        }
        let current = TypeFact::unknown();
        let candidate = TypeFact {
            ty: deep,
            strength: EvidenceStrength::Semantic,
            locked: false,
        };
        assert!(refine_fact(&current, &candidate, 64).is_none());
    }

    #[test]
    fn apply_type_flow_pass_does_not_grow_pointer_depth_on_self_referential_load() {
        // `x = *x`: reuses one temp for both the address being dereferenced
        // and the loaded result (the in-place pointer-chase idiom). Before
        // the fix, each solver pass re-derived "x is a pointer to its own
        // prior type" and wrapped another `Ptr(...)` layer around it,
        // growing without bound across repeated fixed-point rounds.
        let int32 = NirType::Int {
            bits: 32,
            signed: false,
        };
        let ptr_int32 = NirType::Ptr(Box::new(int32));
        let mut func = function(
            vec![],
            vec![binding("x", ptr_int32.clone(), NirBindingOrigin::Temp)],
            vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".to_owned()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("x".to_owned())),
                    ty: ptr_int32,
                },
            }],
        );

        for _ in 0..20 {
            apply_type_flow_pass(&mut func);
        }

        assert!(
            ptr_nesting_depth(&func.locals[0].ty) <= MAX_PTR_NESTING_DEPTH,
            "x grew to {:?}",
            func.locals[0].ty
        );
    }

    #[test]
    fn load_propagates_pointer_pointee_to_value() {
        let signed = NirType::Int {
            bits: 32,
            signed: true,
        };
        let mut func = function(
            vec![binding(
                "input",
                NirType::Ptr(Box::new(signed.clone())),
                NirBindingOrigin::ParamIndex(0),
            )],
            vec![binding("value", NirType::Unknown, NirBindingOrigin::Temp)],
            vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("value".to_owned()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("input".to_owned())),
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                },
            }],
        );

        assert!(apply_type_flow_pass(&mut func));
        assert_eq!(func.locals[0].ty, signed);
    }

    #[test]
    fn store_transfer_is_generic_for_pointer_values() {
        let uint64 = NirType::Int {
            bits: 64,
            signed: false,
        };
        let value_ty = NirType::Ptr(Box::new(NirType::Int {
            bits: 32,
            signed: true,
        }));
        let mut func = function(
            vec![binding(
                "out",
                NirType::Ptr(Box::new(uint64.clone())),
                NirBindingOrigin::ParamIndex(0),
            )],
            vec![binding("value", value_ty.clone(), NirBindingOrigin::Temp)],
            vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Var("out".to_owned())),
                    ty: uint64,
                },
                rhs: PreHirExpr::Var("value".to_owned()),
            }],
        );

        assert!(apply_type_flow_pass(&mut func));
        assert_eq!(func.params[0].ty, NirType::Ptr(Box::new(value_ty)));
    }

    /// Arithmetic on a byte pointer counts bytes. A four-byte store through
    /// the pointer says nothing about the units of a `+` already written on
    /// it: under a four-byte element the same text reaches four times as far.
    #[test]
    fn a_byte_pointer_with_written_arithmetic_keeps_its_element_width() {
        let byte_ptr = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        let word = NirType::Int {
            bits: 32,
            signed: true,
        };
        let element = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("element".to_owned()),
            rhs: PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var("base".to_owned())),
                rhs: Box::new(PreHirExpr::Const(4, word.clone())),
                ty: byte_ptr.clone(),
            },
        };
        let store = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::Var("base".to_owned())),
                ty: word.clone(),
            },
            rhs: PreHirExpr::Var("value".to_owned()),
        };
        // The same `+` inside a loop condition, where no assignment names it.
        let looped = PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Binary {
                op: PreHirBinaryOp::Ne,
                lhs: Box::new(PreHirExpr::Var("element".to_owned())),
                rhs: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("base".to_owned())),
                    rhs: Box::new(PreHirExpr::Const(4, word.clone())),
                    ty: byte_ptr.clone(),
                }),
                ty: NirType::Bool,
            },
            body: std::rc::Rc::new(vec![store.clone()]),
        };
        for body in [vec![element, store], vec![looped]] {
            let mut func = function(
                vec![binding(
                    "base",
                    byte_ptr.clone(),
                    NirBindingOrigin::ParamIndex(0),
                )],
                vec![
                    binding("element", byte_ptr.clone(), NirBindingOrigin::Temp),
                    binding("value", word.clone(), NirBindingOrigin::Temp),
                ],
                body,
            );

            apply_type_flow_pass(&mut func);

            assert_eq!(func.params[0].ty, byte_ptr, "{:?}", func.body);
        }
    }

    #[test]
    fn surface_locked_binding_is_not_overwritten() {
        let mut out = binding(
            "out",
            NirType::Ptr(Box::new(NirType::Int {
                bits: 32,
                signed: false,
            })),
            NirBindingOrigin::ParamIndex(0),
        );
        out.surface_type_name = Some("DWORD *".to_owned());
        let mut func = function(
            vec![out],
            vec![binding(
                "value",
                NirType::Float { bits: 32 },
                NirBindingOrigin::Temp,
            )],
            vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Var("out".to_owned())),
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                },
                rhs: PreHirExpr::Var("value".to_owned()),
            }],
        );

        assert!(!apply_type_flow_pass(&mut func));
        assert_eq!(func.params[0].surface_type_name.as_deref(), Some("DWORD *"));
        assert!(matches!(
            func.params[0].ty,
            NirType::Ptr(ref pointee)
                if matches!(pointee.as_ref(), NirType::Int { bits: 32, signed: false })
        ));
    }

    #[test]
    fn multi_definition_copy_does_not_back_propagate_later_scalar_result() {
        let float_ptr = NirType::Ptr(Box::new(NirType::Float { bits: 32 }));
        let uint64 = NirType::Int {
            bits: 64,
            signed: false,
        };
        let mut func = function(
            vec![binding(
                "input",
                float_ptr.clone(),
                NirBindingOrigin::ParamIndex(0),
            )],
            vec![binding("reuse", uint64.clone(), NirBindingOrigin::Temp)],
            vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("reuse".to_owned()),
                    rhs: PreHirExpr::Var("input".to_owned()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("reuse".to_owned()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Const(1, uint64.clone())),
                        rhs: Box::new(PreHirExpr::Const(2, uint64.clone())),
                        ty: uint64,
                    },
                },
            ],
        );

        assert!(!apply_type_flow_pass(&mut func));
        assert_eq!(func.params[0].ty, float_ptr);
    }

    #[test]
    fn offset_load_does_not_demote_aggregate_pointer_to_scalar() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let struct_ty = NirType::Aggregate {
            size: 32,
            fields: vec![
                StructField {
                    offset: 0,
                    ty: u32_ty.clone(),
                    name: "field_0".into(),
                },
                StructField {
                    offset: 16,
                    ty: u32_ty.clone(),
                    name: "field_10".into(),
                },
            ],
        };
        let struct_ptr = NirType::Ptr(Box::new(struct_ty));

        let mut func = function(
            vec![binding(
                "ptr",
                struct_ptr.clone(),
                NirBindingOrigin::ParamIndex(0),
            )],
            vec![binding("val", NirType::Unknown, NirBindingOrigin::Temp)],
            vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("val".to_owned()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::PtrOffset {
                        base: Box::new(PreHirExpr::Var("ptr".to_owned())),
                        offset: 16,
                    }),
                    ty: u32_ty.clone(),
                },
            }],
        );

        apply_type_flow_pass(&mut func);
        assert_eq!(
            func.params[0].ty, struct_ptr,
            "loading at offset 16 must not demote struct pointer to scalar u32*"
        );
        assert_eq!(
            func.locals[0].ty, u32_ty,
            "loaded value should inherit field type at offset 16"
        );
    }
}
