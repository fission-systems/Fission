//! Emitted identities for complete scalar phi storage. Heritage owns the
//! values; this plan owns only their names and placement of edge copies.
use super::expr::binary_op_folds_to_constant_zero;
use super::state::BuilderCacheMap;
use super::*;
use fission_midend_core::ir::SSA_ENTRY_PREDECESSOR;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// The register space a lift numbers a register model's space id into.
///
/// The ABI's return register is spelled by the register model, which lists the
/// legacy `REGISTER_SPACE_ID` first for x86, while a lift numbers its registers
/// in `RUST_SLEIGH_REGISTER_SPACE_ID`. Only that one legacy id is translated:
/// space ids are per-`.sla` indices (another architecture's `sysreg` or `csreg`
/// space shares offsets with its general registers), so no other pair of ids is
/// ever treated as the same file.
fn lift_register_space(model_space: u64) -> u64 {
    if model_space == REGISTER_SPACE_ID {
        RUST_SLEIGH_REGISTER_SPACE_ID
    } else {
        model_space
    }
}

/// Values reaching an operation input through the existing phi-copy graph.
///
/// `reads_nothing(block, op)` names operations that lowering folds to a
/// constant: their inputs are not operand uses (#1986), here or through a phi.
fn operand_live_values(
    ssa: &NirScalarSsa,
    reads_nothing: &dyn Fn(u32, u32) -> bool,
) -> BTreeSet<SsaValueId> {
    if ssa.phis.values().all(Vec::is_empty) {
        return BTreeSet::new();
    }
    let mut live = ssa
        .operation_inputs
        .iter()
        .filter(|(site, _)| !reads_nothing(site.block, site.op))
        .flat_map(|(_, pieces)| pieces)
        .map(|piece| piece.value)
        .collect::<BTreeSet<_>>();
    let mut predecessors = BTreeMap::<SsaValueId, Vec<SsaValueId>>::new();
    for copy in &ssa.out_of_ssa_copies {
        predecessors
            .entry(copy.destination)
            .or_default()
            .push(copy.source);
    }
    let mut pending = live.iter().copied().collect::<VecDeque<_>>();
    while let Some(value) = pending.pop_front() {
        if let Some(sources) = predecessors.get(&value) {
            for &source in sources {
                if live.insert(source) {
                    pending.push_back(source);
                }
            }
        }
    }
    live
}

/// What admission asks about the whole function. The answers are the same
/// for every storage and for both readings of the return register, so one
/// preparation asks each once.
struct SsaAdmissionFacts<'p> {
    /// Values reaching an operation input (`operand_live_values`).
    operand_live: BTreeSet<SsaValueId>,
    /// The target operand of every indirect branch.
    indirect_targets: Vec<&'p Varnode>,
    /// Whether some call clobbers ABI slots; asked by the first storage that
    /// gets that far.
    has_calls: std::cell::OnceCell<bool>,
    /// The accesses at an offset the convention leaves unaffected, as
    /// `(space, offset, size)`, each once; asked when there are calls.
    unaffected_accesses: std::cell::OnceCell<Vec<(u64, u64, u32)>>,
}

impl SsaAdmissionFacts<'_> {
    /// Whether an indirect branch reads its target from a register that
    /// overlaps `storage`.
    fn branches_through(&self, storage: SsaStorageKey) -> bool {
        self.indirect_targets.iter().any(|target| {
            target.space_id == storage.space_id
                && target.offset < storage.offset + u64::from(storage.size)
                && storage.offset < target.offset + u64::from(target.size)
        })
    }
}

/// The storages the pieces of one access name, joined to a fixpoint: every
/// access that holds a member of `storages` adds all its pieces.
///
/// This is what `SsaStorageFamilies::admit_whole` replaces; it stays as the
/// statement of what that must compute.
#[cfg(any(test, debug_assertions))]
fn admit_whole_accesses_by_fixpoint(ssa: &NirScalarSsa, storages: &mut BTreeSet<SsaStorageKey>) {
    loop {
        let old = storages.len();
        for pieces in ssa
            .operation_inputs
            .values()
            .chain(ssa.operation_outputs.values())
        {
            if pieces
                .iter()
                .any(|piece| storages.contains(&ssa.values[piece.value.0 as usize].storage))
            {
                storages.extend(
                    pieces
                        .iter()
                        .map(|piece| ssa.values[piece.value.0 as usize].storage),
                );
            }
        }
        if old == storages.len() {
            break;
        }
    }
}

/// Every access that holds a storage outside `storages` removes all its
/// pieces, to a fixpoint. What `SsaStorageFamilies::drop_incomplete`
/// replaces.
#[cfg(any(test, debug_assertions))]
fn drop_incomplete_accesses_by_fixpoint(
    ssa: &NirScalarSsa,
    storages: &mut BTreeSet<SsaStorageKey>,
) {
    loop {
        let old = storages.len();
        for pieces in ssa
            .operation_inputs
            .values()
            .chain(ssa.operation_outputs.values())
        {
            if pieces
                .iter()
                .any(|piece| !storages.contains(&ssa.values[piece.value.0 as usize].storage))
            {
                for piece in pieces {
                    storages.remove(&ssa.values[piece.value.0 as usize].storage);
                }
            }
        }
        if old == storages.len() {
            break;
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct SsaEmissionPlan {
    /// Set on the copy that asks whether a plan is admitted when no named
    /// load is assigned (`plans_without_named_loads`).
    pub(super) without_named_loads: bool,
    pub bindings: BTreeMap<SsaValueId, String>,
    pub storages: BTreeSet<SsaStorageKey>,
    pub copies: BTreeMap<(usize, usize), Vec<SsaOutOfSsaCopy>>,
    pub(super) operation_bindings: BTreeMap<SsaOpSite, String>,
    entry_values: BTreeMap<(usize, SsaStorageKey), SsaValueId>,
    /// Piece values of multi-piece writes whose assignment no read observes
    /// (`ssa_dead_definition_pieces`); their piece assignments are not emitted.
    pub dead_pieces: BTreeSet<SsaValueId>,
    conditional_edges: BTreeMap<usize, SsaConditionalCopies>,
    pub(super) transported_phis: BTreeSet<SsaValueId>,
    /// One binding per lane web (`prepare_ssa_lane_webs`), by web index.
    pub(super) lane_webs: Vec<String>,
    /// Where each lane-web value sits inside its web's binding.
    pub(super) lane_views: BTreeMap<SsaValueId, super::ssa_lane_webs::SsaLaneView>,
    /// Values every definition of which is zero: the bytes a zero-extension
    /// adds above its input, and the phis that merge only such values.
    zero_values: BTreeSet<SsaValueId>,
    /// The variable each definition's emitted statement assigns. A read
    /// lowered first can claim a name for a definition (`materialized_vns`)
    /// that no statement ever assigns.
    pub(super) assigned_names: rustc_hash::FxHashMap<MaterializedVarnodeKey, String>,
    /// The name a branch lowered ahead of its block reads, by the definition
    /// whose statement must assign it (`name_rewritten_condition_inputs`).
    pub(super) branch_copies: rustc_hash::FxHashMap<MaterializedVarnodeKey, String>,
    /// Whether the write at a (block, operation) takes its register's loop
    /// variable, asked once so that a branch and its block agree.
    pub(super) loop_variable_writes: rustc_hash::FxHashMap<(usize, usize), bool>,
    /// The flow of values through phis, built at its first use.
    pub(super) phi_flow: std::rc::Rc<std::cell::OnceCell<super::materialize::PhiFlow>>,
    /// The register values that stay in one variable, built at its first use.
    pub(super) register_webs: std::rc::Rc<std::cell::OnceCell<super::materialize::RegisterWebs>>,
}

impl PreviewBuilder<'_> {
    /// Keeps the names an accepted structuring fork's statements assign, so a
    /// later read can rely on the variable holding the value, and those its
    /// conditions read, so a later statement assigns them.
    pub(in crate::midend) fn absorb_assigned_names(&mut self, fork: &PreviewBuilder<'_>) {
        for (definition, name) in &fork.ssa_emission.assigned_names {
            self.ssa_emission
                .assigned_names
                .entry(definition.clone())
                .or_insert_with(|| name.clone());
        }
        for (definition, name) in &fork.ssa_emission.branch_copies {
            self.ssa_emission
                .branch_copies
                .entry(definition.clone())
                .or_insert_with(|| name.clone());
        }
    }
}

#[derive(Debug, Clone)]
struct SsaConditionalCopies {
    condition: PreHirExpr,
    snapshot: String,
    true_successor: usize,
    false_successor: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SsaEmissionError {
    MissingBinding(SsaValueId),
    InvalidEdge(usize, usize),
    UnrelatedValuesShareBinding(SsaValueId, SsaValueId),
}

impl SsaEmissionError {
    #[allow(dead_code)]
    fn into_structural_violation(
        &self,
        pass: &str,
        revision: u64,
    ) -> fission_midend_core::ir::StructuralViolation {
        use fission_midend_core::ir::{IrInvariant, IrStage, StructuralViolation, ValidationSite};
        let repro = format!("{self:?}");
        match self {
            Self::MissingBinding(id) => StructuralViolation::new(
                IrStage::SsaEmission,
                pass,
                revision,
                IrInvariant::BindingScope,
                ValidationSite::SsaValue(*id),
                format!("SSA value v{} is missing an emitted binding", id.0),
                &repro,
            ),
            Self::InvalidEdge(from, to) => StructuralViolation::new(
                IrStage::SsaEmission,
                pass,
                revision,
                IrInvariant::ParallelCopySchedule,
                ValidationSite::Edge {
                    from: *from as u32,
                    to: *to as u32,
                },
                format!("invalid out-of-SSA copy edge {from}->{to}"),
                &repro,
            ),
            Self::UnrelatedValuesShareBinding(first, second) => StructuralViolation::new(
                IrStage::SsaEmission,
                pass,
                revision,
                IrInvariant::BindingScope,
                ValidationSite::SsaValue(*first),
                format!(
                    "unrelated SSA values v{} and v{} share one emitted binding",
                    first.0, second.0
                ),
                &repro,
            ),
        }
    }
}

impl SsaEmissionPlan {
    fn validate(
        &self,
        ssa: &NirScalarSsa,
        successors: &[Vec<usize>],
    ) -> Result<(), SsaEmissionError> {
        let mut owners = BTreeMap::<&str, SsaValueId>::new();
        for (&id, name) in &self.bindings {
            let Some(value) = ssa.value(id) else {
                return Err(SsaEmissionError::MissingBinding(id));
            };
            if let Some(&previous) = owners.get(name.as_str()) {
                let prior = ssa.value(previous).expect("validated binding owner");
                // The lanes of one lane web share its binding by design.
                let same_lane_web = match (self.lane_views.get(&previous), self.lane_views.get(&id))
                {
                    (Some(left), Some(right)) => {
                        left.web == right.web
                            && (prior.storage != value.storage
                                || ssa.value_high_variables[previous.0 as usize]
                                    == ssa.value_high_variables[id.0 as usize])
                    }
                    _ => false,
                };
                if same_lane_web {
                    continue;
                }
                if prior.definition == SsaValueDefinition::Input
                    || value.definition == SsaValueDefinition::Input
                    || prior.storage != value.storage
                    || ssa.value_high_variables[previous.0 as usize]
                        != ssa.value_high_variables[id.0 as usize]
                {
                    return Err(SsaEmissionError::UnrelatedValuesShareBinding(previous, id));
                }
            } else {
                owners.insert(name, id);
            }
        }
        for copy in ssa.out_of_ssa_copies.iter().filter(|copy| {
            self.storages.contains(&copy.storage)
                && self.transported_phis.contains(&copy.destination)
        }) {
            let edge = (copy.predecessor as usize, copy.successor as usize);
            if !successors
                .get(edge.0)
                .is_some_and(|targets| targets.contains(&edge.1))
                || !self
                    .copies
                    .get(&edge)
                    .is_some_and(|copies| copies.contains(copy))
            {
                return Err(SsaEmissionError::InvalidEdge(edge.0, edge.1));
            }
            for id in [copy.source, copy.destination] {
                if !self.bindings.contains_key(&id) {
                    return Err(SsaEmissionError::MissingBinding(id));
                }
            }
            if successors[edge.0].len() != 1
                && self.bindings[&copy.source] != self.bindings[&copy.destination]
            {
                let Some(branch) = self.conditional_edges.get(&edge.0) else {
                    return Err(SsaEmissionError::InvalidEdge(edge.0, edge.1));
                };
                if successors[edge.0].len() != 2
                    || branch.true_successor == branch.false_successor
                    || !successors[edge.0].contains(&branch.true_successor)
                    || !successors[edge.0].contains(&branch.false_successor)
                {
                    return Err(SsaEmissionError::InvalidEdge(edge.0, edge.1));
                }
            }
        }
        Ok(())
    }
}

/// See [`PreviewBuilder::ssa_register_state_at`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SsaRegisterState {
    Value,
    CallResult,
    Mixed,
}

impl<'a> PreviewBuilder<'a> {
    /// The branch conditions the prelude lowered for per-edge copy snapshots
    /// (`bVarN = condition` is emitted from them).
    pub(super) fn ssa_conditional_edge_conditions(&self) -> Vec<(usize, PreHirExpr)> {
        self.ssa_emission
            .conditional_edges
            .iter()
            .map(|(&block, copies)| (block, copies.condition.clone()))
            .collect()
    }

    pub(super) fn ssa_conditional_edge_condition(&self, block: usize) -> Option<&PreHirExpr> {
        self.ssa_emission
            .conditional_edges
            .get(&block)
            .map(|copies| &copies.condition)
    }

    #[cfg(test)]
    pub(super) fn insert_test_conditional_edge(&mut self, block: usize, condition: PreHirExpr) {
        self.ssa_emission.conditional_edges.insert(
            block,
            SsaConditionalCopies {
                condition,
                snapshot: "bVarTest".to_string(),
                true_successor: 0,
                false_successor: 0,
            },
        );
    }

    pub(super) fn ssa_conditional_snapshot(&self, block: usize) -> Option<&str> {
        self.ssa_emission
            .conditional_edges
            .get(&block)
            .map(|branch| branch.snapshot.as_str())
    }

    /// Adopt the plan for the scalar SSA `checked` vouches for, over every storage it can
    /// name or, when that plan is refused, the one over temporaries alone. A register the
    /// plan leaves out keeps its legacy reading; a temporary that crosses blocks has none,
    /// since only the plan carries the counter of a loop inside one instruction around that
    /// loop.
    pub(super) fn prepare_checked_ssa_emission(
        &mut self,
        checked: super::ssa_checked::ScalarSsaChecked,
    ) {
        let every: fn(&SsaStorageKey) -> bool = |_| true;
        let temporary: fn(&SsaStorageKey) -> bool = |storage| is_unique_space_id(storage.space_id);
        // Assigning the loads a later read names must not decide which plan a
        // function gets. A plan admitted only because those bindings are now
        // written has been checked for nothing else, and such plans have lost
        // call arguments. So the plan is asked for without the assignments
        // too, and the lowering that is kept has them.
        let has_named_load = self.has_a_named_load();
        for admitted in [every, temporary] {
            let mut trial = self.clone();
            let planned = trial.try_prepare_ssa_emission(checked, admitted)
                && (!has_named_load || self.plans_without_named_loads(checked, admitted));
            if planned {
                *self = trial;
                return;
            }
            let joins = self.scalar_ssa.phis.values().flatten();
            if !joins.map(|phi| phi.storage).any(|s| temporary(&s)) {
                return;
            }
        }
    }

    /// Whether a plan is admitted when no named load is assigned. The trial
    /// is observational only.
    fn plans_without_named_loads(
        &self,
        checked: super::ssa_checked::ScalarSsaChecked,
        admitted: fn(&SsaStorageKey) -> bool,
    ) -> bool {
        let mut trial = self.clone();
        trial.ssa_emission.without_named_loads = true;
        trial.try_prepare_ssa_emission(checked, admitted)
    }

    /// How many storages the plan of this function emits.
    #[cfg(test)]
    pub(in crate::midend) fn planned_ssa_storages(&mut self, without_named_loads: bool) -> usize {
        self.ssa_emission.without_named_loads = without_named_loads;
        self.prepare_ssa_emission();
        self.ssa_emission.storages.len()
    }

    /// Prepare the emission plan when nothing has checked the scalar SSA yet.
    /// An SSA that fails the check gets no plan.
    #[cfg(test)]
    pub(super) fn prepare_ssa_emission(&mut self) {
        if let Ok(checked) = self.checked_scalar_ssa() {
            self.prepare_checked_ssa_emission(checked);
        }
    }

    /// The storages the plan can emit, and (as a side effect) the phis it
    /// transports. A phi read only by the Return's implicit ABI read is
    /// transported when the register model names the return register in the
    /// lift's own space; when it names it in another spelling (x86's legacy
    /// space id) only if `with_translated_return` is set and the phi's value
    /// reaches a Return.
    fn ssa_admitted_storages(
        &mut self,
        with_translated_return: bool,
        facts: &SsaAdmissionFacts<'a>,
    ) -> BTreeSet<SsaStorageKey> {
        let operand_live = &facts.operand_live;
        self.ssa_emission.transported_phis = self
            .scalar_ssa
            .phis
            .iter()
            .flat_map(|(&block, phis)| phis.iter().map(move |phi| (block, phi)))
            .filter(|(block, phi)| {
                operand_live.contains(&phi.output)
                    || self.ssa_storage_is_exact_return_piece(phi.storage)
                    || (with_translated_return
                        && self.ssa_storage_is_translated_return_piece(phi.storage)
                        && self.ssa_storage_reaches_return(vec![(*block as usize, 0)], phi.storage))
            })
            .map(|(_, phi)| phi.output)
            .collect();
        // ABI return reads do not appear among the raw Return inputs.
        // Admit the storage for every phi the plan has agreed to transport.
        let mut candidates: BTreeSet<_> = self
            .scalar_ssa
            .phis
            .values()
            .flat_map(|phis| phis.iter())
            .filter(|phi| self.ssa_emission.transported_phis.contains(&phi.output))
            .map(|phi| phi.storage)
            .collect();
        // Entry and later definitions have distinct identities even without
        // a join. A phi is a transport obligation, not the condition under
        // which an immutable ABI input becomes a different value.
        candidates.extend(
            self.scalar_ssa
                .inputs
                .iter()
                .filter_map(|(&storage, &input)| {
                    (self.ssa_value_has_observable_use(input)
                // An input/return ABI-slot overlap also has implicit return
                // reads owned by return recovery. That complete correspondence
                // is not part of the no-phi input path yet.
                && !self.register_namer().is_primary_return_register(&ssa_varnode(storage))
                        && self.ssa_use_index().has_operation_definition(storage))
                    .then_some(storage)
                }),
        );
        // A view may use several disjoint pieces. Admit its entire connected
        // storage family, or keep every view on the legacy path.
        let use_index = std::rc::Rc::clone(self.ssa_use_index());
        let families = use_index.storage_families(&self.scalar_ssa);
        #[cfg(any(test, debug_assertions))]
        let by_fixpoint = {
            let mut storages = candidates.clone();
            admit_whole_accesses_by_fixpoint(&self.scalar_ssa, &mut storages);
            storages
        };
        families.admit_whole(&mut candidates);
        #[cfg(any(test, debug_assertions))]
        debug_assert_eq!(
            candidates, by_fixpoint,
            "a family is what the accesses that hold a candidate add"
        );
        let live_across_calls = self.ssa_storages_live_across_calls(&candidates, operand_live);
        candidates
            .retain(|storage| self.ssa_storage_can_be_emitted(*storage, &live_across_calls, facts));
        #[cfg(any(test, debug_assertions))]
        let by_fixpoint = {
            let mut storages = candidates.clone();
            drop_incomplete_accesses_by_fixpoint(&self.scalar_ssa, &mut storages);
            storages
        };
        families.drop_incomplete(&mut candidates);
        #[cfg(any(test, debug_assertions))]
        debug_assert_eq!(
            candidates, by_fixpoint,
            "a family goes when an access holds a storage that was refused"
        );
        candidates
    }

    /// The whole-function answers one preparation's admission needs.
    fn ssa_admission_facts(&self) -> SsaAdmissionFacts<'a> {
        let pcode = self.pcode;
        SsaAdmissionFacts {
            operand_live: operand_live_values(&self.scalar_ssa, &|block, op| {
                binary_op_folds_to_constant_zero(&pcode.blocks[block as usize].ops[op as usize])
            }),
            indirect_targets: pcode
                .blocks
                .iter()
                .flat_map(|block| &block.ops)
                .filter(|op| op.opcode == PcodeOpcode::BranchInd)
                .filter_map(|op| op.inputs.first())
                .collect(),
            has_calls: std::cell::OnceCell::new(),
            unaffected_accesses: std::cell::OnceCell::new(),
        }
    }

    /// Whether some access at an offset the convention leaves unaffected
    /// covers `storage`: the function then saves and restores the register.
    fn ssa_storage_is_preserved(
        &self,
        storage: SsaStorageKey,
        facts: &SsaAdmissionFacts<'a>,
    ) -> bool {
        facts
            .unaffected_accesses
            .get_or_init(|| self.ssa_unaffected_accesses())
            .iter()
            .any(|&(space, offset, size)| {
                space == storage.space_id
                    && offset <= storage.offset
                    && storage.offset.saturating_add(u64::from(storage.size))
                        <= offset.saturating_add(u64::from(size))
            })
    }

    /// [`Self::ssa_storage_is_preserved`], asked of every access in the
    /// function.
    #[cfg(any(test, debug_assertions))]
    fn ssa_storage_is_preserved_by_scan(&self, storage: SsaStorageKey) -> bool {
        self.pcode
            .blocks
            .iter()
            .flat_map(|block| &block.ops)
            .flat_map(|op| op.inputs.iter().chain(op.output.iter()))
            .any(|access| {
                access.space_id == storage.space_id
                    && access.offset <= storage.offset
                    && storage.offset.saturating_add(u64::from(storage.size))
                        <= access.offset.saturating_add(u64::from(access.size))
                    && self
                        .options
                        .cspec_unaffected_offsets
                        .contains(&access.offset)
            })
    }

    /// `SsaAdmissionFacts::branches_through`, asked of every operation in the
    /// function.
    #[cfg(any(test, debug_assertions))]
    fn ssa_storage_is_branched_through_by_scan(&self, storage: SsaStorageKey) -> bool {
        self.pcode
            .blocks
            .iter()
            .flat_map(|block| &block.ops)
            .any(|op| {
                op.opcode == PcodeOpcode::BranchInd
                    && op.inputs.first().is_some_and(|target| {
                        target.space_id == storage.space_id
                            && target.offset < storage.offset + u64::from(storage.size)
                            && storage.offset < target.offset + u64::from(target.size)
                    })
            })
    }

    /// Whether the function makes a call that clobbers ABI slots.
    fn ssa_function_has_clobbering_call(&self) -> bool {
        self.pcode
            .blocks
            .iter()
            .any(|block| (0..block.ops.len()).any(|idx| self.ssa_op_is_call_barrier(block, idx)))
    }

    /// Every access at an offset the convention leaves unaffected, once each.
    fn ssa_unaffected_accesses(&self) -> Vec<(u64, u64, u32)> {
        let mut accesses: Vec<(u64, u64, u32)> = self
            .pcode
            .blocks
            .iter()
            .flat_map(|block| &block.ops)
            .flat_map(|op| op.inputs.iter().chain(op.output.iter()))
            .filter(|access| {
                self.options
                    .cspec_unaffected_offsets
                    .contains(&access.offset)
            })
            .map(|access| (access.space_id, access.offset, access.size))
            .collect();
        accesses.sort_unstable();
        accesses.dedup();
        accesses
    }

    fn try_prepare_ssa_emission(
        &mut self,
        _checked: super::ssa_checked::ScalarSsaChecked,
        admitted: fn(&SsaStorageKey) -> bool,
    ) -> bool {
        // Every refusal here discards the plan of the whole function.
        macro_rules! discard {
            () => {{
                if super::debug::preview_builder_diag_enabled() {
                    eprintln!(
                        "[DIAG] SSA plan discarded: function={:?} at={}",
                        self.current_function_name,
                        line!()
                    );
                }
                return false;
            }};
        }
        let only_irreducible_pruned = self
            .successors
            .iter()
            .zip(self.heritage_successors.iter())
            .enumerate()
            .all(|(src, (succs, h_succs))| {
                h_succs
                    .iter()
                    .filter(|&&dst| !self.irreducible_edges.contains(&(src, dst)))
                    .copied()
                    .collect::<Vec<_>>()
                    == *succs
            })
            && self.successors.len() == self.heritage_successors.len();
        if !self.virtual_block_map.is_empty() || !only_irreducible_pruned {
            discard!();
        }
        #[cfg(any(test, debug_assertions))]
        debug_assert!(
            self.checked_scalar_ssa().is_ok(),
            "what the check read does not change during a lowering"
        );
        // The Return's implicit read is part of the plan only when taking it
        // in costs no other storage its place: a rejected return storage drags
        // its connected family out with it, and those storages were emitted
        // correctly without it.
        let facts = self.ssa_admission_facts();
        let without_return = self.ssa_admitted_storages(false, &facts);
        let candidates = self.ssa_admitted_storages(true, &facts);
        let candidates = if without_return.is_subset(&candidates) {
            candidates
        } else {
            self.ssa_admitted_storages(false, &facts)
        };
        let use_index = std::rc::Rc::clone(self.ssa_use_index());
        for storage in candidates.into_iter().filter(admitted) {
            let values: Vec<_> = use_index
                .values_of(&self.scalar_ssa, storage)
                .cloned()
                .collect();
            let mut group_bindings = BTreeMap::new();
            for value in values {
                if matches!(value.definition, SsaValueDefinition::Phi { .. })
                    && !self.ssa_emission.transported_phis.contains(&value.id)
                {
                    continue;
                }
                let name = if value.definition == SsaValueDefinition::Input {
                    if !self.ssa_value_has_observable_use(value.id) {
                        continue;
                    }
                    // Admission established a genuine ABI input; a scratch
                    // register's first read is never invented as a formal.
                    let name = match self.register_param(&ssa_varnode(storage)) {
                        Some(name) => Some(name),
                        None => self.ssa_input_lane_binding(storage),
                    };
                    // The plan is prepared on a trial builder, so refusing it
                    // here discards every binding made so far.
                    let Some(name) = name else {
                        discard!();
                    };
                    name
                } else {
                    let high = self.scalar_ssa.value_high_variables[value.id.0 as usize];
                    if let Some(name) = group_bindings.get(&high).cloned() {
                        self.ssa_emission.bindings.insert(value.id, name);
                        continue;
                    }
                    let ty = ssa_piece_type(storage.size);
                    let preserves_load = use_index.values_of(&self.scalar_ssa, storage).any(|member| {
                        member.storage == storage
                            && self.scalar_ssa.value_high_variables[member.id.0 as usize] == high
                            && matches!(member.definition, SsaValueDefinition::Operation(site)
                                if self.pcode.blocks[site.block as usize].ops[site.op as usize].opcode == PcodeOpcode::Load)
                    });
                    let is_register = is_register_varnode(&ssa_varnode(storage));
                    let name = if is_register && group_bindings.is_empty() {
                        self.sla_hw_name(storage.offset, storage.size)
                            .filter(|name| !self.binding_name_exists(name))
                            .unwrap_or_else(|| self.next_unused_temp_binding_name(&ty))
                    } else {
                        self.next_unused_temp_binding_name(&ty)
                    };
                    self.temps.insert(
                        name.clone(),
                        PreHirBinding {
                            name: name.clone(),
                            ty,
                            surface_type_name: None,
                            origin: Some(if preserves_load {
                                NirBindingOrigin::TempPreserved
                            } else {
                                NirBindingOrigin::Temp
                            }),
                            initializer: None,
                        },
                    );
                    if is_register {
                        self.record_register_origin(&name, storage.offset, storage.size);
                    }
                    group_bindings.insert(high, name.clone());
                    name
                };
                self.ssa_emission.bindings.insert(value.id, name);
            }
            self.ssa_emission.storages.insert(storage);
        }
        self.prepare_ssa_lane_webs();
        let scalar_ssa = std::rc::Rc::clone(&self.scalar_ssa);
        for (&site, pieces) in &scalar_ssa.operation_outputs {
            if pieces.len() <= 1
                || !pieces
                    .iter()
                    .all(|piece| self.ssa_emission.bindings.contains_key(&piece.value))
            {
                continue;
            }
            if let Some(name) = self.ssa_lane_web_write_name(pieces) {
                self.ssa_emission.operation_bindings.insert(site, name);
                continue;
            }
            let output = self.pcode.blocks[site.block as usize].ops[site.op as usize]
                .output
                .as_ref()
                .expect("validated output");
            let ty = type_from_size(output.size, false);
            let name = self.next_unused_temp_binding_name(&ty);
            self.temps.insert(
                name.clone(),
                PreHirBinding {
                    name: name.clone(),
                    ty,
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::TempPreserved),
                    initializer: None,
                },
            );
            self.ssa_emission.operation_bindings.insert(site, name);
        }
        for copy in &self.scalar_ssa.out_of_ssa_copies {
            if self.ssa_emission.storages.contains(&copy.storage)
                && self
                    .ssa_emission
                    .transported_phis
                    .contains(&copy.destination)
            {
                self.ssa_emission
                    .copies
                    .entry((copy.predecessor as usize, copy.successor as usize))
                    .or_default()
                    .push(*copy);
            }
        }
        if self.ssa_emission.storages.is_empty() {
            discard!();
        }
        self.ssa_emission.zero_values = self.ssa_zero_values();
        self.prepare_ssa_entry_values();
        self.clear_terminator_cache();
        if !self.prepare_ssa_conditional_copies() {
            discard!();
        }
        if self
            .ssa_emission
            .validate(&self.scalar_ssa, &self.heritage_successors)
            .is_err()
        {
            // No emitted statement may observe a partially admitted plan.
            discard!();
        }
        // Validate the actual lowering, including every planned definition's
        // RHS, on the isolated builder. Unsupported materialization must not
        // escape as a partially applied naming/copy plan.
        let mut probe = self.clone();
        let pcode = self.pcode;
        let valid: Result<Option<_>, MlilPreviewError> = (|| {
            let mut bodies = Vec::new();
            let mut terminators = Vec::new();
            for block in &pcode.blocks {
                bodies.push(probe.lower_block_stmts(block)?);
                terminators.push(probe.lower_block_terminator(block.index as usize)?);
            }
            let initialized = probe.ssa_emitted_bindings_are_initialized(&bodies, &terminators);
            Ok(initialized.then(|| probe.ssa_dead_definition_pieces(&bodies, &terminators)))
        })();
        let Ok(Some(dead_pieces)) = valid else {
            discard!();
        };
        self.ssa_emission.dead_pieces = dead_pieces;
        // Blocks lowered while the plan was being prepared are cached with
        // every piece; drop the dead ones there too.
        let cached: Vec<usize> = self.lowered_block_stmts_cache.keys().copied().collect();
        for block in cached {
            let mut body = self.lowered_block_stmts_cache[&block].as_ref().clone();
            self.strip_ssa_dead_pieces(&mut body);
            self.lowered_block_stmts_cache
                .insert(block, std::rc::Rc::new(body));
        }
        if super::debug::preview_builder_diag_enabled() {
            eprintln!(
                "[DIAG] SSA emission: storages={} bindings={} copy_edges={}",
                self.ssa_emission.storages.len(),
                self.ssa_emission.bindings.len(),
                self.ssa_emission.copies.len()
            );
        }
        !self.ssa_emission.storages.is_empty()
    }

    fn ssa_emitted_bindings_are_initialized(
        &self,
        bodies: &[Vec<PreHirStmt>],
        terminators: &[LoweredTerminator],
    ) -> bool {
        let bodies: Vec<&[PreHirStmt]> = bodies.iter().map(Vec::as_slice).collect();
        let terminators: Vec<&LoweredTerminator> = terminators.iter().collect();
        self.ssa_names_are_initialized(
            &self.ssa_initialization_tracked_names(),
            &bodies,
            &terminators,
        )
    }

    /// Whether every read of a name in `names` finds it written on every
    /// path that reaches the read, over the lowered `bodies`.
    pub(super) fn ssa_names_are_initialized(
        &self,
        names: &BTreeSet<String>,
        bodies: &[&[PreHirStmt]],
        terminators: &[&LoweredTerminator],
    ) -> bool {
        let tracked =
            SsaTrackedNames::new(names).with_spill_origins(self.ssa_callee_saved_spill_origins());
        // Defined on entry: the parameters, float arguments still waiting for
        // their place among them, temps with an initializer, and global
        // memory read before any write reaches it (memory holds a value on
        // entry).
        let seed = tracked.state_of(
            self.params
                .values()
                .map(|binding| &binding.name)
                .chain(
                    self.temps
                        .values()
                        .filter(|binding| {
                            binding.initializer.is_some()
                                || matches!(
                                    binding.origin,
                                    Some(NirBindingOrigin::EntryFloatRegister { .. })
                                )
                        })
                        .map(|binding| &binding.name),
                )
                .chain(&self.global_entry_read_names),
        );
        let full = tracked.full();
        let mut reachable = BTreeSet::new();
        let mut pending = vec![0];
        while let Some(block) = pending.pop() {
            if reachable.insert(block) {
                pending.extend(self.heritage_successors[block].iter().copied());
            }
        }
        let mut edge_states = BTreeMap::new();
        for &pred in &reachable {
            for &succ in &self.heritage_successors[pred] {
                edge_states.insert((pred, succ), full.clone());
            }
        }
        let incoming = |block: usize, edges: &BTreeMap<(usize, usize), SsaInitState>| {
            if block == 0 {
                return seed.clone();
            }
            let mut state = full.clone();
            for &pred in &self.heritage_predecessors[block] {
                if reachable.contains(&pred) {
                    state.intersect_with(&edges[&(pred, block)]);
                }
            }
            state.union_with(&seed);
            state
        };
        loop {
            let mut changed = false;
            for &block in &reachable {
                let input = incoming(block, &edge_states);
                for &succ in &self.heritage_successors[block] {
                    let mut state = input.clone();
                    let decision = self
                        .ssa_emission
                        .conditional_edges
                        .get(&block)
                        .map(|branch| (branch.snapshot.as_str(), succ == branch.true_successor));
                    if !ssa_transfer_definitions(
                        &bodies[block],
                        &mut state,
                        &tracked,
                        decision,
                        false,
                    ) {
                        return false;
                    }
                    let edge = edge_states.get_mut(&(block, succ)).expect("reachable edge");
                    if *edge != state {
                        *edge = state;
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        for &block in &reachable {
            let input = incoming(block, &edge_states);
            let successors = &self.heritage_successors[block];
            for successor in successors
                .iter()
                .copied()
                .map(Some)
                .chain(successors.is_empty().then_some(None))
            {
                let mut state = input.clone();
                let decision = self
                    .ssa_emission
                    .conditional_edges
                    .get(&block)
                    .and_then(|branch| {
                        successor
                            .map(|succ| (branch.snapshot.as_str(), succ == branch.true_successor))
                    });
                if !ssa_transfer_definitions(&bodies[block], &mut state, &tracked, decision, true) {
                    if super::debug::preview_builder_diag_enabled() {
                        eprintln!(
                            "[DIAG] SSA initialization declined block={block} edge={successor:?} undefined={:?} incoming={:?} body={:?}",
                            ssa_undefined_reads(&bodies[block], &input, &tracked),
                            tracked.defined_names(&input),
                            bodies[block]
                        );
                    }
                    return false;
                }
                let expr = match &terminators[block] {
                    LoweredTerminator::Cond { cond, .. } => Some(cond),
                    LoweredTerminator::Switch { expr, .. } => Some(expr),
                    LoweredTerminator::Return(expr, _) => expr.as_ref(),
                    LoweredTerminator::Unsupported { target_expr, .. } => target_expr.as_ref(),
                    _ => None,
                };
                if expr.is_some_and(|expr| !ssa_expr_initialized(expr, &state, &tracked)) {
                    if super::debug::preview_builder_diag_enabled() {
                        eprintln!(
                            "[DIAG] SSA terminator initialization declined block={block} state={:?} term={:?}",
                            tracked.defined_names(&state),
                            terminators[block]
                        );
                    }
                    return false;
                }
            }
        }
        true
    }

    /// A piece of the return register, in the register space the model names it
    /// in. This is the spelling the lift uses for every non-x86 ABI.
    fn ssa_storage_is_exact_return_piece(&self, storage: SsaStorageKey) -> bool {
        self.ssa_storage_is_return_piece_in(storage, |space| space)
    }

    /// A piece of the return register that the model spells in its legacy
    /// register space id and a lift numbers in its own. Nothing matched this
    /// piece before the id was translated.
    fn ssa_storage_is_translated_return_piece(&self, storage: SsaStorageKey) -> bool {
        !self.ssa_storage_is_exact_return_piece(storage)
            && self.ssa_storage_is_return_piece_in(storage, lift_register_space)
    }

    /// A piece of the return register, with the model's legacy x86 spelling
    /// translated into the lift's register space.
    pub(super) fn ssa_storage_is_return_piece(&self, storage: SsaStorageKey) -> bool {
        self.ssa_storage_is_exact_return_piece(storage)
            || self.ssa_storage_is_translated_return_piece(storage)
    }

    fn ssa_storage_is_return_piece_in(
        &self,
        storage: SsaStorageKey,
        space_of: impl Fn(u64) -> u64,
    ) -> bool {
        self.register_namer()
            .primary_return_registers()
            .iter()
            .any(|vn| {
                space_of(vn.space_id) == storage.space_id
                    && vn.offset <= storage.offset
                    && storage.offset.saturating_add(u64::from(storage.size))
                        <= vn.offset.saturating_add(u64::from(vn.size))
            })
    }

    /// Whether a Return is reachable from any of the `(block, op)` starts
    /// with nothing on the way writing all of `storage`: the Return's
    /// implicit read of the register would then see the value held at the
    /// start.
    fn ssa_storage_reaches_return(
        &self,
        mut work: Vec<(usize, usize)>,
        storage: SsaStorageKey,
    ) -> bool {
        let covers = |vn: &Varnode| {
            vn.space_id == storage.space_id
                && vn.offset <= storage.offset
                && storage.offset + u64::from(storage.size) <= vn.offset + u64::from(vn.size)
        };
        let mut seen = BTreeSet::new();
        while let Some((block_idx, start)) = work.pop() {
            let Some(block) = self.pcode.blocks.get(block_idx) else {
                continue;
            };
            let mut killed = false;
            for op in block.ops.iter().skip(start) {
                if op.opcode == PcodeOpcode::Return {
                    return true;
                }
                if op.output.as_ref().is_some_and(covers) {
                    killed = true;
                    break;
                }
            }
            if killed {
                continue;
            }
            for &next in self
                .heritage_successors
                .get(block_idx)
                .into_iter()
                .flatten()
            {
                if seen.insert(next) {
                    work.push((next, 0));
                }
            }
        }
        false
    }

    /// Whether emission takes the operation for one that replaces the
    /// registers a call clobbers, which the scalar SSA has no definition for.
    ///
    /// Every `CALLOTHER` counts, an ordered user operation too although it
    /// keeps the registers: with storages live across one admitted, a loop
    /// around it prints through the plan, with copies of its parameters and
    /// split or zero-extended values
    /// (docs/proposals/2026-12-25-userop-effect-classes.md). Admission across
    /// them is `values_crossing_barriers`, which counts every one as well.
    fn ssa_op_is_call_barrier(&self, block: &crate::PcodeBasicBlock, op_idx: usize) -> bool {
        match block.ops[op_idx].opcode {
            PcodeOpcode::Call | PcodeOpcode::CallInd => true,
            // Return-target bookkeeping does not clobber ABI slots.
            PcodeOpcode::CallOther => !self.call_is_return_target_artifact(block, op_idx),
            _ => false,
        }
    }

    /// What last wrote all of a call-clobbered `storage` on the paths into
    /// `site`: a value the scalar SSA has, a call it does not model, or each
    /// on some path.
    fn ssa_register_state_at(
        &self,
        storage: SsaStorageKey,
        site: LoweringSite,
    ) -> SsaRegisterState {
        let covers = |vn: &Varnode| {
            vn.space_id == storage.space_id
                && vn.offset <= storage.offset
                && storage.offset + u64::from(storage.size) <= vn.offset + u64::from(vn.size)
        };
        let (mut value, mut call) = (false, false);
        let mut seen = BTreeSet::new();
        let mut work = vec![(site.block_idx, site.op_idx)];
        while let Some((block_idx, end)) = work.pop() {
            let block = &self.pcode.blocks[block_idx];
            let writer = (0..end.min(block.ops.len())).rev().find_map(|op_idx| {
                if self.ssa_op_is_call_barrier(block, op_idx) {
                    Some(true)
                } else {
                    let written = block.ops[op_idx].output.as_ref().is_some_and(covers);
                    written.then_some(false)
                }
            });
            match writer {
                Some(true) => call = true,
                Some(false) => value = true,
                None => {
                    // The entry value of the function is a value too.
                    value |= block_idx == 0;
                    for &pred in &self.heritage_predecessors[block_idx] {
                        if seen.insert(pred) {
                            work.push((pred, usize::MAX));
                        }
                    }
                }
            }
        }
        match (value, call) {
            (true, true) => SsaRegisterState::Mixed,
            (false, true) => SsaRegisterState::CallResult,
            _ => SsaRegisterState::Value,
        }
    }

    /// Whether some Return's implicit read sees a call's result on one path
    /// and a value the scalar SSA has on another.
    fn ssa_return_merges_call_result(&self, storage: SsaStorageKey) -> bool {
        self.pcode
            .blocks
            .iter()
            .enumerate()
            .any(|(block_idx, block)| {
                block.ops.iter().enumerate().any(|(op_idx, op)| {
                    op.opcode == PcodeOpcode::Return
                        && self.ssa_register_state_at(storage, LoweringSite { block_idx, op_idx })
                            == SsaRegisterState::Mixed
                })
            })
    }

    /// Storages among `candidates` with a value live across a call or user
    /// op: defined before it and still read after it. A phi counts as read
    /// when its value reaches an operation input (`operand_live`). The
    /// Return's implicit ABI read is not an operand; the caller rejects
    /// return pieces separately.
    fn ssa_storages_live_across_calls(
        &self,
        candidates: &BTreeSet<SsaStorageKey>,
        operand_live: &BTreeSet<SsaValueId>,
    ) -> BTreeSet<SsaStorageKey> {
        let values = self
            .scalar_ssa
            .values
            .iter()
            .filter(|value| candidates.contains(&value.storage))
            .map(|value| value.id)
            .collect();
        super::ssa_live_ranges::values_crossing_barriers(
            self.pcode,
            &self.scalar_ssa,
            &self.heritage_successors,
            &self.heritage_predecessors,
            &values,
            &|phi| operand_live.contains(&phi),
        )
        .into_iter()
        .map(|value| self.scalar_ssa.values[value.0 as usize].storage)
        .collect()
    }

    /// The ABI parameter register whose upper piece `storage` is, with its
    /// slot: `edi` reads the low half of `rdi`, which cuts the register into
    /// two lanes, and the upper lane's entry value is the parameter's own bits
    /// `[32,64)`. Which lane holds the low bits follows the byte order (the
    /// last bytes on a big-endian target). The lane holding the low bits is
    /// the parameter's own storage, not a piece of it, so it is not found here.
    fn ssa_input_lane_param(&self, storage: SsaStorageKey) -> Option<(Varnode, usize)> {
        if !is_register_space_id(storage.space_id) {
            return None;
        }
        let arity = self.named_entry_param_arity();
        let abi = self.abi_state();
        abi.effective_param_offsets()
            .iter()
            .take(arity)
            .enumerate()
            .find_map(|(slot, &offset)| {
                input_lane_shift(
                    offset,
                    self.options.pointer_size,
                    storage,
                    self.options.is_big_endian,
                )?;
                Some((
                    Varnode {
                        space_id: storage.space_id,
                        offset,
                        size: self.options.pointer_size,
                        is_constant: false,
                        constant_val: 0,
                    },
                    slot,
                ))
            })
    }

    /// A binding for the entry value of an upper lane of a parameter
    /// register, initialized from the parameter: `uint hi = (uint)(param_1 >> 32)`.
    fn ssa_input_lane_binding(&mut self, storage: SsaStorageKey) -> Option<String> {
        let (register, slot) = self.ssa_input_lane_param(storage)?;
        let param = self.register_param(&register)?;
        // The lane is an observed value of the register's upper bits, so the
        // parameter is as wide as the register.
        self.record_register_param_width_evidence(slot, register.size.saturating_mul(8));
        let wide = type_from_size(register.size, false);
        let shift = input_lane_shift(
            register.offset,
            register.size,
            storage,
            self.options.is_big_endian,
        )?;
        let upper = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(PreHirExpr::Cast {
                ty: wide.clone(),
                expr: Box::new(PreHirExpr::Var(param)),
            }),
            rhs: Box::new(PreHirExpr::Const(i64::from(shift), wide.clone())),
            ty: wide,
        };
        let ty = ssa_piece_type(storage.size);
        let name = self.next_unused_temp_binding_name(&ty);
        self.temps.insert(
            name.clone(),
            PreHirBinding {
                name: name.clone(),
                ty,
                surface_type_name: None,
                origin: Some(NirBindingOrigin::TempPreserved),
                initializer: Some(ssa_piece_view(upper, storage.size)),
            },
        );
        self.record_register_origin(&name, storage.offset, storage.size);
        Some(name)
    }

    fn ssa_storage_can_be_emitted(
        &self,
        storage: SsaStorageKey,
        live_across_calls: &BTreeSet<SsaStorageKey>,
        facts: &SsaAdmissionFacts<'a>,
    ) -> bool {
        macro_rules! reject {
            () => {{
                if super::debug::preview_builder_diag_enabled() {
                    eprintln!(
                        "[DIAG] SSA admission: function={:?} storage={:?} declined_at={}",
                        self.current_function_name,
                        storage,
                        line!()
                    );
                }
                return false;
            }};
        }
        let vn = ssa_varnode(storage);
        // Heritage phi operands enumerate CFG predecessors, not the implicit
        // function-entry edge. Until that edge has a typed incoming value,
        // an entry-block phi cannot initialize an emitted carrier.
        if self
            .scalar_ssa
            .phis
            .get(&0)
            .is_some_and(|phis| phis.iter().any(|phi| phi.storage == storage))
        {
            reject!();
        }
        // A temporary reaches a join only where one instruction spans several
        // blocks (a loop that moves one byte at a time); it needs its variable
        // there like a register does.
        //
        // A global is neither, although RAM shares its space number with the
        // legacy temporaries. Memory is its own merge: every write must reach
        // it as a store, and a variable standing for the global turned
        // `if (c) g = 5; else g = 6;` into writes nobody else can see.
        if !(is_register_varnode(&vn) || is_unique_space_id(vn.space_id))
            || self.output_is_mapped_global_memory(&vn)
            || self.output_is_stack_pointer_register(&vn)
            || !(1..=8).contains(&storage.size)
        {
            reject!();
        }
        // Switch recovery reads the dispatch target as the expression that
        // computes it (`base + table[index]`). A plan variable standing for the
        // target hides that shape, and the switch is then taken on the target
        // address instead of the index.
        let branched_through = facts.branches_through(storage);
        #[cfg(any(test, debug_assertions))]
        debug_assert_eq!(
            branched_through,
            self.ssa_storage_is_branched_through_by_scan(storage),
            "the indirect branches of a function are the same for every storage"
        );
        if branched_through {
            reject!();
        }
        let has_calls = *facts
            .has_calls
            .get_or_init(|| self.ssa_function_has_clobbering_call());
        #[cfg(any(test, debug_assertions))]
        debug_assert_eq!(
            has_calls,
            self.ssa_function_has_clobbering_call(),
            "the calls of a function are the same for every storage"
        );
        if has_calls {
            let preserved = self.ssa_storage_is_preserved(storage, facts);
            #[cfg(any(test, debug_assertions))]
            debug_assert_eq!(
                preserved,
                self.ssa_storage_is_preserved_by_scan(storage),
                "an access at an unaffected offset is one whichever storage asks"
            );
            // The scalar SSA does not model what a call clobbers: after a
            // call it still holds the value a clobbered register had before
            // it. That answer is wrong only for a value read after the call.
            // When no value of this storage is live across a call, the SSA is
            // exact for it and its merges can be emitted; refusing them sent
            // a join of loop-exit values to the legacy lookup, which named it
            // after a dominating write that does not reach it.
            //
            // The Return's own ABI read is not an operand, so a value read
            // only there is invisible to the liveness above. Where every path
            // to a Return leaves the register as a call left it, the read is
            // that call's result and the plan does not answer it
            // (`ssa_register_state_at`). Where only some do, the Return
            // merges a call result with a plan value, which neither side can
            // name alone.
            if (!preserved && live_across_calls.contains(&storage))
                || (self.ssa_storage_is_return_piece(storage)
                    && self.ssa_return_merges_call_result(storage))
            {
                reject!();
            }
        }
        let use_index = self.ssa_use_index();
        for value in use_index.values_of(&self.scalar_ssa, storage) {
            match value.definition {
                SsaValueDefinition::Input if self.ssa_value_has_observable_use(value.id) => {
                    if self.suppress_entry_register_params
                        || !(self
                            .abi_state()
                            .param_slot_for_varnode(&vn)
                            .is_some_and(|slot| slot < self.named_entry_param_arity())
                            || (self.ssa_input_lane_param(storage).is_some()
                                && self.ssa_value_is_phi_operand(value.id)
                                && self.register_upper_lane_is_consumed(value.id)))
                    {
                        reject!();
                    }
                    // Named object layouts are still attached to the ABI
                    // binding by the existing type-hint owner. A new mutable
                    // carrier needs value-specific layout/field provenance;
                    // storage identity alone does not prove that transfer.
                    // Keep that family on the established path until its
                    // complete type correspondence can be validated.
                    let has_object_layout = self
                        .abi_state()
                        .param_slot_for_varnode(&vn)
                        .and_then(|slot| {
                            self.type_context
                                .and_then(|context| context.function_hints.as_ref())
                                .and_then(|hints| {
                                    let declared =
                                        super::type_hints::declared_param_in_integer_slot(
                                            hints,
                                            self.options.cspec_float_shares_int_slots,
                                            slot,
                                        );
                                    hints.param_type_names.get(&declared)
                                })
                        })
                        .and_then(|name| {
                            super::type_hints::struct_base_name_for_single_pointer(name)
                        })
                        .is_some_and(|name| {
                            self.type_context
                                .is_some_and(|context| context.struct_types.contains_key(name))
                        });
                    if has_object_layout {
                        reject!();
                    }
                }
                SsaValueDefinition::Operation(site) => {
                    let block = &self.pcode.blocks[site.block as usize];
                    let op = &block.ops[site.op as usize];
                    if !op.output.as_ref().is_some_and(|out| {
                        out.space_id == storage.space_id
                            && out.offset <= storage.offset
                            && matches!(out.size, 1 | 2 | 4 | 8)
                            && storage.offset.saturating_add(u64::from(storage.size))
                                <= out.offset.saturating_add(u64::from(out.size))
                    }) || self.op_is_inside_same_block_forward_cmov_body(block, site.op as usize)
                        || matches!(
                            pcode_output_type_from_size(op.opcode, storage.size),
                            NirType::Float { .. }
                        )
                        || matches!(
                            op.opcode,
                            PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
                        )
                    {
                        reject!();
                    }
                }
                _ => {}
            }
        }
        for copy in use_index
            .copies_at(&self.scalar_ssa, storage)
            .filter(|copy| {
                copy.storage == storage
                    && self
                        .ssa_emission
                        .transported_phis
                        .contains(&copy.destination)
            })
        {
            // Virtual caller-edge initialization copies on block 0 have no
            // CFG predecessor block on which edge copies can be emitted yet.
            if copy.predecessor == SSA_ENTRY_PREDECESSOR {
                reject!();
            }
            let pred = copy.predecessor as usize;
            let Some(successors) = self.heritage_successors.get(pred) else {
                reject!();
            };
            if successors.len() != 1 {
                // A non-coalesced move needs a canonical two-way CFG branch.
                // Its expression and target correspondence are preflighted
                // on the isolated builder before any plan is applied.
                let source = self
                    .scalar_ssa
                    .value(copy.source)
                    .expect("validated source");
                if (source.definition == SsaValueDefinition::Input
                    || self.scalar_ssa.value_high_variables[copy.source.0 as usize]
                        != self.scalar_ssa.value_high_variables[copy.destination.0 as usize])
                    && !self.ssa_conditional_copy_shape(pred)
                {
                    reject!();
                }
            }
        }
        true
    }

    fn ssa_conditional_copy_shape(&self, block: usize) -> bool {
        let Some(pcode) = self.pcode.blocks.get(block) else {
            return false;
        };
        self.heritage_successors[block].len() == 2
            && self.block_terminator_index(pcode).is_some_and(|index| {
                index + 1 == pcode.ops.len()
                    && pcode.ops[index].opcode == PcodeOpcode::CBranch
                    && pcode.ops[index].inputs.len() == 2
            })
    }

    fn prepare_ssa_conditional_copies(&mut self) -> bool {
        let blocks: BTreeSet<_> = self
            .ssa_emission
            .copies
            .iter()
            .filter(|((pred, _), copies)| {
                self.heritage_successors[*pred].len() != 1
                    && copies.iter().any(|copy| {
                        self.ssa_emission.bindings.get(&copy.source)
                            != self.ssa_emission.bindings.get(&copy.destination)
                    })
            })
            .map(|(&(pred, _), _)| pred)
            .collect();
        for block in blocks {
            if !self.ssa_conditional_copy_shape(block) {
                return false;
            }
            // Establish original-site materializations before recovering the
            // condition. Recovering it first can inline an unselected load
            // that the block subsequently materializes, evaluating it twice.
            let pcode = self.pcode;
            let Ok(mut body) = self.lower_block_stmts(&pcode.blocks[block]) else {
                return false;
            };
            self.terminator_cache.remove(&block);
            let Ok(LoweredTerminator::Cond {
                cond,
                true_target,
                false_target: Some(false_target),
                ..
            }) = self.lower_block_terminator(block)
            else {
                return false;
            };
            let successors = &self.heritage_successors[block];
            let true_successor = successors
                .iter()
                .copied()
                .find(|&target| self.block_target_key(target) == true_target);
            let false_successor = successors
                .iter()
                .copied()
                .find(|&target| self.block_target_key(target) == false_target);
            let (Some(true_successor), Some(false_successor)) = (true_successor, false_successor)
            else {
                return false;
            };
            if true_successor == false_successor {
                return false;
            }
            let snapshot = self.next_unused_temp_binding_name(&NirType::Bool);
            self.temps.insert(
                snapshot.clone(),
                PreHirBinding {
                    name: snapshot.clone(),
                    ty: NirType::Bool,
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::TempPreserved),
                    initializer: None,
                },
            );
            self.ssa_emission.conditional_edges.insert(
                block,
                SsaConditionalCopies {
                    condition: cond,
                    snapshot: snapshot.clone(),
                    true_successor,
                    false_successor,
                },
            );
            // Structuring and edge copies consume the same captured decision.
            // A move may overwrite an operand of the original condition.
            self.terminator_cache.insert(
                block,
                LoweredTerminator::Cond {
                    origin: Default::default(),
                    cond: PreHirExpr::Var(snapshot),
                    true_target,
                    false_target: Some(false_target),
                },
            );
            if self.append_ssa_edge_copies(block, &mut body).is_err() {
                return false;
            }
            self.lowered_block_stmts_cache
                .insert(block, std::rc::Rc::new(body));
        }
        true
    }

    /// Whether `value` reaches an observable use: a use other than a
    /// copy or cast, or a copy into a transported phi, following copies and
    /// casts forward.
    ///
    /// This is reachability over the copy graph, so every value is explored
    /// at most once per query. `seen` is never unwound: a value already seen
    /// has been (or is being) explored in full, and if it led anywhere
    /// observable the query has already answered `true`. Unwinding it on the
    /// way out made the walk enumerate every path instead of every value,
    /// which is exponential in the length of a chain of register swaps.
    /// A store of a preserved register's entry value into the function's own
    /// frame is the callee-save scaffold, not a use of the register's value.
    ///
    /// `is_callee_saved_push_store` proves the `push` form. MSVC x64 saves
    /// into the caller-provided home area instead (`mov [rsp+0x10], rsi`
    /// before the frame is allocated), and the epilogue reloads it. That
    /// store read the entry value of the whole register, so every piece of
    /// it (`sil`) looked like it carried a caller value in, the storage was
    /// refused, and the legacy lookup printed `rsi` while the `xor sil, sil`
    /// and `mov sil, 1` that reach the read were emitted under temps and
    /// deleted as dead (#2125 C). Only the entry value is exempt, and only
    /// for a register the convention preserves and a frame address.
    fn is_callee_saved_entry_spill(
        &self,
        site: SsaUseSite,
        op: &PcodeOp,
        value: SsaValueId,
    ) -> bool {
        if !self
            .scalar_ssa
            .value(value)
            .is_some_and(|value| value.definition == SsaValueDefinition::Input)
        {
            return false;
        }
        let block = &self.pcode.blocks[site.block as usize];
        // The register is stored directly, or (the SLEIGH x86 form) copied
        // into an instruction-local temporary that the same instruction
        // stores and nothing else reads. Only the stored value counts: a
        // preserved register used in the address is a real read.
        let (saved, store_idx) = match op.opcode {
            PcodeOpcode::Store if site.input == 2 && op.inputs.len() >= 3 => {
                (&op.inputs[2], site.op as usize)
            }
            PcodeOpcode::Copy if site.input == 0 => {
                let Some(temp) = op.output.as_ref().filter(|out| !is_register_varnode(out)) else {
                    return false;
                };
                let same_instruction = block
                    .ops
                    .iter()
                    .enumerate()
                    .skip(site.op as usize + 1)
                    .take_while(|(_, later)| later.address == op.address);
                let mut store_idx = None;
                for (idx, later) in same_instruction {
                    if later.output.as_ref() == Some(temp) {
                        return false;
                    }
                    if !later.inputs.contains(temp) {
                        continue;
                    }
                    let stores_it = later.opcode == PcodeOpcode::Store
                        && later.inputs.len() >= 3
                        && &later.inputs[2] == temp
                        && later.inputs[..2].iter().all(|input| input != temp);
                    if !stores_it || store_idx.replace(idx).is_some() {
                        return false;
                    }
                }
                let Some(store_idx) = store_idx else {
                    return false;
                };
                (&op.inputs[0], store_idx)
            }
            _ => return false,
        };
        if !is_register_varnode(saved) || !self.is_callee_saved_register_varnode(saved) {
            return false;
        }
        let store = &block.ops[store_idx];
        let use_site = LoweringSite {
            block_idx: site.block as usize,
            op_idx: store_idx,
        };
        // The slot must lie in the caller's frame, above the entry stack
        // pointer (a register-parameter home area). A push into the callee's
        // own frame is the prologue's save, which `is_callee_saved_push_store`
        // owns; admitting it here let the plan emit a frame-saved register
        // whose redefinitions it then lost.
        matches!(
            self.resolve_fixed_frame_stack_address_at(
                &store.inputs[1],
                use_site,
                &mut HashSet::default(),
            ),
            Some((StackBase::Rsp, offset)) if offset > self.frame.stack_frame_size
        )
    }

    /// Instructions that save a preserved register's entry value for the
    /// callee-save scaffold. The statement lowered from one copies the
    /// register into its frame slot; the register holds the caller's value
    /// there, so that read is not a read of an uninitialized binding. Without
    /// this, emitting any piece of the register declined the whole plan.
    fn ssa_callee_saved_spill_origins(&self) -> BTreeSet<u64> {
        self.scalar_ssa
            .operation_inputs
            .iter()
            .filter_map(|(site, pieces)| {
                let op = &self.pcode.blocks[site.block as usize].ops[site.op as usize];
                pieces
                    .iter()
                    .any(|piece| self.is_callee_saved_entry_spill(*site, op, piece.value))
                    .then_some(op.address)
            })
            .collect()
    }

    /// Whether `value` is an incoming value of some phi. An upper lane of a
    /// parameter register that is only read where it is defined is rebuilt
    /// into the whole parameter by the legacy lookup; one that meets another
    /// definition at a join has no such name, and dropping it dropped the
    /// definitions that do not reach the join on every path.
    fn ssa_value_is_phi_operand(&self, value: SsaValueId) -> bool {
        self.ssa_use_index().is_phi_operand(value)
    }

    fn ssa_value_has_observable_use(&self, value: SsaValueId) -> bool {
        self.ssa_value_has_observable_use_inner(value, &mut BTreeSet::new())
    }

    fn ssa_value_has_observable_use_inner(
        &self,
        value: SsaValueId,
        seen: &mut BTreeSet<SsaValueId>,
    ) -> bool {
        if !seen.insert(value) {
            return false;
        }
        // Where the value is read comes from the reverse def-use index: the
        // copies and the inputs below are every one that names `value`, in the
        // order a walk over all of them met them.
        let uses = self.ssa_use_index();
        if uses
            .copy_destinations(value)
            .iter()
            .any(|destination| self.ssa_emission.transported_phis.contains(destination))
        {
            return true;
        }
        let value_size = self.scalar_ssa.values[value.0 as usize].storage.size;
        let mut judged = None;
        let observable = uses.readers(value).iter().any(|(site, byte_offset)| {
            // An input holding the value in two pieces is listed twice; keep
            // the piece offset so distinct slices are checked independently.
            if judged.replace((*site, *byte_offset)) == Some((*site, *byte_offset)) {
                return false;
            }
            let op = &self.pcode.blocks[site.block as usize].ops[site.op as usize];
            if self.is_callee_saved_push_store(op)
                || self.is_callee_saved_entry_spill(*site, op, value)
            {
                return false;
            }
            // An operation that operand lowering folds to a constant
            // (`xor r, r`, `sub r, r`, `and r, 0`, `mult r, 0`) reads
            // nothing: no emitted statement mentions its inputs. Counted
            // as a read, `xor edx, edx` makes the register look like it
            // carries a caller value in, and its whole storage is refused
            // (#1986). The predicate is the one `lower_binary_op` folds by.
            if binary_op_folds_to_constant_zero(op) {
                return false;
            }
            // An `IntAnd` whose constant mask zeroes every bit of this piece
            // does not observe the piece (e.g. `andi a0, a0, 7` zeroes the
            // upper 32-bit lane of a 64-bit parameter register).
            if self.int_and_masks_out_piece(*site, *byte_offset, value_size) {
                return false;
            }
            if matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::Cast) {
                if let Some(outputs) = self.scalar_ssa.operation_outputs.get(&SsaOpSite {
                    block: site.block,
                    op: site.op,
                }) {
                    return outputs
                        .iter()
                        .any(|piece| self.ssa_value_has_observable_use_inner(piece.value, seen));
                }
            }
            true
        });
        observable
    }

    fn int_and_masks_out_piece(&self, site: SsaUseSite, byte_offset: u32, piece_size: u32) -> bool {
        let op = &self.pcode.blocks[site.block as usize].ops[site.op as usize];
        if op.opcode != PcodeOpcode::IntAnd || op.inputs.len() != 2 {
            return false;
        }
        let other_idx = match site.input {
            0 => 1,
            1 => 0,
            _ => return false,
        };
        let input_vn = &op.inputs[site.input as usize];
        let other_vn = &op.inputs[other_idx];
        if input_vn.size == 0
            || input_vn.size > 8
            || other_vn.size != input_vn.size
            || piece_size == 0
            || piece_size > 8
        {
            return false;
        }
        let Some(mask) = self.resolve_unsigned_const_bits_at(
            other_vn,
            Some(LoweringSite {
                block_idx: site.block as usize,
                op_idx: site.op as usize,
            }),
            &mut HashSet::default(),
        ) else {
            return false;
        };
        let shift = self.ssa_piece_shift(input_vn.size, byte_offset, piece_size);
        let width_bits = piece_size.saturating_mul(8);
        if shift >= 64 {
            return false;
        }
        let lane_mask = if width_bits >= 64 {
            u64::MAX
        } else {
            ((1u64 << width_bits) - 1) << shift
        };
        mask & lane_mask == 0
    }

    fn resolve_unsigned_const_bits_at(
        &self,
        vn: &Varnode,
        use_site: Option<LoweringSite>,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Option<u64> {
        let bits = vn.size.checked_mul(8)?;
        if bits == 0 || bits > 64 {
            return None;
        }
        let width_mask = if bits == 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        };
        if vn.is_constant {
            return Some((vn.constant_val as u64) & width_mask);
        }
        if !is_register_space_id(vn.space_id) && !is_unique_space_id(vn.space_id) {
            return None;
        }
        let key = VarnodeKey::from(vn);
        if !visiting.insert(key.clone()) {
            return None;
        }
        let resolved = self.lookup_def_site_at(vn, use_site).and_then(|(def, op)| {
            let input = op.inputs.first()?;
            match op.opcode {
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt => self
                    .resolve_unsigned_const_bits_at(input, Some(def), visiting)
                    .map(|val| val & width_mask),
                PcodeOpcode::IntSExt => {
                    let src_bits = input.size.checked_mul(8)?;
                    if src_bits == 0 || src_bits > 64 {
                        return None;
                    }
                    let val = self.resolve_unsigned_const_bits_at(input, Some(def), visiting)?;
                    let sign_bit = 1u64 << (src_bits - 1);
                    let extended = if val & sign_bit == 0 {
                        val
                    } else if src_bits == 64 {
                        val
                    } else {
                        val | !((1u64 << src_bits) - 1)
                    };
                    Some(extended & width_mask)
                }
                _ => None,
            }
        });
        visiting.remove(&key);
        resolved
    }

    /// The value each block leaves in each emitted storage it writes: the
    /// piece of that storage in the last operation of the block that has
    /// one, which is what `ssa_emitted_value_at_point` finds from the end of
    /// the block before it falls back to the block's entry value.
    fn ssa_values_written_last(&self) -> BuilderCacheMap<(usize, SsaStorageKey), SsaValueId> {
        let mut written = BuilderCacheMap::default();
        for (block, pcode) in self.pcode.blocks.iter().enumerate() {
            let sites = SsaOpSite {
                block: block as u32,
                op: 0,
            }..SsaOpSite {
                block: block as u32,
                op: pcode.ops.len() as u32,
            };
            // Later operations replace earlier ones; within one operation
            // the first piece of a storage is the one that counts.
            for pieces in self
                .scalar_ssa
                .operation_outputs
                .range(sites)
                .map(|(_, pieces)| pieces)
            {
                for piece in pieces.iter().rev() {
                    let storage = self.scalar_ssa.values[piece.value.0 as usize].storage;
                    if self.ssa_emission.storages.contains(&storage) {
                        written.insert((block, storage), piece.value);
                    }
                }
            }
        }
        written
    }

    fn prepare_ssa_entry_values(&mut self) {
        let storages: Vec<_> = self.ssa_emission.storages.iter().copied().collect();
        let written_last = self.ssa_values_written_last();
        loop {
            let old = self.ssa_emission.entry_values.len();
            for block in 0..self.pcode.blocks.len() {
                for &storage in &storages {
                    if self
                        .ssa_emission
                        .entry_values
                        .contains_key(&(block, storage))
                    {
                        continue;
                    }
                    let phi = self
                        .scalar_ssa
                        .phis
                        .get(&(block as u32))
                        .and_then(|phis| phis.iter().find(|phi| phi.storage == storage));
                    let incoming = if let Some(phi) = phi {
                        Some(phi.output)
                    } else if block == 0 {
                        self.scalar_ssa.inputs.get(&storage).copied()
                    } else {
                        let predecessors = &self.heritage_predecessors[block];
                        let values = predecessors
                            .iter()
                            .map(|&pred| {
                                let leaves =
                                    written_last.get(&(pred, storage)).copied().or_else(|| {
                                        self.ssa_emission
                                            .entry_values
                                            .get(&(pred, storage))
                                            .copied()
                                    });
                                #[cfg(any(test, debug_assertions))]
                                debug_assert_eq!(
                                    leaves,
                                    self.ssa_emitted_value_at_point(
                                        storage,
                                        LoweringSite {
                                            block_idx: pred,
                                            op_idx: self.pcode.blocks[pred].ops.len(),
                                        },
                                    ),
                                    "the last write of a block is what a scan from its end finds"
                                );
                                leaves
                            })
                            .collect::<Option<Vec<_>>>();
                        values.and_then(|values| {
                            values
                                .first()
                                .copied()
                                .filter(|first| values.iter().all(|value| value == first))
                        })
                    };
                    if let Some(value) = incoming {
                        self.ssa_emission
                            .entry_values
                            .insert((block, storage), value);
                    }
                }
            }
            if old == self.ssa_emission.entry_values.len() {
                break;
            }
        }
    }

    fn ssa_emitted_value_at_point(
        &self,
        storage: SsaStorageKey,
        site: LoweringSite,
    ) -> Option<SsaValueId> {
        for op in (0..site.op_idx).rev() {
            if let Some(piece) = self
                .scalar_ssa
                .operation_outputs
                .get(&SsaOpSite {
                    block: site.block_idx as u32,
                    op: op as u32,
                })
                .and_then(|pieces| {
                    pieces.iter().find(|piece| {
                        self.scalar_ssa.values[piece.value.0 as usize].storage == storage
                    })
                })
            {
                return Some(piece.value);
            }
        }
        self.ssa_emission
            .entry_values
            .get(&(site.block_idx, storage))
            .copied()
    }

    /// Whether the plan names any part of `vn`. A wider or narrower view of
    /// an emitted storage is still its value: `r12 = zext(r12d)` writes two
    /// emitted pieces under one output that is not itself a storage key.
    pub(super) fn ssa_emission_owns(&self, vn: &Varnode) -> bool {
        let Some(end) = vn.offset.checked_add(u64::from(vn.size)) else {
            return false;
        };
        !vn.is_constant
            && self.ssa_emission.storages.iter().any(|storage| {
                storage.space_id == vn.space_id
                    && storage.offset < end
                    && vn.offset < storage.offset.saturating_add(u64::from(storage.size))
            })
    }

    /// Temporaries whose every read the plan must find initialized.
    ///
    /// All of them, with one exception: a binding named after a register
    /// the plan does not name. That name is the register itself, and a read
    /// of it before the function writes it is what the caller left there --
    /// the legacy path's own reading of a live-in, which the plan neither
    /// introduces nor changes. Declining for it keeps that read exactly as
    /// it is and throws away every name the plan had right.
    pub(super) fn ssa_initialization_tracked_names(&self) -> BTreeSet<String> {
        let emitted: BTreeSet<&String> = self
            .ssa_emission
            .bindings
            .values()
            .chain(self.ssa_emission.operation_bindings.values())
            .chain(
                self.ssa_emission
                    .conditional_edges
                    .values()
                    .map(|branch| &branch.snapshot),
            )
            .collect();
        // Register name -> whether any access under that name touches an
        // emitted storage. One touching access is enough to keep it tracked:
        // the plan then owes that name a definition on every path. The
        // return registers are read by return recovery without an op.
        let returned = self.register_namer().return_registers();
        let accesses: BTreeSet<(u64, u64, u32)> = self
            .pcode
            .blocks
            .iter()
            .flat_map(|block| &block.ops)
            .flat_map(|op| op.inputs.iter().chain(op.output.iter()))
            .chain(&returned)
            .filter(|vn| !vn.is_constant && is_register_varnode(vn))
            .map(|vn| (vn.space_id, vn.offset, vn.size))
            .collect();
        let mut register_names = BTreeMap::<String, bool>::new();
        for (space_id, offset, size) in accesses {
            if let Some(name) = self.sla_hw_name(offset, size) {
                *register_names.entry(name).or_default() |= self.ssa_emission_owns(&Varnode {
                    space_id,
                    offset,
                    size,
                    is_constant: false,
                    constant_val: 0,
                });
            }
        }
        self.temps
            .keys()
            .filter(|name| emitted.contains(name) || register_names.get(*name) != Some(&false))
            .cloned()
            .collect()
    }

    pub(super) fn ssa_emitted_read(&self, vn: &Varnode) -> Option<PreHirExpr> {
        let site = self.current_lowering_site?;
        let block = self.pcode_block_idx(site.block_idx);
        let operation = self.pcode.blocks.get(block)?.ops.get(site.op_idx);
        let pieces = operation
            .and_then(|op| {
                op.inputs
                    .iter()
                    .position(|input| VarnodeKey::from(input) == VarnodeKey::from(vn))
            })
            .and_then(|input| {
                self.scalar_ssa.operation_inputs.get(&SsaUseSite {
                    block: block as u32,
                    op: site.op_idx as u32,
                    input: input as u32,
                })
            })
            .cloned();
        // Only the Return's implicit read names the register model's own
        // spelling of the return register; every other synthetic read (a
        // call's argument slots) is looked up exactly as it is written.
        let read_space = if operation.is_some_and(|op| op.opcode == PcodeOpcode::Return) {
            lift_register_space(vn.space_id)
        } else {
            vn.space_id
        };
        let pieces = pieces.or_else(|| {
            // Synthetic ABI/return reads must have an exact reaching SSA
            // identity as well. A missing phi for an implicit join read is
            // ambiguous and never becomes a "nearest definition" guess.
            let mut pieces = Vec::new();
            let mut offset = 0;
            while offset < vn.size {
                let storage = self.ssa_emission.storages.iter().find(|storage| {
                    storage.space_id == read_space
                        && storage.offset == vn.offset + u64::from(offset)
                        && storage.size <= vn.size - offset
                })?;
                let at = LoweringSite {
                    block_idx: block,
                    op_idx: site.op_idx,
                };
                // No operation reads the register here, so the call that
                // last wrote it is not visible in the scalar SSA.
                if self.ssa_storage_is_return_piece(*storage)
                    && self.ssa_register_state_at(*storage, at) != SsaRegisterState::Value
                {
                    return None;
                }
                let value = self.ssa_emitted_value_at_point(*storage, at)?;
                pieces.push(SsaAccessPiece {
                    value,
                    byte_offset: offset,
                });
                offset += storage.size;
            }
            Some(pieces)
        })?;
        if pieces.is_empty() || vn.size > 8 {
            return None;
        }
        // A contained view of one complete producer can read its original
        // snapshot. Splitting and recombining the same value loses useful
        // width evidence without adding a new identity.
        let first = self.scalar_ssa.value(pieces[0].value)?;
        if let SsaValueDefinition::Operation(producer) = first.definition
            && pieces.iter().all(|piece| {
                self.scalar_ssa.values[piece.value.0 as usize].definition == first.definition
            })
            && let Some(output) = self.pcode.blocks[producer.block as usize].ops
                [producer.op as usize]
                .output
                .as_ref()
                .filter(|output| {
                    output.space_id == vn.space_id
                        && output.offset <= vn.offset
                        && vn
                            .offset
                            .checked_add(u64::from(vn.size))
                            .is_some_and(|end| {
                                output
                                    .offset
                                    .checked_add(u64::from(output.size))
                                    .is_some_and(|limit| end <= limit)
                            })
                })
            && let Some(name) = self.ssa_emission.operation_bindings.get(&producer)
        {
            let raw = PreHirExpr::Var(name.clone());
            if VarnodeKey::from(output) == VarnodeKey::from(vn) {
                return Some(raw);
            }
            let shift =
                self.ssa_piece_shift(output.size, (vn.offset - output.offset) as u32, vn.size);
            let view_size = (shift / 8 + vn.size).next_power_of_two();
            let viewed = PreHirExpr::Cast {
                ty: type_from_size(view_size, false),
                expr: Box::new(raw),
            };
            let shifted = if shift == 0 {
                viewed
            } else {
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shr,
                    lhs: Box::new(viewed),
                    rhs: Box::new(PreHirExpr::Const(
                        i64::from(shift),
                        type_from_size(view_size, false),
                    )),
                    ty: type_from_size(view_size, false),
                }
            };
            return Some(ssa_piece_view(shifted, vn.size));
        }
        if let Some(window) = self.ssa_lane_web_read(&pieces, vn.size) {
            return Some(window);
        }
        let ty = type_from_size(vn.size, false);
        let mut combined = None;
        // The Return's ABI read takes the register's whole width, but a piece
        // that is zero on every path adds nothing to the value it returns.
        let at_return = operation.is_some_and(|op| op.opcode == PcodeOpcode::Return);
        for piece in &pieces {
            let value = self.scalar_ssa.value(piece.value)?;
            if at_return
                && self.ssa_emission.zero_values.contains(&piece.value)
                && self.ssa_storage_is_translated_return_piece(value.storage)
            {
                continue;
            }
            let name = self.ssa_emission.bindings.get(&piece.value)?;
            let lane = self.ssa_lane_piece(piece.value, value.storage.size);
            if lane.is_none() && pieces.len() == 1 && value.storage.size == vn.size {
                return Some(PreHirExpr::Var(name.clone()));
            }
            let narrowed = lane.unwrap_or_else(|| {
                ssa_piece_view(PreHirExpr::Var(name.clone()), value.storage.size)
            });
            let widened = PreHirExpr::Cast {
                ty: ty.clone(),
                expr: Box::new(narrowed),
            };
            let shift = self.ssa_piece_shift(vn.size, piece.byte_offset, value.storage.size);
            let positioned = if shift == 0 {
                widened
            } else {
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shl,
                    lhs: Box::new(widened),
                    rhs: Box::new(PreHirExpr::Const(i64::from(shift), ty.clone())),
                    ty: ty.clone(),
                }
            };
            combined = Some(match combined {
                None => positioned,
                Some(lhs) => PreHirExpr::Binary {
                    op: PreHirBinaryOp::Or,
                    lhs: Box::new(lhs),
                    rhs: Box::new(positioned),
                    ty: ty.clone(),
                },
            });
        }
        combined.or_else(|| Some(PreHirExpr::Const(0, ty)))
    }

    pub(in crate::midend) fn ssa_emitted_definition(
        &self,
        block: usize,
        op: usize,
    ) -> Option<String> {
        let site = SsaOpSite {
            block: block as u32,
            op: op as u32,
        };
        if let Some(name) = self.ssa_emission.operation_bindings.get(&site) {
            return Some(name.clone());
        }
        let pieces = self.scalar_ssa.operation_outputs.get(&site)?;
        let [piece] = pieces.as_slice() else {
            return None;
        };
        self.ssa_emission.bindings.get(&piece.value).cloned()
    }

    pub(super) fn ssa_piece_shift(&self, size: u32, offset: u32, piece_size: u32) -> u32 {
        let bytes = if self.options.is_big_endian {
            size.saturating_sub(offset.saturating_add(piece_size))
        } else {
            offset
        };
        bytes * 8
    }

    /// The values that are zero on every path.
    ///
    /// A zero-extension writes nothing but zeros above its input, so a piece
    /// of its output wholly past that input is zero. A phi is zero when every
    /// operand is; a loop-carried one is read optimistically (its own value
    /// around the back edge is zero if the other operands are).
    fn ssa_zero_values(&self) -> BTreeSet<SsaValueId> {
        let mut zero = BTreeSet::new();
        for (site, pieces) in &self.scalar_ssa.operation_outputs {
            let op = &self.pcode.blocks[site.block as usize].ops[site.op as usize];
            let (Some(output), Some(input)) = (op.output.as_ref(), op.inputs.first()) else {
                continue;
            };
            for piece in pieces {
                let size = self.scalar_ssa.values[piece.value.0 as usize].storage.size;
                let byte = self.ssa_piece_shift(output.size, piece.byte_offset, size) / 8;
                let is_zero = match op.opcode {
                    PcodeOpcode::IntZExt => byte >= input.size,
                    // The window of a constant that holds no set bit.
                    PcodeOpcode::Copy if input.is_constant && input.size == output.size => {
                        let window = 1u128.checked_shl(size * 8).map_or(u128::MAX, |bit| bit - 1);
                        (u128::from(input.constant_val as u64)
                            .checked_shr(byte * 8)
                            .unwrap_or(0))
                            & window
                            == 0
                    }
                    _ => false,
                };
                if is_zero {
                    zero.insert(piece.value);
                }
            }
        }
        let phis: Vec<&NirPhiNode> = self.scalar_ssa.phis.values().flatten().collect();
        let mut candidates: BTreeSet<SsaValueId> = phis
            .iter()
            .filter(|phi| !phi.operands.is_empty())
            .map(|phi| phi.output)
            .collect();
        loop {
            let before = candidates.len();
            for phi in &phis {
                if candidates.contains(&phi.output)
                    && !phi.operands.iter().all(|operand| {
                        zero.contains(&operand.value) || candidates.contains(&operand.value)
                    })
                {
                    candidates.remove(&phi.output);
                }
            }
            if candidates.len() == before {
                break;
            }
        }
        zero.extend(candidates);
        zero
    }

    pub(super) fn ssa_definition_piece_stmts(
        &self,
        block: usize,
        op: usize,
        name: &str,
    ) -> Vec<PreHirStmt> {
        let site = SsaOpSite {
            block: block as u32,
            op: op as u32,
        };
        let Some(pieces) = self
            .scalar_ssa
            .operation_outputs
            .get(&site)
            .filter(|pieces| pieces.len() > 1)
        else {
            return Vec::new();
        };
        if self.ssa_write_is_lane_web(pieces) {
            // The write assigned the web's binding itself.
            return Vec::new();
        }
        let size = self.pcode.blocks[block].ops[op]
            .output
            .as_ref()
            .expect("validated output")
            .size;
        pieces
            .iter()
            .filter(|piece| !self.ssa_emission.dead_pieces.contains(&piece.value))
            .map(|piece| {
                let value = &self.scalar_ssa.values[piece.value.0 as usize];
                let shift = self.ssa_piece_shift(size, piece.byte_offset, value.storage.size);
                // Bits above this physical window cannot contribute after
                // the unsigned shift and piece-width truncation. Keep only
                // the smallest supported view containing the whole window;
                // upper windows still retain the full producer width.
                let view_size = (shift / 8 + value.storage.size).next_power_of_two();
                let raw = PreHirExpr::Cast {
                    ty: type_from_size(view_size, false),
                    expr: Box::new(PreHirExpr::Var(name.into())),
                };
                let shifted = if shift == 0 {
                    raw
                } else {
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shr,
                        lhs: Box::new(raw),
                        rhs: Box::new(PreHirExpr::Const(
                            i64::from(shift),
                            type_from_size(size, false),
                        )),
                        ty: type_from_size(size, false),
                    }
                };
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var(self.ssa_emission.bindings[&piece.value].clone()),
                    rhs: ssa_piece_view(shifted, value.storage.size),
                }
            })
            .collect()
    }

    fn ssa_edge_copy_pairs(
        &self,
        predecessor: usize,
        successor: usize,
    ) -> Vec<(String, String, NirType)> {
        self.ssa_emission
            .copies
            .get(&(predecessor, successor))
            .into_iter()
            .flatten()
            .filter_map(|copy| {
                let source = self.ssa_emission.bindings.get(&copy.source)?;
                let destination = self.ssa_emission.bindings.get(&copy.destination)?;
                (source != destination).then(|| {
                    (
                        destination.clone(),
                        source.clone(),
                        ssa_piece_type(copy.storage.size),
                    )
                })
            })
            .collect()
    }

    pub(super) fn ssa_edge_copy_stmts(
        &mut self,
        predecessor: usize,
        successor: usize,
    ) -> Vec<PreHirStmt> {
        let copies = self.ssa_edge_copy_pairs(predecessor, successor);
        let scheduled = schedule_parallel_copies(copies.clone(), |ty| {
            let name = self.next_unused_temp_binding_name(ty);
            self.temps.insert(
                name.clone(),
                PreHirBinding {
                    name: name.clone(),
                    ty: ty.clone(),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::Temp),
                    initializer: None,
                },
            );
            name
        });
        if cfg!(debug_assertions)
            || fission_midend_core::ir::ValidationMode::from_env()
                == fission_midend_core::ir::ValidationMode::VerifyEach
        {
            if let Err(violation) = validate_parallel_copy_schedule(
                &copies,
                &scheduled,
                "ssa_edge_copy_stmts",
                0,
                Some((predecessor as u32, successor as u32)),
            ) {
                debug_assert!(false, "invalid parallel-copy schedule: {violation}");
            }
        }
        scheduled
    }

    pub(super) fn append_ssa_edge_copies(
        &mut self,
        block: usize,
        body: &mut Vec<PreHirStmt>,
    ) -> Result<(), MlilPreviewError> {
        let successors = self
            .heritage_successors
            .get(block)
            .cloned()
            .unwrap_or_default();
        if successors.len() == 1 {
            body.extend(self.ssa_edge_copy_stmts(block, successors[0]));
        } else if let Some(branch) = self.ssa_emission.conditional_edges.get(&block).cloned() {
            if super::debug::preview_builder_diag_enabled() {
                let first = self.ssa_edge_copy_pairs(block, branch.true_successor);
                let second = self.ssa_edge_copy_pairs(block, branch.false_successor);
                eprintln!(
                    "[DIAG] SSA parallel edge observation: block={} true={} false={} identical={}",
                    block,
                    first.len(),
                    second.len(),
                    first == second
                );
            }
            let then_body = self.ssa_edge_copy_stmts(block, branch.true_successor);
            let else_body = self.ssa_edge_copy_stmts(block, branch.false_successor);
            body.push(PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var(branch.snapshot.clone()),
                rhs: branch.condition,
            });
            body.push(PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var(branch.snapshot),
                then_body: then_body.into(),
                else_body: else_body.into(),
            });
        }
        Ok(())
    }
}

/// The names whose initialization the plan owes, numbered once so that a
/// definition state is a bit vector instead of a set of cloned strings.
///
/// A name outside this set is never owed a definition, so only tracked names
/// are ever recorded in a state: nothing reads the others.
struct SsaTrackedNames {
    names: Vec<String>,
    index: HashMap<String, usize>,
    /// Instructions whose register-to-slot copy reads a preserved
    /// register's entry value (`ssa_callee_saved_spill_origins`).
    spill_origins: BTreeSet<u64>,
}

/// Which tracked names are defined at a point; bit `i` is `names[i]`.
#[derive(Clone, PartialEq, Eq)]
struct SsaInitState(Vec<u64>);

impl SsaInitState {
    fn insert(&mut self, bit: usize) {
        self.0[bit / 64] |= 1 << (bit % 64);
    }

    fn contains(&self, bit: usize) -> bool {
        self.0[bit / 64] & (1 << (bit % 64)) != 0
    }

    fn intersect_with(&mut self, other: &Self) {
        for (word, other) in self.0.iter_mut().zip(&other.0) {
            *word &= other;
        }
    }

    fn union_with(&mut self, other: &Self) {
        for (word, other) in self.0.iter_mut().zip(&other.0) {
            *word |= other;
        }
    }
}

impl SsaTrackedNames {
    fn new(names: &BTreeSet<String>) -> Self {
        let names: Vec<String> = names.iter().cloned().collect();
        let index = names
            .iter()
            .enumerate()
            .map(|(bit, name)| (name.clone(), bit))
            .collect();
        Self {
            names,
            index,
            spill_origins: BTreeSet::new(),
        }
    }

    fn with_spill_origins(mut self, origins: BTreeSet<u64>) -> Self {
        self.spill_origins = origins;
        self
    }

    /// A callee-save spill: a bare register copied into a slot by a save
    /// instruction reads the caller's value, which is defined on entry.
    fn reads_entry_value(&self, rhs: &PreHirExpr, origin: StmtOrigin) -> bool {
        matches!(rhs, PreHirExpr::Var(_))
            && origin
                .address()
                .is_some_and(|address| self.spill_origins.contains(&address))
    }

    fn empty(&self) -> SsaInitState {
        SsaInitState(vec![0; self.names.len().div_ceil(64)])
    }

    fn full(&self) -> SsaInitState {
        let mut state = self.empty();
        for bit in 0..self.names.len() {
            state.insert(bit);
        }
        state
    }

    /// The state holding exactly the tracked ones among `names`.
    fn state_of<'a>(&self, names: impl IntoIterator<Item = &'a String>) -> SsaInitState {
        let mut state = self.empty();
        for name in names {
            self.define(&mut state, name);
        }
        state
    }

    fn define(&self, state: &mut SsaInitState, name: &str) {
        if let Some(&bit) = self.index.get(name) {
            state.insert(bit);
        }
    }

    /// An untracked name is never owed a definition, so it always reads as
    /// initialized.
    fn is_initialized(&self, state: &SsaInitState, name: &str) -> bool {
        self.index.get(name).is_none_or(|&bit| state.contains(bit))
    }

    fn defined_names(&self, state: &SsaInitState) -> BTreeSet<&str> {
        (0..self.names.len())
            .filter(|&bit| state.contains(bit))
            .map(|bit| self.names[bit].as_str())
            .collect()
    }
}

fn ssa_expr_initialized(
    expr: &PreHirExpr,
    state: &SsaInitState,
    tracked: &SsaTrackedNames,
) -> bool {
    let valid = |expr| ssa_expr_initialized(expr, state, tracked);
    match expr {
        PreHirExpr::Var(name) => tracked.is_initialized(state, name),
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => valid(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => valid(lhs) && valid(rhs),
        PreHirExpr::Index { base, index, .. } => valid(base) && valid(index),
        PreHirExpr::Call { args, .. } => args.iter().all(valid),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => valid(cond) && valid(then_expr) && valid(else_expr),
        PreHirExpr::Const(_, _)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::AddressOfGlobal(_) => true,
    }
}

fn ssa_transfer_definitions(
    body: &[PreHirStmt],
    state: &mut SsaInitState,
    tracked: &SsaTrackedNames,
    decision: Option<(&str, bool)>,
    check_reads: bool,
) -> bool {
    for stmt in body {
        match stmt {
            PreHirStmt::Assign {
                lhs, rhs, origin, ..
            } => {
                if check_reads
                    && !tracked.reads_entry_value(rhs, *origin)
                    && !ssa_expr_initialized(rhs, state, tracked)
                {
                    return false;
                }
                let destination_exprs: Vec<&PreHirExpr> = match lhs {
                    PreHirLValue::Var(name) => {
                        tracked.define(state, name);
                        Vec::new()
                    }
                    PreHirLValue::Deref { ptr, .. } => vec![ptr],
                    PreHirLValue::Index { base, index, .. } => vec![base, index],
                    PreHirLValue::FieldAccess { base, .. } => vec![base],
                };
                if check_reads
                    && destination_exprs
                        .iter()
                        .any(|expr| !ssa_expr_initialized(expr, state, tracked))
                {
                    return false;
                }
            }
            PreHirStmt::Block(body) => {
                if !ssa_transfer_definitions(body, state, tracked, decision, check_reads) {
                    return false;
                }
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                if check_reads && !ssa_expr_initialized(cond, state, tracked) {
                    return false;
                }
                if let Some((name, taken)) = decision
                    .filter(|(name, _)| matches!(cond, PreHirExpr::Var(var) if var == *name))
                {
                    let _ = name;
                    if !ssa_transfer_definitions(
                        if taken { then_body } else { else_body },
                        state,
                        tracked,
                        decision,
                        check_reads,
                    ) {
                        return false;
                    }
                } else {
                    let mut then_state = state.clone();
                    let mut else_state = state.clone();
                    if !ssa_transfer_definitions(
                        then_body,
                        &mut then_state,
                        tracked,
                        decision,
                        check_reads,
                    ) || !ssa_transfer_definitions(
                        else_body,
                        &mut else_state,
                        tracked,
                        decision,
                        check_reads,
                    ) {
                        return false;
                    }
                    then_state.intersect_with(&else_state);
                    *state = then_state;
                }
            }
            PreHirStmt::Expr(expr, _)
            | PreHirStmt::Return(Some(expr), _)
            | PreHirStmt::VaStart { va_list: expr, .. } => {
                if check_reads && !ssa_expr_initialized(expr, state, tracked) {
                    return false;
                }
            }
            PreHirStmt::Return(None, _) => {}
            // Block lowering should not contain independent nonlocal control;
            // those shapes need their own edge correspondence proof.
            _ => return false,
        }
    }
    true
}

/// The tracked names `body` reads before they are defined, entered with
/// `input`: what the initialization check refused, for the diagnostics.
fn ssa_undefined_reads(
    body: &[PreHirStmt],
    input: &SsaInitState,
    tracked: &SsaTrackedNames,
) -> Vec<String> {
    tracked
        .names
        .iter()
        .enumerate()
        .filter(|&(bit, _)| {
            // Everything but this one name is taken as defined.
            let mut state = tracked.full();
            if !input.contains(bit) {
                state.0[bit / 64] &= !(1 << (bit % 64));
            }
            !ssa_transfer_definitions(body, &mut state, tracked, None, true)
        })
        .map(|(_, name)| name.clone())
        .collect()
}

pub(super) fn ssa_piece_type(size: u32) -> NirType {
    type_from_size(size.next_power_of_two(), false)
}

#[cfg(test)]
#[path = "ssa_emission_index_tests.rs"]
mod index_tests;

#[cfg(test)]
mod observable_use_reachability_tests {
    use crate::midend::orchestrate::builder_names::render_mlil_preview;
    use fission_midend_core::ir::MlilPreviewOptions;
    use fission_pcode_ir::PcodeFunction;
    use fission_sleigh::runtime::{RuntimeSleighFrontend, build_cfg_blocks};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::mpsc;
    use std::time::Duration;

    const BASE: u64 = 0x1000;

    pub(super) fn lift_x86_32(code: &[u8]) -> PcodeFunction {
        let frontend =
            RuntimeSleighFrontend::new_for_language("x86:LE:32:default").expect("x86-32 runtime");
        let (mut ops, mut lengths, mut addresses) = (Vec::new(), BTreeMap::new(), Vec::new());
        let mut at = 0usize;
        while at < code.len() {
            let address = BASE + at as u64;
            let (lifted, length) = frontend
                .decode_and_lift_with_len(&code[at..], address)
                .unwrap_or_else(|e| panic!("lift at {at:#x}: {e}"));
            addresses.push(address);
            lengths.insert(address, length as u64);
            ops.extend(lifted);
            at += length as usize;
        }
        let blocks = build_cfg_blocks(
            BASE,
            &addresses,
            &lengths,
            ops,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
        );
        PcodeFunction { blocks }
    }

    /// Found by the decompile-pipeline fuzz target: 43 `xchg eax, esi`
    /// followed by `das`. Each swap's values reach the next swap through
    /// several copies, so walking every path through the copy graph doubled
    /// per instruction and the render never finished. Walking every value
    /// once renders it in well under a second; the bound only separates
    /// "finishes" from "exponential".
    #[test]
    fn a_long_chain_of_register_swaps_renders_in_bounded_time() {
        let mut code = vec![0x96u8; 43]; // xchg eax, esi
        code.push(0x2f); // das
        let pcode = lift_x86_32(&code);
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            let result = render_mlil_preview(&pcode, "swaps", BASE, &MlilPreviewOptions::default());
            let _ = done.send(result.is_ok());
        });
        let rendered = finished
            .recv_timeout(Duration::from_secs(60))
            .expect("rendering 43 register swaps must not take exponential time");
        assert!(rendered, "the swap chain renders");
    }
}

#[cfg(test)]
mod initialization_tests {
    use super::*;

    fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.into()),
            rhs,
        }
    }

    #[test]
    fn previous_definition_is_required_even_when_a_later_write_exists() {
        let tracked = SsaTrackedNames::new(&["value".into()].into_iter().collect());
        let body = vec![assign("value", PreHirExpr::Var("value".into()))];
        assert!(!ssa_transfer_definitions(
            &body,
            &mut tracked.empty(),
            &tracked,
            None,
            true
        ));
        assert!(ssa_transfer_definitions(
            &body,
            &mut tracked.full(),
            &tracked,
            None,
            true
        ));
    }

    #[test]
    fn conditional_initialization_belongs_only_to_its_actual_edge() {
        let tracked: BTreeSet<String> = ["decision", "carrier"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let tracked = SsaTrackedNames::new(&tracked);
        let input = tracked.state_of(&["decision".to_string()]);
        let body = vec![PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("decision".into()),
            then_body: vec![assign("carrier", PreHirExpr::Const(7, NirType::Unknown))].into(),
            else_body: Vec::new().into(),
        }];
        for (decision, expected) in [
            (None, false),
            (Some(("decision", true)), true),
            (Some(("decision", false)), false),
        ] {
            let mut state = input.clone();
            assert!(ssa_transfer_definitions(
                &body, &mut state, &tracked, decision, true
            ));
            assert_eq!(tracked.is_initialized(&state, "carrier"), expected);
        }
    }

    #[test]
    fn a_saved_copy_is_not_initialized_by_taking_its_address() {
        let tracked: BTreeSet<String> = ["saved", "address"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let tracked = SsaTrackedNames::new(&tracked);
        let mut state = tracked.empty();
        assert!(ssa_transfer_definitions(
            &[assign(
                "address",
                PreHirExpr::AddressOfLocal("saved".into())
            )],
            &mut state,
            &tracked,
            None,
            true
        ));
        assert!(!ssa_expr_initialized(
            &PreHirExpr::Var("saved".into()),
            &state,
            &tracked
        ));
        assert!(ssa_expr_initialized(
            &PreHirExpr::Var("address".into()),
            &state,
            &tracked
        ));
    }
}

pub(super) fn ssa_piece_view(expr: PreHirExpr, size: u32) -> PreHirExpr {
    let ty = ssa_piece_type(size);
    let narrowed = PreHirExpr::Cast {
        ty: ty.clone(),
        expr: Box::new(expr),
    };
    if size.is_power_of_two() {
        narrowed
    } else {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(narrowed),
            rhs: Box::new(PreHirExpr::Const(
                // A piece of eight bytes or more has no narrower mask to apply.
                1u64.checked_shl(size.saturating_mul(8))
                    .unwrap_or(0)
                    .wrapping_sub(1) as i64,
                ty.clone(),
            )),
            ty,
        }
    }
}

/// Verify that `scheduled` sequentially executes every parallel transfer
/// `(dst, src)` in `copies` without clobbering any source before it is read.
pub(crate) fn validate_parallel_copy_schedule(
    copies: &[(String, String, NirType)],
    scheduled: &[PreHirStmt],
    pass: &str,
    revision: u64,
    edge: Option<(u32, u32)>,
) -> Result<(), fission_midend_core::ir::StructuralViolation> {
    use fission_midend_core::ir::{IrInvariant, IrStage, StructuralViolation, ValidationSite};
    let site = match edge {
        Some((from, to)) => ValidationSite::Edge { from, to },
        None => ValidationSite::Function {
            name: pass.to_string(),
        },
    };
    let mut destinations = BTreeSet::new();
    let mut env = BTreeMap::<String, String>::new();
    for (dst, src, _) in copies {
        if dst.is_empty() || src.is_empty() {
            return Err(StructuralViolation::new(
                IrStage::SsaEmission,
                pass,
                revision,
                IrInvariant::ParallelCopySchedule,
                site,
                "parallel copy has empty source or destination binding",
                &format!("copy ({dst:?}, {src:?})"),
            ));
        }
        if !destinations.insert(dst.as_str()) {
            return Err(StructuralViolation::new(
                IrStage::SsaEmission,
                pass,
                revision,
                IrInvariant::ParallelCopySchedule,
                site,
                format!("duplicate parallel-copy destination '{dst}'"),
                &format!("duplicate dst {dst}"),
            ));
        }
        env.insert(dst.clone(), dst.clone());
        env.entry(src.clone()).or_insert_with(|| src.clone());
    }

    for stmt in scheduled {
        let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(lhs),
            rhs: PreHirExpr::Var(rhs),
            ..
        } = stmt
        else {
            return Err(StructuralViolation::new(
                IrStage::SsaEmission,
                pass,
                revision,
                IrInvariant::ParallelCopySchedule,
                site,
                "parallel-copy schedule emitted non-variable-copy statement",
                &format!("{stmt:?}"),
            ));
        };
        let Some(val) = env.get(rhs).cloned() else {
            return Err(StructuralViolation::new(
                IrStage::SsaEmission,
                pass,
                revision,
                IrInvariant::ParallelCopySchedule,
                site,
                format!("parallel-copy schedule reads uninitialized variable '{rhs}'"),
                &format!("{lhs} = {rhs}"),
            ));
        };
        env.insert(lhs.clone(), val);
    }

    for (dst, src, _) in copies {
        let actual = env.get(dst).map(String::as_str);
        if actual != Some(src.as_str()) {
            return Err(StructuralViolation::new(
                IrStage::SsaEmission,
                pass,
                revision,
                IrInvariant::ParallelCopySchedule,
                site,
                format!(
                    "parallel-copy schedule clobbered or missed '{dst}': expected initial value of '{src}', got {actual:?}"
                ),
                &format!("expected {dst}<-{src}, got {actual:?}"),
            ));
        }
    }
    Ok(())
}

/// Preserve simultaneous reads on a CFG edge. Cycles snapshot an old
/// destination before any overwrite. The fresh binding belongs to that edge.
fn schedule_parallel_copies(
    mut copies: Vec<(String, String, NirType)>,
    mut fresh: impl FnMut(&NirType) -> String,
) -> Vec<PreHirStmt> {
    copies.retain(|(destination, source, _)| destination != source);
    let mut body = Vec::new();
    while !copies.is_empty() {
        if let Some(index) = copies.iter().position(|(destination, _, _)| {
            !copies.iter().any(|(_, source, _)| source == destination)
        }) {
            let (destination, source, _) = copies.remove(index);
            body.push(PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var(destination),
                rhs: PreHirExpr::Var(source),
            });
        } else {
            let (destination, _, ty) = &copies[0];
            let saved = destination.clone();
            let temporary = fresh(ty);
            body.push(PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var(temporary.clone()),
                rhs: PreHirExpr::Var(saved.clone()),
            });
            for (_, source, _) in &mut copies {
                if *source == saved {
                    *source = temporary.clone();
                }
            }
        }
    }
    body
}

fn ssa_varnode(storage: SsaStorageKey) -> Varnode {
    Varnode {
        space_id: storage.space_id,
        offset: storage.offset,
        size: storage.size,
        is_constant: false,
        constant_val: 0,
    }
}

/// The bit position of lane `storage` within the register of `register_size`
/// bytes starting at `register_offset`, when the lane is a strict piece of the
/// register above its low bits. Which bytes hold the low bits follows the byte
/// order: the first ones on a little-endian target, the last on a big-endian
/// one. The lane holding the low bits is the register's own narrow view, not
/// an upper lane, so it has no shift here.
fn input_lane_shift(
    register_offset: u64,
    register_size: u32,
    storage: SsaStorageKey,
    big_endian: bool,
) -> Option<u32> {
    let lane_offset = storage.offset.checked_sub(register_offset)?;
    let lane_end = lane_offset.checked_add(u64::from(storage.size))?;
    if lane_end > u64::from(register_size) {
        return None;
    }
    let lane_offset = u32::try_from(lane_offset).ok()?;
    let low_bytes = if big_endian {
        register_size - lane_offset - storage.size
    } else {
        lane_offset
    };
    (low_bytes > 0).then(|| low_bytes * 8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_input_lane_is_placed_by_the_target_byte_order() {
        let lane = |offset, size| SsaStorageKey {
            space_id: 1,
            offset,
            size,
        };
        // `rdi` at 0x38: the upper half is the last four bytes on a
        // little-endian target and the first four on a big-endian one.
        assert_eq!(input_lane_shift(0x38, 8, lane(0x3c, 4), false), Some(32));
        assert_eq!(input_lane_shift(0x38, 8, lane(0x38, 4), true), Some(32));
        // The lane holding the low bits is the register's own narrow view.
        assert_eq!(input_lane_shift(0x38, 8, lane(0x38, 4), false), None);
        assert_eq!(input_lane_shift(0x38, 8, lane(0x3c, 4), true), None);
        // A middle byte sits at the same distance from either end here.
        assert_eq!(input_lane_shift(0x38, 8, lane(0x3a, 2), true), Some(32));
        assert_eq!(input_lane_shift(0x38, 8, lane(0x3a, 2), false), Some(16));
        // Pieces outside the register are not its lanes.
        assert_eq!(input_lane_shift(0x38, 8, lane(0x3c, 8), false), None);
        assert_eq!(input_lane_shift(0x38, 8, lane(0x30, 4), false), None);
    }

    /// What `ssa_value_has_observable_use` did before it read the reverse
    /// def-use index: every out-of-SSA copy and every operation input of the
    /// function, for each value asked about.
    fn observable_use_by_walk(
        builder: &PreviewBuilder<'_>,
        value: SsaValueId,
        seen: &mut BTreeSet<SsaValueId>,
    ) -> bool {
        if !seen.insert(value) {
            return false;
        }
        let ssa = &builder.scalar_ssa;
        if ssa.out_of_ssa_copies.iter().any(|copy| {
            copy.source == value
                && builder
                    .ssa_emission
                    .transported_phis
                    .contains(&copy.destination)
        }) {
            return true;
        }
        let value_size = ssa.values[value.0 as usize].storage.size;
        ssa.operation_inputs.iter().any(|(site, pieces)| {
            if !pieces.iter().any(|piece| {
                piece.value == value
                    && !builder.int_and_masks_out_piece(*site, piece.byte_offset, value_size)
            }) {
                return false;
            }
            let op = &builder.pcode.blocks[site.block as usize].ops[site.op as usize];
            if builder.is_callee_saved_push_store(op)
                || builder.is_callee_saved_entry_spill(*site, op, value)
                || binary_op_folds_to_constant_zero(op)
            {
                return false;
            }
            if matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::Cast)
                && let Some(outputs) = ssa.operation_outputs.get(&SsaOpSite {
                    block: site.block,
                    op: site.op,
                })
            {
                return outputs
                    .iter()
                    .any(|piece| observable_use_by_walk(builder, piece.value, seen));
            }
            true
        })
    }

    /// The index-backed questions give the answers the walks over the whole
    /// scalar SSA gave, for every value of generated functions: which values
    /// have an observable use, which are phi operands, and which storages an
    /// operation defines.
    #[test]
    fn value_use_questions_read_the_index_as_the_walks_did() {
        let options = MlilPreviewOptions::default();
        let (mut observable, mut silent, mut operands, mut defined) = (0, 0, 0, 0);
        for seed in 0..200u64 {
            let pcode = super::super::ssa_test_support::random_function(seed);
            let mut builder = PreviewBuilder::new(&pcode, &options, None);
            // Half of the phis count as transported, so a copy into a phi is
            // an observable use for some values and not for others.
            builder.ssa_emission.transported_phis = builder
                .scalar_ssa
                .phis
                .values()
                .flatten()
                .map(|phi| phi.output)
                .filter(|output| output.0 % 2 == 0)
                .collect();
            let ssa = std::rc::Rc::clone(&builder.scalar_ssa);
            for value in &ssa.values {
                let expected = observable_use_by_walk(&builder, value.id, &mut BTreeSet::new());
                assert_eq!(
                    builder.ssa_value_has_observable_use(value.id),
                    expected,
                    "seed {seed}, value {:?}",
                    value.id
                );
                *(if expected {
                    &mut observable
                } else {
                    &mut silent
                }) += 1;

                let is_operand = ssa
                    .phis
                    .values()
                    .flatten()
                    .any(|phi| phi.operands.iter().any(|operand| operand.value == value.id));
                assert_eq!(builder.ssa_value_is_phi_operand(value.id), is_operand);
                operands += usize::from(is_operand);

                let has_definition = ssa.values.iter().any(|other| {
                    other.storage == value.storage
                        && matches!(other.definition, SsaValueDefinition::Operation(_))
                });
                assert_eq!(
                    builder
                        .ssa_use_index()
                        .has_operation_definition(value.storage),
                    has_definition
                );
                defined += usize::from(has_definition);
            }
        }
        // Each answer occurs, so no comparison above was one-sided.
        assert!(observable > 100 && silent > 100, "{observable} / {silent}");
        assert!(operands > 100 && defined > 100, "{operands} / {defined}");
    }

    fn legacy_operand_use(
        ssa: &NirScalarSsa,
        value: SsaValueId,
        visiting: &mut BTreeSet<SsaValueId>,
    ) -> bool {
        if !visiting.insert(value) {
            return false;
        }
        if ssa
            .operation_inputs
            .values()
            .any(|pieces| pieces.iter().any(|piece| piece.value == value))
        {
            return true;
        }
        ssa.out_of_ssa_copies
            .iter()
            .any(|copy| copy.source == value && legacy_operand_use(ssa, copy.destination, visiting))
    }

    #[test]
    fn operand_liveness_matches_forward_queries_for_all_three_value_graphs() {
        let storage = SsaStorageKey {
            space_id: 1,
            offset: 0,
            size: 8,
        };
        for graph in 0u16..(1 << 9) {
            for seeds in 0u8..(1 << 3) {
                let mut ssa = NirScalarSsa::default();
                for id in 0..3u32 {
                    ssa.phis
                        .entry(0)
                        .or_default()
                        .push(fission_midend_core::ir::NirPhiNode {
                            storage,
                            output: SsaValueId(id),
                            operands: Vec::new(),
                        });
                    if seeds & (1 << id) != 0 {
                        ssa.operation_inputs.insert(
                            SsaUseSite {
                                block: 0,
                                op: id,
                                input: 0,
                            },
                            vec![SsaAccessPiece {
                                byte_offset: 0,
                                value: SsaValueId(id),
                            }],
                        );
                    }
                    for destination in 0..3u32 {
                        if graph & (1 << (id * 3 + destination)) != 0 {
                            ssa.out_of_ssa_copies.push(SsaOutOfSsaCopy {
                                successor: 1,
                                predecessor: 0,
                                storage,
                                source: SsaValueId(id),
                                destination: SsaValueId(destination),
                            });
                        }
                    }
                }
                let live = operand_live_values(&ssa, &|_, _| false);
                for id in 0..3u32 {
                    assert_eq!(
                        live.contains(&SsaValueId(id)),
                        legacy_operand_use(&ssa, SsaValueId(id), &mut BTreeSet::new()),
                        "graph={graph} seeds={seeds} value={id}"
                    );
                }
            }
        }
    }

    #[test]
    fn operand_liveness_skips_snapshots_without_phi_queries() {
        let mut ssa = NirScalarSsa::default();
        ssa.operation_inputs.insert(
            SsaUseSite {
                block: 0,
                op: 0,
                input: 0,
            },
            vec![SsaAccessPiece {
                byte_offset: 0,
                value: SsaValueId(0),
            }],
        );
        assert!(operand_live_values(&ssa, &|_, _| false).is_empty());
    }

    /// #1986: a phi read only by an operation that lowering folds to a constant
    /// (`xor ecx, ecx` at the top of an outer loop) is not operand-live, and
    /// neither is the value that flows into that phi. Counted live, the phi was
    /// transported and its entry-edge input became an observable read, which
    /// refused the whole register.
    #[test]
    fn a_phi_read_only_by_a_folded_operation_is_not_operand_live() {
        let storage = SsaStorageKey {
            space_id: 4,
            offset: 4,
            size: 4,
        };
        let mut ssa = NirScalarSsa::default();
        // Value 0 (the entry input) flows into value 1 (a phi); only
        // operation (0, 0) reads value 1.
        ssa.out_of_ssa_copies.push(SsaOutOfSsaCopy {
            successor: 1,
            predecessor: 0,
            storage,
            source: SsaValueId(0),
            destination: SsaValueId(1),
        });
        ssa.phis
            .entry(1)
            .or_default()
            .push(fission_midend_core::ir::NirPhiNode {
                storage,
                output: SsaValueId(1),
                operands: Vec::new(),
            });
        ssa.operation_inputs.insert(
            SsaUseSite {
                block: 0,
                op: 0,
                input: 0,
            },
            vec![SsaAccessPiece {
                byte_offset: 0,
                value: SsaValueId(1),
            }],
        );
        let live = operand_live_values(&ssa, &|_, _| false);
        assert!(live.contains(&SsaValueId(1)) && live.contains(&SsaValueId(0)));
        // The same graph with that operation folded: nothing reads anything.
        assert!(operand_live_values(&ssa, &|block, op| (block, op) == (0, 0)).is_empty());
    }

    /// A twelve-byte piece is not a power of two, so it is masked down from the
    /// sixteen-byte view; the mask for more than eight bytes is all ones.
    #[test]
    fn odd_wide_piece_view_does_not_shift_past_the_mask_word() {
        let view = ssa_piece_view(PreHirExpr::Var("x".into()), 12);
        let PreHirExpr::Binary { rhs, .. } = view else {
            panic!("a twelve-byte piece needs a mask");
        };
        assert!(matches!(*rhs, PreHirExpr::Const(-1, _)));
    }

    #[test]
    fn unsigned_piece_windows_do_not_depend_on_unused_upper_bits() {
        for producer_size in [1u32, 2, 4, 8] {
            for offset in 0..producer_size {
                for piece_size in 1..=producer_size - offset {
                    let shift = offset * 8;
                    let view_size = (offset + piece_size).next_power_of_two();
                    let mask = |bytes| {
                        if bytes == 8 {
                            u64::MAX
                        } else {
                            (1u64 << (bytes * 8)) - 1
                        }
                    };
                    for value in [0, 1, u64::MAX, 0x1234_5678_9abc_def0, 0x8000_0000_8000_0080] {
                        let expected = (value >> shift) & mask(piece_size);
                        let actual = ((value & mask(view_size)) >> shift) & mask(piece_size);
                        assert_eq!(
                            actual, expected,
                            "window {offset}+{piece_size} of {producer_size}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn parallel_copy_cycles_and_fanout_keep_original_values() {
        let ty = type_from_size(8, false);
        let pairs = [("a", "b"), ("b", "c"), ("c", "a"), ("d", "a")];
        let body = schedule_parallel_copies(
            pairs
                .into_iter()
                .map(|(d, s)| (d.into(), s.into(), ty.clone()))
                .collect(),
            |_| "saved".into(),
        );
        let mut values = BTreeMap::from([
            ("a".to_string(), 1u64),
            ("b".into(), 2),
            ("c".into(), 3),
            ("d".into(), 4),
        ]);
        for stmt in body {
            let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(lhs),
                rhs: PreHirExpr::Var(rhs),
                ..
            } = stmt
            else {
                panic!("copy only");
            };
            values.insert(lhs, values[&rhs]);
        }
        for (name, expected) in [("a", 2), ("b", 3), ("c", 1), ("d", 1)] {
            assert_eq!(values[name], expected);
        }
    }

    #[test]
    fn parallel_copy_schedule_validator_accepts_valid_and_rejects_malformed() {
        let var_copy = |dst: &str, src: &str| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(dst.into()),
            rhs: PreHirExpr::Var(src.into()),
        };
        let ty = type_from_size(8, false);
        let cycle_pairs = vec![
            ("a".into(), "b".into(), ty.clone()),
            ("b".into(), "c".into(), ty.clone()),
            ("c".into(), "a".into(), ty.clone()),
            ("d".into(), "a".into(), ty.clone()),
        ];
        let scheduled = schedule_parallel_copies(cycle_pairs.clone(), |_| "tmp_saved".into());
        assert!(
            validate_parallel_copy_schedule(&cycle_pairs, &scheduled, "edge_copy", 1, Some((0, 1)))
                .is_ok()
        );

        let swap_pairs = vec![
            ("x".into(), "y".into(), ty.clone()),
            ("y".into(), "x".into(), ty.clone()),
        ];
        let valid_swap = schedule_parallel_copies(swap_pairs.clone(), |_| "tmp_swap".into());
        assert!(validate_parallel_copy_schedule(&swap_pairs, &valid_swap, "swap", 1, None).is_ok());

        // Naive clobbering swap (`x = y; y = x`) loses original `x`.
        let broken_swap = vec![var_copy("x", "y"), var_copy("y", "x")];
        let err =
            validate_parallel_copy_schedule(&swap_pairs, &broken_swap, "bad_swap", 2, Some((1, 2)))
                .unwrap_err();
        assert_eq!(
            err.invariant,
            fission_midend_core::ir::IrInvariant::ParallelCopySchedule
        );
        assert_eq!(
            err.site,
            fission_midend_core::ir::ValidationSite::Edge { from: 1, to: 2 }
        );

        // Duplicate destination copy.
        let dup_dst = vec![
            ("x".into(), "y".into(), ty.clone()),
            ("x".into(), "z".into(), ty.clone()),
        ];
        let err = validate_parallel_copy_schedule(&dup_dst, &[], "dup_dst", 3, None).unwrap_err();
        assert!(err.message.contains("duplicate parallel-copy destination"));

        // Uninitialized temporary read.
        let uninit = vec![var_copy("x", "uninit_tmp")];
        let err = validate_parallel_copy_schedule(
            &[("x".into(), "y".into(), ty.clone())],
            &uninit,
            "uninit",
            4,
            None,
        )
        .unwrap_err();
        assert!(err.message.contains("uninitialized variable"));

        // Non-copy statement rejected cleanly.
        let non_copy = vec![PreHirStmt::Break];
        let err = validate_parallel_copy_schedule(
            &[("x".into(), "y".into(), ty)],
            &non_copy,
            "non_copy",
            5,
            None,
        )
        .unwrap_err();
        assert!(err.message.contains("non-variable-copy statement"));

        let emission_err = SsaEmissionError::MissingBinding(SsaValueId(9))
            .into_structural_violation("ssa_emit", 6);
        assert_eq!(
            emission_err.stage,
            fission_midend_core::ir::IrStage::SsaEmission
        );
        assert_eq!(
            emission_err.invariant,
            fission_midend_core::ir::IrInvariant::BindingScope
        );
    }
}

#[cfg(test)]
mod parallel_copy_property_tests {
    use super::*;

    const DEFAULT_CASES: usize = 1_000;
    const DEFAULT_SEED: u64 = 0x1252_0002_DEAD_C0DE;

    #[derive(Clone)]
    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn gen_range(&mut self, upper: usize) -> usize {
            if upper == 0 {
                return 0;
            }
            (self.next_u64() as usize) % upper
        }

        fn chance(&mut self, num: usize, den: usize) -> bool {
            self.gen_range(den) < num
        }
    }

    #[derive(Debug, Clone, Default)]
    struct PlanCategories {
        empty_or_self_only: usize,
        chains: usize,
        fanout: usize,
        single_cycle: usize,
        multi_cycle: usize,
        cycle_with_fanout: usize,
        multi_component: usize,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ParallelCopyCase {
        copies: Vec<(String, String, u32)>,
        bystanders: Vec<String>,
    }

    fn var_name(idx: usize) -> String {
        format!("r{idx}")
    }

    fn push_unique_dst(
        copies: &mut Vec<(String, String, u32)>,
        dst: String,
        src: String,
        bytes: u32,
    ) {
        if !copies.iter().any(|(d, _, _)| *d == dst) {
            copies.push((dst, src, bytes));
        }
    }

    fn classify_case(case: &ParallelCopyCase, stats: &mut PlanCategories) {
        let non_self: Vec<(&str, &str)> = case
            .copies
            .iter()
            .filter(|(d, s, _)| d != s)
            .map(|(d, s, _)| (d.as_str(), s.as_str()))
            .collect();
        if non_self.is_empty() {
            stats.empty_or_self_only += 1;
            return;
        }
        let mut src_counts = BTreeMap::<&str, usize>::new();
        let mut map = BTreeMap::<&str, &str>::new();
        for &(d, s) in &non_self {
            *src_counts.entry(s).or_default() += 1;
            map.insert(d, s);
        }
        let has_fanout = src_counts.values().any(|&c| c >= 2);
        if has_fanout {
            stats.fanout += 1;
        }

        // Count directed cycles (every node has out-degree <= 1 in `dst -> src`).
        let mut state = BTreeMap::<&str, u8>::new();
        let mut cycles = 0usize;
        let mut cycle_nodes = BTreeSet::<&str>::new();
        for &start in map.keys() {
            if state.contains_key(start) {
                continue;
            }
            let mut path = Vec::new();
            let mut cur = Some(start);
            while let Some(u) = cur {
                match state.get(u).copied() {
                    Some(1) => {
                        cycles += 1;
                        let pos = path.iter().position(|&x| x == u).unwrap_or(0);
                        for &node in &path[pos..] {
                            cycle_nodes.insert(node);
                        }
                        break;
                    }
                    Some(2) => break,
                    _ => {
                        state.insert(u, 1);
                        path.push(u);
                        cur = map.get(u).copied();
                    }
                }
            }
            for node in path {
                state.insert(node, 2);
            }
        }

        if cycles == 0 && !has_fanout {
            stats.chains += 1;
        } else if cycles == 1 {
            stats.single_cycle += 1;
        } else if cycles >= 2 {
            stats.multi_cycle += 1;
        }
        if cycles >= 1
            && non_self
                .iter()
                .any(|&(d, s)| cycle_nodes.contains(s) && !cycle_nodes.contains(d))
        {
            stats.cycle_with_fanout += 1;
        }

        // Count weakly connected components among non-self copies.
        let mut adj = BTreeMap::<&str, Vec<&str>>::new();
        for &(d, s) in &non_self {
            adj.entry(d).or_default().push(s);
            adj.entry(s).or_default().push(d);
        }
        let mut seen = BTreeSet::new();
        let mut components = 0usize;
        for &node in adj.keys() {
            if !seen.insert(node) {
                continue;
            }
            components += 1;
            let mut q = VecDeque::from([node]);
            while let Some(u) = q.pop_front() {
                if let Some(nbrs) = adj.get(u) {
                    for &v in nbrs {
                        if seen.insert(v) {
                            q.push_back(v);
                        }
                    }
                }
            }
        }
        if components >= 2 {
            stats.multi_component += 1;
        }
    }

    fn generate_parallel_copy_case(rng: &mut SplitMix64) -> ParallelCopyCase {
        let mut copies = Vec::new();
        let mut next_var = 0usize;
        let width_choices = [1u32, 2, 4, 8];
        let rand_width = |rng: &mut SplitMix64| width_choices[rng.gen_range(width_choices.len())];

        match rng.gen_range(7) {
            0 => {
                // Empty or self-copy-only
                let count = rng.gen_range(4);
                for _ in 0..count {
                    let v = var_name(next_var);
                    next_var += 1;
                    let w = rand_width(rng);
                    push_unique_dst(&mut copies, v.clone(), v, w);
                }
            }
            1 => {
                // Pure chain (`r0 <- r1, r1 <- r2, ...`, unordered so topological sorting matters)
                let len = 2 + rng.gen_range(5);
                let base = next_var;
                next_var += len + 1;
                let mut indices: Vec<usize> = (base..base + len).collect();
                for i in (1..indices.len()).rev() {
                    let j = rng.gen_range(i + 1);
                    indices.swap(i, j);
                }
                for i in indices {
                    let w = rand_width(rng);
                    push_unique_dst(&mut copies, var_name(i), var_name(i + 1), w);
                }
            }
            2 => {
                // Pure fanout from one source (`r0..rk <- rk+1`)
                let fan = 2 + rng.gen_range(4);
                let src = var_name(next_var);
                next_var += 1;
                for _ in 0..fan {
                    let dst = var_name(next_var);
                    next_var += 1;
                    let w = rand_width(rng);
                    push_unique_dst(&mut copies, dst, src.clone(), w);
                }
            }
            3 => {
                // Single cycle of length 2..=6
                let cyc = 2 + rng.gen_range(5);
                let base = next_var;
                next_var += cyc;
                for i in 0..cyc {
                    let w = rand_width(rng);
                    push_unique_dst(
                        &mut copies,
                        var_name(base + i),
                        var_name(base + ((i + 1) % cyc)),
                        w,
                    );
                }
            }
            4 => {
                // Two disjoint cycles
                for _ in 0..2 {
                    let cyc = 2 + rng.gen_range(3);
                    let base = next_var;
                    next_var += cyc;
                    for i in 0..cyc {
                        let w = rand_width(rng);
                        push_unique_dst(
                            &mut copies,
                            var_name(base + i),
                            var_name(base + ((i + 1) % cyc)),
                            w,
                        );
                    }
                }
            }
            5 => {
                // Cycle with external fanout reading a cycle variable (`d <- c_0`)
                let cyc = 2 + rng.gen_range(4);
                let base = next_var;
                next_var += cyc;
                for i in 0..cyc {
                    let w = rand_width(rng);
                    push_unique_dst(
                        &mut copies,
                        var_name(base + i),
                        var_name(base + ((i + 1) % cyc)),
                        w,
                    );
                }
                let fan = 1 + rng.gen_range(3);
                for _ in 0..fan {
                    let dst = var_name(next_var);
                    next_var += 1;
                    let cycle_src = var_name(base + rng.gen_range(cyc));
                    let w = rand_width(rng);
                    push_unique_dst(&mut copies, dst, cycle_src, w);
                }
            }
            _ => {
                // Arbitrary well-formed mix (up to 10 distinct destinations) across
                // a small pool of variables, inducing multi-component cycles, fanout,
                // self-copies, and chains.
                let pool = 2 + rng.gen_range(7);
                let n_copies = 1 + rng.gen_range(10.min(pool));
                let mut dsts: Vec<usize> = (0..pool).collect();
                for i in (1..dsts.len()).rev() {
                    let j = rng.gen_range(i + 1);
                    dsts.swap(i, j);
                }
                for dst in dsts.into_iter().take(n_copies) {
                    let src = if rng.chance(1, 3) && dst + 1 < pool {
                        dst + 1
                    } else {
                        rng.gen_range(pool)
                    };
                    let w = rand_width(rng);
                    push_unique_dst(&mut copies, var_name(dst), var_name(src), w);
                }
            }
        }

        let _ = next_var;
        ParallelCopyCase {
            copies,
            bystanders: vec!["unrelated_0".to_string(), "unrelated_1".to_string()],
        }
    }

    fn verify_parallel_copy_schedule_with(
        case: &ParallelCopyCase,
        scheduler: &mut dyn FnMut(
            Vec<(String, String, NirType)>,
            &mut dyn FnMut(&NirType) -> String,
        ) -> Vec<PreHirStmt>,
    ) -> Result<(), String> {
        let typed_copies: Vec<(String, String, NirType)> = case
            .copies
            .iter()
            .map(|(d, s, bytes)| (d.clone(), s.clone(), type_from_size(*bytes, false)))
            .collect();

        // Collect all program variables (destinations, sources, bystanders).
        let mut program_vars = BTreeSet::<String>::new();
        for (dst, src, _) in &typed_copies {
            program_vars.insert(dst.clone());
            program_vars.insert(src.clone());
        }
        for b in &case.bystanders {
            program_vars.insert(b.clone());
        }

        let mut tmp_counter = 0usize;
        let mut allocated_temps = BTreeSet::<String>::new();
        let mut duplicate_temp = None;
        let mut fresh = |_ty: &NirType| -> String {
            let name = format!("__prop_tmp_{tmp_counter}");
            tmp_counter += 1;
            if !allocated_temps.insert(name.clone()) {
                duplicate_temp = Some(name.clone());
            }
            name
        };

        let scheduled = scheduler(typed_copies.clone(), &mut fresh);
        if let Some(dup) = duplicate_temp {
            return Err(format!("temporary allocator reused temp '{dup}'"));
        }

        // Check production validator agreement on well-formed cases.
        if let Err(err) =
            validate_parallel_copy_schedule(&typed_copies, &scheduled, "prop", 1, None)
        {
            return Err(format!(
                "validate_parallel_copy_schedule rejected: {}",
                err.message
            ));
        }

        // Independent simultaneous snapshot evaluation with unique values per variable.
        let mut initial_env = BTreeMap::<String, u64>::new();
        for (idx, var) in program_vars.iter().enumerate() {
            initial_env.insert(var.clone(), (idx as u64) + 1);
        }

        let mut expected_env = initial_env.clone();
        for (dst, src, _) in &typed_copies {
            expected_env.insert(dst.clone(), initial_env[src]);
        }

        let mut env = initial_env.clone();
        for (step_idx, stmt) in scheduled.iter().enumerate() {
            let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(lhs),
                rhs: PreHirExpr::Var(rhs),
                ..
            } = stmt
            else {
                return Err(format!("step {step_idx}: non-var-copy stmt {stmt:?}"));
            };
            let Some(&val) = env.get(rhs) else {
                return Err(format!("step {step_idx}: read uninitialized '{rhs}'"));
            };
            // Any variable written that is not a declared destination must be a fresh temp
            // disjoint from all program variables (including bystanders and read sources).
            if !typed_copies.iter().any(|(d, _, _)| d == lhs) && program_vars.contains(lhs) {
                return Err(format!(
                    "step {step_idx}: non-fresh target '{lhs}' collides with program variable"
                ));
            }
            env.insert(lhs.clone(), val);
        }

        for (var, expected_val) in &expected_env {
            if env.get(var) != Some(expected_val) {
                return Err(format!(
                    "final value mismatch for '{var}': actual={:?} expected={expected_val}",
                    env.get(var)
                ));
            }
        }
        Ok(())
    }

    fn verify_production_parallel_copy(case: &ParallelCopyCase) -> Result<(), String> {
        verify_parallel_copy_schedule_with(case, &mut |copies, fresh| {
            schedule_parallel_copies(copies, |ty| fresh(ty))
        })
    }

    /// Validity-preserving shrinker over copy plans (preserves distinct destinations).
    fn shrink_parallel_copy_case(
        initial: ParallelCopyCase,
        mut pred: impl FnMut(&ParallelCopyCase) -> bool,
    ) -> ParallelCopyCase {
        let mut best = initial;
        loop {
            let mut improved = false;
            for i in (0..best.copies.len()).rev() {
                if best.copies.len() <= 1 {
                    break;
                }
                let mut cand = best.clone();
                cand.copies.remove(i);
                if pred(&cand) {
                    best = cand;
                    improved = true;
                    break;
                }
            }
            if !improved {
                break;
            }
        }
        best
    }

    fn env_usize(name: &str, default: usize) -> usize {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    fn env_u64(name: &str, default: u64) -> u64 {
        std::env::var(name)
            .ok()
            .and_then(|v| {
                let trimmed = v.trim();
                if let Some(hex) = trimmed.strip_prefix("0x") {
                    u64::from_str_radix(hex, 16).ok()
                } else {
                    trimmed.parse().ok()
                }
            })
            .unwrap_or(default)
    }

    #[test]
    fn seeded_property_campaign_matches_simultaneous_snapshot_model() {
        let seed = env_u64("FISSION_PROP_SEED", DEFAULT_SEED);
        let cases = env_usize("FISSION_PROP_CASES", DEFAULT_CASES);
        let mut rng = SplitMix64(seed);
        let mut stats = PlanCategories::default();

        for idx in 0..cases {
            let case = generate_parallel_copy_case(&mut rng);
            classify_case(&case, &mut stats);
            if let Err(err) = verify_production_parallel_copy(&case) {
                let min = shrink_parallel_copy_case(case, |c| {
                    verify_production_parallel_copy(c).is_err()
                });
                panic!(
                    "parallel-copy property failure (seed=0x{seed:x}, case={idx}): {err}\nminimal counterexample: {min:?}"
                );
            }
        }

        assert!(stats.empty_or_self_only > 0, "{stats:?}");
        assert!(stats.chains > 0, "{stats:?}");
        assert!(stats.fanout > 0, "{stats:?}");
        assert!(stats.single_cycle > 0, "{stats:?}");
        assert!(stats.multi_cycle > 0, "{stats:?}");
        assert!(stats.cycle_with_fanout > 0, "{stats:?}");
        assert!(stats.multi_component > 0, "{stats:?}");
    }

    #[test]
    fn minimized_parallel_copy_regressions_replay_deterministically() {
        let cases = vec![
            ParallelCopyCase {
                copies: vec![("r0".into(), "r1".into(), 8), ("r1".into(), "r0".into(), 8)],
                bystanders: vec!["unrelated_0".into()],
            },
            ParallelCopyCase {
                copies: vec![
                    ("a".into(), "b".into(), 4),
                    ("b".into(), "c".into(), 4),
                    ("c".into(), "a".into(), 4),
                    ("d".into(), "a".into(), 4),
                    ("e".into(), "d".into(), 4),
                ],
                bystanders: vec!["unrelated_0".into(), "unrelated_1".into()],
            },
            ParallelCopyCase {
                copies: vec![
                    ("x0".into(), "x1".into(), 8),
                    ("x1".into(), "x0".into(), 8),
                    ("y0".into(), "y1".into(), 8),
                    ("y1".into(), "y2".into(), 8),
                    ("y2".into(), "y0".into(), 8),
                    ("s".into(), "s".into(), 4),
                    ("c0".into(), "c1".into(), 2),
                    ("c1".into(), "c2".into(), 2),
                ],
                bystanders: vec!["unrelated_0".into(), "unrelated_1".into()],
            },
        ];
        for (idx, case) in cases.iter().enumerate() {
            verify_production_parallel_copy(case)
                .unwrap_or_else(|e| panic!("minimized regression {idx} failed: {e}"));
        }
    }

    #[test]
    fn property_harness_detects_faulty_parallel_copy_schedulers_and_shrinks() {
        // 1. Naive sequential copy emitter clobbers cycles, and shrinker reduces
        // a multi-component case down to the 2-copy swap.
        let bloated_cycle_case = ParallelCopyCase {
            copies: vec![
                ("c0".into(), "c1".into(), 8),
                ("s".into(), "s".into(), 8),
                ("a".into(), "b".into(), 8),
                ("b".into(), "a".into(), 8),
                ("fan".into(), "c1".into(), 8),
            ],
            bystanders: vec!["unrelated_0".into()],
        };
        let mut naive_sched =
            |copies: Vec<(String, String, NirType)>, _fresh: &mut dyn FnMut(&NirType) -> String| {
                copies
                    .into_iter()
                    .map(|(d, s, _)| PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var(d),
                        rhs: PreHirExpr::Var(s),
                    })
                    .collect()
            };
        assert!(verify_parallel_copy_schedule_with(&bloated_cycle_case, &mut naive_sched).is_err());
        let shrunk = shrink_parallel_copy_case(bloated_cycle_case, |c| {
            verify_parallel_copy_schedule_with(c, &mut naive_sched).is_err()
        });
        assert_eq!(shrunk.copies.len(), 2, "expected 2-copy swap: {shrunk:?}");

        // 2. Drops duplicate-source fanout copies.
        let fanout_case = ParallelCopyCase {
            copies: vec![
                ("dst0".into(), "src".into(), 4),
                ("dst1".into(), "src".into(), 4),
            ],
            bystanders: vec!["unrelated_0".into()],
        };
        let mut drop_fanout =
            |copies: Vec<(String, String, NirType)>, _fresh: &mut dyn FnMut(&NirType) -> String| {
                let mut seen_src = BTreeSet::new();
                copies
                    .into_iter()
                    .filter(|(_, s, _)| seen_src.insert(s.clone()))
                    .map(|(d, s, _)| PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var(d),
                        rhs: PreHirExpr::Var(s),
                    })
                    .collect()
            };
        assert!(verify_parallel_copy_schedule_with(&fanout_case, &mut drop_fanout).is_err());

        // 3. Non-fresh temporary collides with bystander `unrelated_0`.
        let swap_case = ParallelCopyCase {
            copies: vec![("a".into(), "b".into(), 8), ("b".into(), "a".into(), 8)],
            bystanders: vec!["unrelated_0".into()],
        };
        let mut clobbering_temp =
            |copies: Vec<(String, String, NirType)>, _fresh: &mut dyn FnMut(&NirType) -> String| {
                schedule_parallel_copies(copies, |_| "unrelated_0".to_string())
            };
        assert!(verify_parallel_copy_schedule_with(&swap_case, &mut clobbering_temp).is_err());
    }

    #[test]
    fn entry_loop_carried_storage_declines_ssa_emission_rather_than_dropping_caller_edge() {
        let reg = |offset: u64, size: u32| Varnode {
            space_id: REGISTER_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let uni = |offset: u64, size: u32| Varnode {
            space_id: UNIQUE_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let pcode = PcodeFunction {
            blocks: vec![
                crate::pcode::PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![0, 1],
                    ops: vec![
                        PcodeOp {
                            seq_num: 0,
                            opcode: PcodeOpcode::Copy,
                            address: 0x1000,
                            output: Some(uni(0x100, 4)),
                            inputs: vec![reg(0x38, 4)], // EDI (SystemV param 0)
                            asm_mnemonic: None,
                        },
                        PcodeOp {
                            seq_num: 1,
                            opcode: PcodeOpcode::IntAdd,
                            address: 0x1004,
                            output: Some(reg(0x38, 4)),
                            inputs: vec![reg(0x38, 4), Varnode::constant(1, 4)],
                            asm_mnemonic: None,
                        },
                        PcodeOp {
                            seq_num: 2,
                            opcode: PcodeOpcode::CBranch,
                            address: 0x1008,
                            output: None,
                            inputs: vec![Varnode::constant(0x1000, 8), reg(0x30, 1)],
                            asm_mnemonic: None,
                        },
                    ],
                },
                crate::pcode::PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1010,
                    successors: vec![],
                    ops: vec![PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Return,
                        address: 0x1010,
                        output: None,
                        inputs: vec![],
                        asm_mnemonic: None,
                    }],
                },
            ],
        };
        let options = MlilPreviewOptions {
            is_64bit: true,
            pointer_size: 8,
            calling_convention: CallingConvention::SystemVAmd64,
            ..MlilPreviewOptions::default()
        };
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.prepare_ssa_emission();
        assert!(
            !builder.ssa_emission.storages.contains(&SsaStorageKey {
                space_id: REGISTER_SPACE_ID,
                offset: 0x38,
                size: 4,
            }),
            "entry-loop carried storage with SSA_ENTRY_PREDECESSOR copy must not be admitted to SSA emission"
        );
    }
}

/// A call-clobbered register whose values never live across a call is as
/// exact in the call-blind scalar SSA as in a function without calls, so the
/// emission plan must keep its merges. Found as an inlined two-characters-per
/// iteration wide-string compare: the equal exit writes `ecx = 0`, the
/// mismatch exit writes `ecx = sbb(ecx, ecx) | 1`, both join at one
/// `test ecx, ecx`, and `ecx` is also the loop cursor. With any call in the
/// function the plan refused `ecx`, and the join was printed as a test of
/// the loop cursor, which is never null there, with both exit writes deleted
/// as dead: the output described a comparison result the code does not have.
#[cfg(test)]
mod call_clobbered_admission_tests {
    use super::observable_use_reachability_tests::lift_x86_32;
    use super::*;
    use crate::midend::cspec::test_maps::apply_preview_cspec;
    use crate::midend::orchestrate::builder_names::render_mlil_preview;
    use crate::midend::support::CallingConvention;
    use fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID;

    const CALL: [u8; 5] = [0xe8, 0xf3, 0x0f, 0x00, 0x00]; // call far outside
    const NOPS: [u8; 5] = [0x90; 5];

    /// `int f(const u16 *a, const u16 *b)`: `a == b` as an inlined compare
    /// loop. `before` sits after the frame setup, `at_join` at the join of
    /// the two loop exits, before the `test ecx, ecx` that reads it.
    fn compare_loop(before: &[u8], at_join: &[u8]) -> Vec<u8> {
        let mut code = vec![0x55, 0x89, 0xe5]; // push ebp; mov ebp, esp
        code.extend_from_slice(before);
        code.extend_from_slice(&[
            0x8b, 0x4d, 0x08, // mov ecx, [ebp+8]
            0x8b, 0x55, 0x0c, // mov edx, [ebp+0xc]
            0x66, 0x8b, 0x31, // loop: mov si, [ecx]
            0x66, 0x3b, 0x32, // cmp si, [edx]
            0x75, 0x1e, // jne ne
            0x66, 0x85, 0xf6, // test si, si
            0x74, 0x15, // je eq
            0x66, 0x8b, 0x71, 0x02, // mov si, [ecx+2]
            0x66, 0x3b, 0x72, 0x02, // cmp si, [edx+2]
            0x75, 0x0f, // jne ne
            0x83, 0xc1, 0x04, // add ecx, 4
            0x83, 0xc2, 0x04, // add edx, 4
            0x66, 0x85, 0xf6, // test si, si
            0x75, 0xde, // jne loop
            0x31, 0xc9, // eq: xor ecx, ecx
            0xeb, 0x05, // jmp join
            0x19, 0xc9, // ne: sbb ecx, ecx
            0x83, 0xc9, 0x01, // or ecx, 1
        ]);
        code.extend_from_slice(at_join);
        code.extend_from_slice(&[
            0x85, 0xc9, // join: test ecx, ecx
            0x75, 0x07, // jne differ
            0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
            0x5d, 0xc3, // pop ebp; ret
            0x31, 0xc0, // differ: xor eax, eax
            0x5d, 0xc3, // pop ebp; ret
        ]);
        code
    }

    /// The compare loop inside an MSVC-style frame: a security cookie read
    /// from global memory before any call, a call before the loop, and a
    /// `this`-call on one arm after the join whose `ecx` nothing reads again.
    /// Both arms meet at the epilogue, where heritage places an `ecx` phi
    /// that no operation reads.
    fn compare_loop_in_msvc_frame() -> Vec<u8> {
        let mut code = vec![
            0x55, // push ebp
            0x89, 0xe5, // mov ebp, esp
            0x83, 0xec, 0x04, // sub esp, 4
            0xa1, 0x00, 0x20, 0x00, 0x00, // mov eax, [0x2000]
            0x31, 0xe8, // xor eax, ebp
            0x89, 0x45, 0xfc, // mov [ebp-4], eax
        ];
        code.extend_from_slice(&CALL);
        let body = compare_loop(&[], &[]);
        // The loop and its exits, without the frame and the tail.
        code.extend_from_slice(&body[3..body.len() - 15]);
        code.extend_from_slice(&[
            0x85, 0xc9, // join: test ecx, ecx
            0x75, 0x07, // jne differ
            0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
            0xeb, 0x0a, // jmp out
            0x8d, 0x4d, 0xfc, // differ: lea ecx, [ebp-4]
        ]);
        code.extend_from_slice(&CALL);
        code.extend_from_slice(&[
            0x31, 0xc0, // xor eax, eax
            0x89, 0xec, // out: mov esp, ebp
            0x5d, 0xc3, // pop ebp; ret
        ]);
        code
    }

    fn x86_32_options() -> MlilPreviewOptions {
        let mut options = MlilPreviewOptions {
            is_64bit: false,
            pointer_size: 4,
            format: "PE32".to_string(),
            calling_convention: CallingConvention::X86_32,
            // The cookie at 0x2000 is mapped global memory.
            sections: vec![(0x1000, 0x3000)],
            ..Default::default()
        };
        apply_preview_cspec(&mut options);
        options
    }

    fn ecx_is_emitted(code: &[u8]) -> bool {
        let pcode = lift_x86_32(code);
        let options = x86_32_options();
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.prepare_ssa_emission();
        builder.ssa_emission.storages.contains(&SsaStorageKey {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 4,
            size: 4,
        })
    }

    #[test]
    fn a_clobbered_register_no_value_of_which_crosses_a_call_is_emitted() {
        // Control: without any call the plan already owns `ecx`.
        assert!(ecx_is_emitted(&compare_loop(&NOPS, &[])));
        // The call runs before `ecx` is first written; nothing read after it
        // was defined before it.
        assert!(ecx_is_emitted(&compare_loop(&CALL, &[])));
    }

    #[test]
    fn a_clobbered_register_whose_join_is_read_after_a_call_stays_off_the_plan() {
        // The join value is read after the call clobbered it; the call-blind
        // SSA would still name the join, which is not what the code reads.
        assert!(!ecx_is_emitted(&compare_loop(&[], &CALL)));
    }

    /// The `ecx` that the `this`-call takes is live only until that call;
    /// reaching an epilogue phi nobody reads does not make it live across
    /// the call. And the cookie, read from memory before anything writes it,
    /// is defined on entry: memory holds a value. Either mistake refused the
    /// whole emission plan for every function with this frame.
    #[test]
    fn an_unread_phi_and_a_global_read_do_not_refuse_the_plan() {
        let code = compare_loop_in_msvc_frame();
        assert!(ecx_is_emitted(&code));
        let pcode = lift_x86_32(&code);
        let text =
            render_mlil_preview(&pcode, "compare", 0x1000, &x86_32_options()).expect("renders");
        assert!(
            text.contains("| 1"),
            "the mismatch exit's `sbb | 1` must reach the join:\n{text}"
        );
    }

    /// The join must keep both exit values. Render with and without the
    /// call: the call touches nothing `ecx` carries, so the comparison
    /// result must be printed in both, and the `| 1` of the mismatch exit is
    /// the write that went missing.
    #[test]
    fn an_unrelated_call_does_not_lose_the_loop_exit_values_of_a_join() {
        let render = |code: &[u8]| {
            let pcode = lift_x86_32(code);
            render_mlil_preview(&pcode, "compare", 0x1000, &x86_32_options()).expect("renders")
        };
        let without_call = render(&compare_loop(&NOPS, &[]));
        let with_call = render(&compare_loop(&CALL, &[]));
        for (label, text) in [("without call", &without_call), ("with call", &with_call)] {
            assert!(
                text.contains("| 1"),
                "{label}: the mismatch exit's `sbb | 1` must reach the join:\n{text}"
            );
        }
    }

    #[test]
    fn int_and_with_constant_mask_does_not_observe_zeroed_upper_lane() {
        let mk_vn = |space_id, offset, size| Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let mk_const = |val: u64, size| Varnode {
            space_id: 0,
            offset: val,
            size,
            is_constant: true,
            constant_val: val as i64,
        };
        let mk_op = |seq_num, opcode, output, inputs| PcodeOp {
            address: 0x1000 + u64::from(seq_num),
            seq_num,
            opcode,
            output,
            inputs,
            asm_mnemonic: None,
        };
        let reg_lo = mk_vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x2050, 4);
        let reg_wide = mk_vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x2050, 8);
        let tmp_mask = mk_vn(2, 0x11c00, 8);
        let make_func = |mask: u64| PcodeFunction {
            blocks: vec![crate::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops: vec![
                    mk_op(
                        0,
                        PcodeOpcode::Copy,
                        Some(tmp_mask.clone()),
                        vec![mk_const(mask, 8)],
                    ),
                    mk_op(
                        1,
                        PcodeOpcode::IntAnd,
                        Some(reg_wide.clone()),
                        vec![reg_wide.clone(), tmp_mask.clone()],
                    ),
                    // Split the register into 32-bit low/high lanes for scalar_ssa.
                    mk_op(
                        2,
                        PcodeOpcode::Copy,
                        Some(reg_lo.clone()),
                        vec![mk_const(1, 4)],
                    ),
                ],
            }],
        };
        let options = MlilPreviewOptions {
            is_64bit: true,
            pointer_size: 8,
            ..Default::default()
        };
        let upper_storage = SsaStorageKey {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x2054,
            size: 4,
        };
        let lower_storage = SsaStorageKey {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x2050,
            size: 4,
        };

        // Mask 0x7 zeroes bits 32..63, so only the low lane is observed.
        let masked_pcode = make_func(0x7);
        let masked_builder = PreviewBuilder::new(&masked_pcode, &options, None);
        let upper_in = masked_builder.scalar_ssa.inputs[&upper_storage];
        let lower_in = masked_builder.scalar_ssa.inputs[&lower_storage];
        assert!(
            !masked_builder.ssa_value_has_observable_use(upper_in),
            "upper lane masked to zero by IntAnd must not be treated as observed"
        );
        assert!(
            masked_builder.ssa_value_has_observable_use(lower_in),
            "lower lane retained by mask 0x7 must remain observed"
        );

        // Negative control: mask 0x1_0000_0007 keeps bit 32, so upper lane IS observed.
        let unmasked_pcode = make_func(0x1_0000_0007);
        let unmasked_builder = PreviewBuilder::new(&unmasked_pcode, &options, None);
        let upper_in = unmasked_builder.scalar_ssa.inputs[&upper_storage];
        assert!(
            unmasked_builder.ssa_value_has_observable_use(upper_in),
            "upper lane kept by mask 0x1_0000_0007 must stay observed"
        );
    }
}
