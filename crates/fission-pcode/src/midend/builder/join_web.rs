//! Join webs: a register read at a join whose reaching writes were emitted
//! under a name the reader does not use (issue #2060).
//!
//! A register that scalar SSA emission declines is named by two conventions
//! that agree only when a join's reaching writes include nothing but the
//! register's first claimant: a write takes the hardware name while nobody
//! holds it and a fresh temp otherwise, and a join reader that finds no single
//! reaching definition names the hardware variable. A second write in one
//! block, or a claim by an unrelated web, breaks the agreement and the reader
//! sees a value that is not any incoming path's last write.
//!
//! This module observes (the detector) and, when it finds a repairable web,
//! names the whole web with one fresh name through the existing scalar-SSA
//! emission plan on a rebuild of the function. It never emits a statement.
//!
//! A web is the connected component of a phi over phi operands in both
//! directions: the phis feeding it, the last writes under them, and every phi
//! that consumes any of those. Every decline reason runs on that whole
//! component. The rebuild is kept only if the validation holds; otherwise the
//! function keeps its first lowering, byte for byte:
//!
//! - V1 every name of the web is initialized on the paths that read it;
//! - V2 the leaves are emitted under the web's name;
//! - V3 the readers that took the fallback read the web's name;
//! - V4 nothing outside the webs is named differently from the first lowering;
//! - V5 a read of a web value that is lowered at one site and placed at
//!   another has no write of the web on a path between the two;
//! - V6 no read of a web value comes out under a name the old readers used;
//! - V7 the rebuilt function reads no builder temporary that no statement
//!   assigns, beyond what the first lowering did (in `build_hir`);
//! - V9 no path of the rebuilt function reads a web's name before assigning
//!   it (in `build_hir`, `reads_before_assignment`);
//! - V8 a web write's register operands read the name their defining write
//!   was emitted under.
//!
//! V5 and V6 are recorded in one place, `note_join_web_read_result`, called
//! by `lower_varnode`, the one function every register read goes through, so
//! no caller of the lowering can bypass them. V5 compares the site the read
//! is lowered at (`current_lowering_site`) with the outermost site being
//! lowered (`placement_site`, set by `with_lowering_site` at depth 0), where
//! the expression ends up. Both are `LoweringSite`s kept by
//! `with_lowering_site`, the only place either is set; the one lowering that
//! does not move the site to the operation's own (the call-argument scan)
//! names that operation in `operation_site` (only for reads lowered at the
//! call's own site; a nested read keeps its own site), and a read with no
//! site at all, or a read whose placement is unknown, declines.
//!
//! The placement is not always the outermost lowering site: a synthesizer
//! that emits a statement at a block other than the one being lowered must
//! say where the statement goes. `with_join_web_pin` does that, and while a
//! pin is set it replaces the outermost site as the placement:
//!
//! - pinned: the merge-binding synthesizers
//!   (`synthesize_explicit_merge_bindings_for_block`, which runs the
//!   conditional-loop-exit accumulator bindings and the select conditions
//!   under it): the merge block, op 0, is where their statements go, whatever
//!   predecessor site an incoming value is lowered under. A select condition
//!   served from `terminator_cache` makes no lowering, so a cached condition
//!   that read a web register when it was lowered is replayed against the
//!   merge (`terminator_web_reads`).
//! - audited, no bypass found: the other emitters that place a statement
//!   outside the site they lower under (loop-carried reload emission,
//!   call-argument merge promises, edge copies). The one product that prints
//!   prelude text verbatim is the conditional-copy snapshot; the rebuild
//!   declines when the block touches web storage or holds a leaf, when the
//!   rebuild's own lowering of the branch reads a web or differs from the
//!   stored text, and when a conditional-copy branch is never lowered by the
//!   rebuild at all (`validate#16`).
//! - assumption: a terminator served from `terminator_cache` is replayed
//!   against the site that consumes it, but a terminator first lowered at
//!   depth > 0 is lowered under the outer placement, not its own. The
//!   cached dispatch expressions (`selector_representatives`,
//!   `branchind_jump_table_exprs`) are cleared when a rebuild prepares and a
//!   hit away from the dispatch block declines the rebuild.
//!
//! A rebuild that records a violation no later check can clear (a leaked
//! read, a placement with a write of a web between its two sites) stops
//! lowering (`aborted`): the verdict is already a discard. The first
//! violation found names the reason, so a rebuild that would also have failed
//! a later check may be counted under the earlier one.
//!
//! Known limits of V8: it sees a register operand of a web write only when
//! that operand lowers to a bare temporary at the write's own site; it skips
//! non-register operands, operands reached through a unique temporary (their
//! inner reads are lowered at the unique's own site, so V5 sees them, not
//! V8), results that are not a bare name, and phis with no binding. V5
//! covers the operand read through another site; the rest is not checked.
use super::ssa_emission::ssa_piece_type;
use super::*;
use fission_midend_core::ir::SsaStorageKey;
use std::collections::{BTreeMap, BTreeSet};

/// `(block, op, space, offset, size)` of the read that took the fallback.
pub(super) type JoinReadKey = (usize, usize, u64, u64, u32);

#[derive(Debug, Clone)]
pub(super) struct JoinWebRead {
    name: String,
    value: SsaValueId,
}

/// Why a flagged web is not repaired. The order is the order of the checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum JoinWebDecline {
    /// Heritage and lowering disagree on the CFG (virtual blocks, irreducible
    /// edges, split successors): the SSA block indices are not lowering's.
    CfgMismatch,
    /// A path reaches the join with the entry value, which other readers share.
    EntryValue,
    /// A write is not one exact full-width piece of the storage.
    PartialWidth,
    /// A write is guarded (same-block forward skip): the carrier owners own it.
    GuardedWrite,
    /// A phi of the web is a loop head: the loop-carried owner names it.
    LoopHead,
    /// Stack pointer, primary return register or an ABI parameter slot.
    ExcludedRegister,
    /// A phi operand is not coalesced with its output: repairing the web
    /// would need an edge copy, and no statement may be added.
    EdgeCopy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct JoinWeb {
    pub(super) storage: SsaStorageKey,
    /// Phi outputs of the web, sorted.
    pub(super) phis: Vec<SsaValueId>,
    /// Operation-defined last writes reaching the web, sorted.
    pub(super) leaves: Vec<SsaValueId>,
    pub(super) has_entry_leaf: bool,
    /// The fallback readers of the web with the names they were given.
    pub(super) readers: Vec<(JoinReadKey, String)>,
    pub(super) decline: Option<JoinWebDecline>,
}

/// The phi graph of one function's scalar SSA, built once per function: the
/// phi of each output value and, for each value, the phis that consume it.
pub(in crate::midend::builder) struct JoinWebGraph<'s> {
    phi_by_output: BTreeMap<SsaValueId, &'s NirPhiNode>,
    consumers: BTreeMap<SsaValueId, Vec<SsaValueId>>,
}

impl<'s> JoinWebGraph<'s> {
    pub(in crate::midend::builder) fn new(ssa: &'s NirScalarSsa) -> Self {
        let phi_by_output: BTreeMap<SsaValueId, &NirPhiNode> = ssa
            .phis
            .values()
            .flatten()
            .map(|phi| (phi.output, phi))
            .collect();
        let mut consumers: BTreeMap<SsaValueId, Vec<SsaValueId>> = BTreeMap::new();
        for (&output, phi) in &phi_by_output {
            for operand in &phi.operands {
                consumers.entry(operand.value).or_default().push(output);
            }
        }
        Self {
            phi_by_output,
            consumers,
        }
    }
}

/// What a rebuild needs to name one web: the repairable web's phis and last
/// writes keyed by stable facts only (phi block and storage, leaf block and
/// op), never by `SsaValueId`, and the readers that took the fallback.
#[derive(Debug, Clone)]
pub(super) struct JoinWebSeedWeb {
    phi_sites: Vec<(u32, SsaStorageKey)>,
    leaf_sites: Vec<SsaOpSite>,
    readers: Vec<(JoinReadKey, String)>,
}

/// The first lowering's facts, handed to the rebuild.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(Default))]
pub(super) struct JoinWebSeed {
    webs: Vec<JoinWebSeedWeb>,
    /// Hardware names taken by a write in the first lowering, with the write.
    hw_claims: BTreeMap<String, (u64, u32)>,
    /// Name of every materialized definition in the first lowering.
    names: BTreeMap<JoinReadKey, String>,
    /// Every fallback reader of the first lowering.
    reads: BTreeMap<JoinReadKey, (String, SsaValueId)>,
}

#[derive(Debug, Clone)]
pub(super) struct AppliedWeb {
    pub(super) name: String,
    storage: SsaStorageKey,
    pub(super) values: BTreeSet<SsaValueId>,
    leaves: Vec<SsaOpSite>,
    /// The names the first lowering gave this web's readers (the register's
    /// hardware name): a read of a web value must never produce one of them.
    pub(super) reader_names: BTreeSet<String>,
}

/// Why a rebuild was discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::midend::builder) enum JoinWebRepairFailure {
    /// The plan could not be applied or one of V1-V3 failed.
    Validation,
    /// A name outside the webs differs from the first lowering (V4).
    OffSite,
    /// A definition reading the web is re-evaluated past a later write (V5).
    Reevaluation,
    /// The rebuild did not fit in the work the first lowering left (or ran
    /// past it): the first lowering is kept and its budget state untouched.
    Budget,
}

/// A read of a web value (V5): where it was lowered and where the lowered
/// expression is placed. `None` is a site that cannot be known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct JoinWebPlacement {
    pub(super) read: Option<LoweringSite>,
    pub(super) placed: Option<LoweringSite>,
    pub(super) web: usize,
}

#[derive(Debug, Clone, Default)]
pub(super) struct JoinWebState {
    /// Write-only during lowering. Only reads whose SSA value is a phi of
    /// storage the emission plan does not own are kept, so a trial fork of
    /// the builder stays cheap to clone.
    pub(super) reads: BTreeMap<JoinReadKey, JoinWebRead>,
    /// Hardware names taken by a first write (`ensure_temp_binding_for_output`).
    hw_claims: BTreeMap<String, (u64, u32)>,
    /// Webs found after lowering (all of them, repaired or declined).
    pub(super) webs: Vec<JoinWeb>,
    /// First lowering: the seed for a rebuild, when a web is repairable.
    pub(super) repair: Option<JoinWebSeed>,
    /// Rebuild only: the seed this builder was created with.
    pub(super) seed: Option<std::rc::Rc<JoinWebSeed>>,
    /// Rebuild only: the edge copies the first lowering was missing (see
    /// `split_joins.rs`).
    pub(super) edge_copies: std::rc::Rc<Vec<super::split_joins::SplitJoinCopy>>,
    /// Whether register reads that come out as a name are recorded, to repair
    /// those whose name lost the value (see `stale_reads.rs`).
    pub(super) follows_reads: bool,
    /// Whether the function makes a supervisor call that is given arguments
    /// after the first lowering. Register reads are recorded for that too: a
    /// name that lost its value is no source of an argument.
    pub(super) gives_call_arguments: bool,
    pub(super) named_reads: super::stale_reads::NamedReads,
    /// The p-code block whose own return value is being lowered for a `return`
    /// that it shares.
    pub(super) returned_from: Option<usize>,
    /// Rebuild only: what stale reads are given.
    pub(super) stale_reads: Option<std::rc::Rc<super::stale_reads::StaleReadRepairs>>,
    /// Rebuild only: what supervisor calls are given (see
    /// `supervisor_calls.rs`).
    pub(super) supervisor_calls: Option<std::rc::Rc<super::supervisor_calls::SupervisorCallPlan>>,
    /// The name each temporary renamed after the lowering has now. The blocks
    /// and the definitions were lowered under the old one.
    pub(super) renamed_temps: BTreeMap<String, String>,
    /// Rebuild only: the webs named by `prepare_join_web_emission`.
    pub(super) applied: Vec<AppliedWeb>,
    /// The build is a pre-pass whose result is read for call arity and
    /// parameter types only (`build_raw_hir`): names are not part of its
    /// output, so a repair would cost a second lowering for nothing.
    pub(super) repair_disabled: bool,
    /// Rebuild only (V5): every read of a web value that was lowered at a
    /// site other than the one its expression is placed at.
    pub(super) placements: Vec<JoinWebPlacement>,
    /// The operation being lowered while `current_lowering_site` is not its
    /// own (the call-argument scan lowers a preceding definition without
    /// moving the site), with the site it was called at. V5 attributes a read
    /// at that unmoved call site to the operation; the SSA
    /// value of the read is still looked up at the lowering site, as the
    /// other checks do.
    pub(super) operation_site: Option<(LoweringSite, Option<LoweringSite>)>,
    /// The site statements are emitted at while a synthesizer that emits at a
    /// site other than the one it lowers at (merge bindings at the head of the
    /// merge block) runs; it overrides `placement_site`.
    pub(super) pin: Option<LoweringSite>,
    /// Reads of a web value the hook matched (a counter, never reset).
    pub(super) web_reads: usize,
    /// Rebuild only: the first violation that already decides the discard.
    /// Lowering stops reading registers once it is set. Shared by every clone
    /// of the builder, so a violation raised in an isolated structuring fork
    /// (even one that is dropped) aborts the rebuild it belongs to; the
    /// rebuild gets a cell of its own.
    pub(super) aborted: std::rc::Rc<std::cell::Cell<Option<JoinWebRepairFailure>>>,
    /// The first rejected placement survives even when its trial fork is discarded.
    pub(super) rejected_placement: std::rc::Rc<std::cell::Cell<Option<JoinWebPlacement>>>,
    /// Blocks whose branch condition, when it was lowered, read a web value:
    /// a cached condition reused at another site carries those reads.
    pub(super) terminator_web_reads: BTreeSet<usize>,
    /// Rebuild only: blocks whose conditional-copy snapshot condition the
    /// rebuild's own lowering has checked against the prelude's text.
    pub(super) conditional_checked: BTreeSet<usize>,
    /// Rebuild only: every lowered read of a web value that did not come out
    /// as the web's name (V6). Recorded at the one entry point every read
    /// goes through, so it does not depend on which fallback produced it.
    pub(super) leaks: Vec<(JoinReadKey, String)>,
    /// Rebuild only: `(block, op)` of every last write of an applied web.
    pub(super) leaf_sites: BTreeSet<(usize, usize)>,
    /// Rebuild only: the register operands of those writes that lowered to a
    /// plain name, with the SSA value each one reads (V8).
    pub(super) leaf_reads: Vec<JoinWebLeafRead>,
}

impl JoinWebState {
    pub(super) fn new(follows_reads: bool) -> Self {
        Self {
            follows_reads,
            ..Self::default()
        }
    }

    pub(super) fn records_reads(&self) -> bool {
        self.follows_reads || self.gives_call_arguments
    }

    pub(super) fn applied_is_empty(&self) -> bool {
        self.applied.is_empty()
    }
}

pub(super) fn join_web_diag_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("FISSION_JOIN_WEB_DIAG").is_some())
}

impl<'a> PreviewBuilder<'a> {
    /// Record that `vn` was read at the current lowering site under the
    /// hardware-name fallback. Never read during lowering.
    pub(super) fn note_join_register_fallback_read(&mut self, vn: &Varnode, name: &str) {
        let Some(site) = self.current_lowering_site else {
            return;
        };
        let Some(value) = self.scalar_ssa_value_at_use(vn, site) else {
            return;
        };
        let Some(value_fact) = self.scalar_ssa.value(value) else {
            return;
        };
        if !matches!(value_fact.definition, SsaValueDefinition::Phi { .. })
            || self.ssa_emission.bindings.contains_key(&value)
        {
            return;
        }
        let block = self.pcode_block_idx(site.block_idx);
        self.join_web.reads.insert(
            (block, site.op_idx, vn.space_id, vn.offset, vn.size),
            JoinWebRead {
                name: name.to_string(),
                value,
            },
        );
    }

    /// The phi-forced class of `root`, closed in both directions: the phis
    /// reached through phi operands and the last writes that feed them, then
    /// every phi that consumes a member (a phi or a last write of the class),
    /// with that phi's own operands, until nothing is added. A class that is
    /// closed only upward would let a leaf shared with a phi outside the class
    /// (a loop head, a later join) be renamed while that phi keeps its old
    /// name, so every guard runs on the union.
    pub(in crate::midend::builder) fn join_web_class(
        &self,
        root: SsaValueId,
        graph: &JoinWebGraph<'_>,
    ) -> (BTreeSet<SsaValueId>, BTreeSet<SsaValueId>, bool) {
        let phi_by_output = &graph.phi_by_output;
        let consumers = &graph.consumers;
        let mut phis = BTreeSet::new();
        let mut leaves = BTreeSet::new();
        let mut has_entry_leaf = false;
        let mut pending = vec![root];
        while let Some(value) = pending.pop() {
            let Some(fact) = self.scalar_ssa.value(value) else {
                continue;
            };
            match fact.definition {
                SsaValueDefinition::Phi { .. } => {
                    if !phis.insert(value) {
                        continue;
                    }
                    if let Some(phi) = phi_by_output.get(&value) {
                        pending.extend(phi.operands.iter().map(|operand| operand.value));
                    }
                    // Downward: every phi consuming this one.
                    if let Some(users) = consumers.get(&value) {
                        pending.extend(users.iter().copied());
                    }
                }
                SsaValueDefinition::Operation(_) => {
                    if leaves.insert(value) {
                        // Downward: every phi consuming this write.
                        if let Some(users) = consumers.get(&value) {
                            pending.extend(users.iter().copied());
                        }
                    }
                }
                SsaValueDefinition::Input => {
                    has_entry_leaf = true;
                }
            }
        }
        (phis, leaves, has_entry_leaf)
    }

    pub(super) fn join_web_leaf_site(&self, leaf: SsaValueId) -> Option<SsaOpSite> {
        match self.scalar_ssa.value(leaf)?.definition {
            SsaValueDefinition::Operation(site) => Some(site),
            _ => None,
        }
    }

    /// The name a leaf was emitted under, if it was emitted at all.
    pub(super) fn join_web_leaf_emitted_name(&self, leaf: SsaValueId) -> Option<&String> {
        let site = self.join_web_leaf_site(leaf)?;
        let op = self
            .pcode
            .blocks
            .get(site.block as usize)?
            .ops
            .get(site.op as usize)?;
        let output = op.output.as_ref()?;
        self.materialized_output_names.get(&(
            site.block as usize,
            site.op as usize,
            VarnodeKey::from(output),
        ))
    }

    /// The name `value`'s defining write was materialized under, from either
    /// table the lowering names definitions in.
    pub(in crate::midend::builder) fn join_web_value_emitted_name(
        &self,
        value: SsaValueId,
    ) -> Option<&String> {
        let site = self.join_web_leaf_site(value)?;
        let op = self
            .pcode
            .blocks
            .get(site.block as usize)?
            .ops
            .get(site.op as usize)?;
        let output = op.output.as_ref()?;
        self.materialized_vns
            .get(&MaterializedVarnodeKey::new(output, op))
            .or_else(|| self.join_web_leaf_emitted_name(value))
    }

    /// Whether heritage and lowering disagree on the CFG around the web: a
    /// block the web touches, or a predecessor of one of its phis, has a
    /// different successor set in lowering's CFG, or an irreducible edge ends
    /// or starts there. The SSA block indices are then not lowering's.
    fn join_web_cfg_differs(
        &self,
        phis: &BTreeSet<SsaValueId>,
        leaves: &BTreeSet<SsaValueId>,
        readers: &[(JoinReadKey, String)],
    ) -> bool {
        let mut involved = BTreeSet::new();
        for &phi in phis {
            if let Some(SsaValueDefinition::Phi { block }) =
                self.scalar_ssa.value(phi).map(|value| value.definition)
            {
                involved.insert(block as usize);
                if let Some(preds) = self.heritage_predecessors.get(block as usize) {
                    involved.extend(preds.iter().copied());
                }
            }
        }
        involved.extend(
            leaves
                .iter()
                .filter_map(|&leaf| self.join_web_leaf_site(leaf))
                .map(|site| site.block as usize),
        );
        involved.extend(readers.iter().map(|((block, ..), _)| *block));
        involved.iter().any(|&block| {
            self.successors.get(block) != self.heritage_successors.get(block)
                || self
                    .irreducible_edges
                    .iter()
                    .any(|&(src, dst)| src == block || dst == block)
        })
    }

    pub(in crate::midend::builder) fn join_web_decline_reason(
        &self,
        storage: SsaStorageKey,
        phis: &BTreeSet<SsaValueId>,
        leaves: &BTreeSet<SsaValueId>,
        has_entry_leaf: bool,
        readers: &[(JoinReadKey, String)],
        graph: &JoinWebGraph<'_>,
    ) -> Option<JoinWebDecline> {
        if !self.virtual_block_map.is_empty() || self.join_web_cfg_differs(phis, leaves, readers) {
            return Some(JoinWebDecline::CfgMismatch);
        }
        if has_entry_leaf {
            return Some(JoinWebDecline::EntryValue);
        }
        for &leaf in leaves {
            let Some(site) = self.join_web_leaf_site(leaf) else {
                return Some(JoinWebDecline::PartialWidth);
            };
            let exact = self
                .scalar_ssa
                .operation_outputs
                .get(&site)
                .is_some_and(|pieces| {
                    matches!(pieces.as_slice(), [piece]
                        if piece.byte_offset == 0 && piece.value == leaf)
                })
                && self
                    .pcode
                    .blocks
                    .get(site.block as usize)
                    .and_then(|block| block.ops.get(site.op as usize))
                    .and_then(|op| op.output.as_ref())
                    .is_some_and(|output| {
                        output.space_id == storage.space_id
                            && output.offset == storage.offset
                            && output.size == storage.size
                    });
            if !exact {
                return Some(JoinWebDecline::PartialWidth);
            }
        }
        for &leaf in leaves {
            let site = self.join_web_leaf_site(leaf).expect("leaf is an operation");
            let block = &self.pcode.blocks[site.block as usize];
            if self.op_is_inside_same_block_forward_cmov_body(block, site.op as usize)
                || Self::op_is_inside_instruction_local_skip(block, site.op as usize)
            {
                return Some(JoinWebDecline::GuardedWrite);
            }
        }
        for &phi in phis {
            let Some(SsaValueDefinition::Phi { block }) =
                self.scalar_ssa.value(phi).map(|value| value.definition)
            else {
                continue;
            };
            if self
                .loop_bodies
                .iter()
                .any(|body| body.head == block as usize)
            {
                return Some(JoinWebDecline::LoopHead);
            }
        }
        let vn = Varnode {
            space_id: storage.space_id,
            offset: storage.offset,
            size: storage.size,
            is_constant: false,
            constant_val: 0,
        };
        let namer = self.register_namer();
        if namer.is_stack_pointer_varnode(&vn)
            || namer.is_primary_return_register(&vn)
            || self.abi_state().param_slot_for_varnode(&vn).is_some()
        {
            return Some(JoinWebDecline::ExcludedRegister);
        }
        // P4, as the design's "no edge copy": `out_of_ssa_copies` lists a copy
        // for EVERY phi operand (each has its own value id) before
        // coalescing, so it cannot say which operands still need one. The
        // coalescing result is `value_high_variables`: an operand needs a
        // statement on its edge exactly when its high variable differs from
        // its phi's.
        for &phi in phis {
            let output_high = self.scalar_ssa.value_high_variables[phi.0 as usize];
            let coalesced = graph.phi_by_output.get(&phi).is_none_or(|node| {
                node.operands.iter().all(|operand| {
                    self.scalar_ssa.value_high_variables[operand.value.0 as usize] == output_high
                })
            });
            if !coalesced {
                return Some(JoinWebDecline::EdgeCopy);
            }
        }
        None
    }

    /// The detector: after lowering, find the webs whose readers took the
    /// hardware-name fallback and whose last writes were emitted under another
    /// name or not at all. Observation only: nothing here changes the output.
    pub(super) fn detect_join_webs(&mut self, address: u64) {
        self.join_web.webs.clear();
        if self.join_web.reads.is_empty() {
            return;
        }
        // Shared with the builder (an `Rc`), so this is a pointer copy.
        let ssa = std::rc::Rc::clone(&self.scalar_ssa);
        let graph = JoinWebGraph::new(&ssa);
        // One web per connected class: classes sharing a phi or a leaf merge.
        struct Class {
            phis: BTreeSet<SsaValueId>,
            leaves: BTreeSet<SsaValueId>,
            has_entry_leaf: bool,
            readers: Vec<(JoinReadKey, String)>,
        }
        let mut classes: Vec<Class> = Vec::new();
        for (key, read) in &self.join_web.reads {
            // The class is the whole connected component of the value, so a
            // read of a phi that an existing class already holds belongs to
            // that class: add the reader and skip the walk.
            if let Some(existing) = classes
                .iter_mut()
                .find(|class| class.phis.contains(&read.value))
            {
                existing.readers.push((*key, read.name.clone()));
                continue;
            }
            let (phis, leaves, has_entry_leaf) = self.join_web_class(read.value, &graph);
            let mut merged = Class {
                phis,
                leaves,
                has_entry_leaf,
                readers: vec![(*key, read.name.clone())],
            };
            let mut index = 0;
            while index < classes.len() {
                if classes[index]
                    .phis
                    .intersection(&merged.phis)
                    .next()
                    .is_some()
                    || classes[index]
                        .leaves
                        .intersection(&merged.leaves)
                        .next()
                        .is_some()
                {
                    let other = classes.swap_remove(index);
                    merged.phis.extend(other.phis);
                    merged.leaves.extend(other.leaves);
                    merged.has_entry_leaf |= other.has_entry_leaf;
                    merged.readers.extend(other.readers);
                } else {
                    index += 1;
                }
            }
            classes.push(merged);
        }
        let mut webs = Vec::new();
        for class in classes {
            let inconsistent = class.leaves.iter().any(|&leaf| {
                let emitted = self.join_web_leaf_emitted_name(leaf);
                class.readers.iter().any(|(_, name)| emitted != Some(name))
            });
            if !inconsistent {
                continue;
            }
            let storage = ssa
                .value(*class.phis.iter().next().expect("a web has a phi"))
                .expect("known phi")
                .storage;
            let decline = self.join_web_decline_reason(
                storage,
                &class.phis,
                &class.leaves,
                class.has_entry_leaf,
                &class.readers,
                &graph,
            );
            let mut readers = class.readers;
            readers.sort();
            webs.push(JoinWeb {
                storage,
                phis: class.phis.into_iter().collect(),
                leaves: class.leaves.into_iter().collect(),
                has_entry_leaf: class.has_entry_leaf,
                readers,
                decline,
            });
        }
        webs.sort_by(|a, b| a.phis.cmp(&b.phis));
        if webs.is_empty() {
            return;
        }
        let join = &mut self.telemetry.materialization;
        join.join_web_inconsistent_count += webs.len();
        join.join_web_inconsistent_function_count += 1;
        for web in &webs {
            match web.decline {
                None => {}
                Some(JoinWebDecline::CfgMismatch) => join.join_web_declined_cfg_mismatch_count += 1,
                Some(JoinWebDecline::EntryValue) => join.join_web_declined_entry_value_count += 1,
                Some(JoinWebDecline::PartialWidth) => {
                    join.join_web_declined_partial_width_count += 1
                }
                Some(JoinWebDecline::GuardedWrite) => {
                    join.join_web_declined_guarded_write_count += 1
                }
                Some(JoinWebDecline::LoopHead) => join.join_web_declined_loop_head_count += 1,
                Some(JoinWebDecline::ExcludedRegister) => {
                    join.join_web_declined_excluded_register_count += 1
                }
                Some(JoinWebDecline::EdgeCopy) => join.join_web_declined_edge_copy_count += 1,
            }
        }
        if join_web_diag_enabled() {
            let declined = webs.iter().filter(|web| web.decline.is_some()).count();
            eprintln!(
                "[JOINWEB] fn=0x{address:x} inconsistent={} repairable={} declined={}",
                webs.len(),
                webs.len() - declined,
                declined
            );
            for web in &webs {
                eprintln!(
                    "[JOINWEB]   storage=({},{:#x},{}) phis={} leaves={} readers={:?} decline={:?}",
                    web.storage.space_id,
                    web.storage.offset,
                    web.storage.size,
                    web.phis.len(),
                    web.leaves.len(),
                    web.readers,
                    web.decline
                );
            }
        }
        if self.join_web.seed.is_none() && webs.iter().any(|web| web.decline.is_none()) {
            self.join_web.repair = Some(JoinWebSeed {
                webs: webs
                    .iter()
                    .filter(|web| web.decline.is_none())
                    .map(|web| JoinWebSeedWeb {
                        phi_sites: web
                            .phis
                            .iter()
                            .filter_map(|&phi| match ssa.value(phi)?.definition {
                                SsaValueDefinition::Phi { block } => {
                                    Some((block, ssa.value(phi)?.storage))
                                }
                                _ => None,
                            })
                            .collect(),
                        leaf_sites: web
                            .leaves
                            .iter()
                            .filter_map(|&leaf| self.join_web_leaf_site(leaf))
                            .collect(),
                        readers: web.readers.clone(),
                    })
                    .collect(),
                hw_claims: self.join_web.hw_claims.clone(),
                names: self
                    .materialized_output_names
                    .iter()
                    .map(|((block, op, key), name)| {
                        (
                            (*block, *op, key.space_id, key.offset, key.size),
                            name.clone(),
                        )
                    })
                    .collect(),
                reads: self
                    .join_web
                    .reads
                    .iter()
                    .map(|(key, read)| (*key, (read.name.clone(), read.value)))
                    .collect(),
            });
        }
        self.join_web.webs = webs;
    }

    pub(super) fn join_web_hardware_claim_allowed(
        &self,
        name: &str,
        def_addr: u64,
        def_seq: u32,
    ) -> bool {
        self.join_web
            .seed
            .as_ref()
            .and_then(|seed| seed.hw_claims.get(name))
            .is_none_or(|claimant| *claimant == (def_addr, def_seq))
    }

    pub(super) fn join_web_note_hardware_claim(&mut self, name: &str, def_addr: u64, def_seq: u32) {
        self.join_web
            .hw_claims
            .entry(name.to_string())
            .or_insert((def_addr, def_seq));
    }

    /// Rebuild only: check one lowered register read against the webs. A read
    /// whose SSA value belongs to a web must come out as the web's name (or as
    /// an expression that mentions none of the names the readers used before
    /// the repair). A read of a web's storage at a site whose operation does
    /// not read it (a call argument recovered at the call, an implicit read)
    /// has no SSA value to resolve, so it must not come out under one of those
    /// names either: it may be a web value spelled as the register, whatever
    /// its width. The check looks at what `lower_varnode` returned, whichever
    /// of the fallbacks produced it, so it does not depend on the sites that
    /// record reads.
    ///
    /// The register operands of a web's own last writes are recorded as well
    /// (V8): those writes are new output, and nothing else checks what their
    /// operands read.
    pub(super) fn note_join_web_read_result(
        &mut self,
        vn: &Varnode,
        result: &Result<PreHirExpr, MlilPreviewError>,
    ) {
        let Ok(expr) = result else {
            return;
        };
        if vn.is_constant || !is_register_space_id(vn.space_id) {
            return;
        }
        let read_site = self.current_lowering_site;
        let storage = SsaStorageKey {
            space_id: vn.space_id,
            offset: vn.offset,
            size: vn.size,
        };
        let block = read_site.map_or(0, |site| self.pcode_block_idx(site.block_idx));
        let at_leaf =
            read_site.is_some_and(|site| self.join_web.leaf_sites.contains(&(block, site.op_idx)));
        // A value of a web belongs to the web's storage, so a read that
        // overlaps no web's storage is neither a leak nor a leaf operand
        // unless it is read by a web's own write.
        if !at_leaf
            && !self
                .join_web
                .applied
                .iter()
                .any(|web| storages_overlap(web.storage, storage))
        {
            return;
        }
        let key = read_site.map_or(
            (usize::MAX, usize::MAX, vn.space_id, vn.offset, vn.size),
            |site| (block, site.op_idx, vn.space_id, vn.offset, vn.size),
        );
        let value = read_site.and_then(|site| self.scalar_ssa_value_at_use(vn, site));
        if let (Some(value), PreHirExpr::Var(name)) = (value, expr)
            && at_leaf
        {
            self.join_web.leaf_reads.push(JoinWebLeafRead {
                key,
                value,
                name: name.clone(),
            });
        }
        let web_index = self.join_web.applied.iter().position(|web| match value {
            Some(value) => web.values.contains(&value),
            None => storages_overlap(web.storage, storage),
        });
        let Some(web_index) = web_index else {
            return;
        };
        let web = &self.join_web.applied[web_index];
        // V5, at the one place a web register is read: the expression is
        // placed at the outermost site being lowered (`placement_site`), so
        // a read lowered at another site (a definition re-evaluated for a
        // later use, a predecessor's value recovered at a merge, an operand
        // of a definition) is only sound when no write of the web lies on a
        // path between the two. No caller can skip this: every lowering of a
        // register goes through `lower_varnode`. A site that is not known is
        // recorded as unknown and declines.
        let uses_web = match expr {
            PreHirExpr::Var(name) => name == &web.name,
            other => {
                let mut vars = HashSet::default();
                Self::collect_var_names_in_expr(other, &mut vars);
                vars.contains(&web.name)
            }
        };
        self.join_web.web_reads += 1;
        let placed = self.join_web.pin.or(self.lowering.placement_site);
        // The site the read belongs to for V5: the operation the call-argument
        // scan is lowering, when the read is lowered at the call's own site
        // (a read lowered at a site the lowering moved to is attributed there).
        let read_for_placement = match self.join_web.operation_site {
            Some((operation, call_site)) if call_site == read_site => Some(operation),
            _ => read_site,
        };
        let moved = match (read_for_placement, placed) {
            (None, _) => uses_web.then_some((None, placed)),
            (Some(read), Some(placed)) => (read != placed).then_some((Some(read), Some(placed))),
            (Some(read), None) => uses_web.then_some((Some(read), None)),
        };
        if let Some((read, placed)) = moved {
            let record = JoinWebPlacement {
                read,
                placed,
                web: web_index,
            };
            if self.join_web.placements.last() != Some(&record) {
                if self.join_web_placement_declines(&record) {
                    self.reject_web_placement(record);
                }
                self.join_web.placements.push(record);
            }
        }
        let web = &self.join_web.applied[web_index];
        let mentions_reader_name = |expr: &PreHirExpr| {
            let mut vars = HashSet::default();
            Self::collect_var_names_in_expr(expr, &mut vars);
            vars.iter().any(|var| web.reader_names.contains(var))
        };
        let leaked = match (expr, value) {
            (PreHirExpr::Var(name), Some(_)) => name != &web.name,
            (other, _) => mentions_reader_name(other),
        };
        if leaked {
            // The text is only read by the diagnostics.
            let text = if join_web_diag_enabled() {
                format!("{expr:?}")
            } else {
                String::new()
            };
            self.join_web_abort(JoinWebRepairFailure::Validation, &(key, &text));
            self.join_web.leaks.push((key, text));
        }
    }

    /// Rebuild only: a definition re-evaluated at `use_site` whose expression
    /// names a web (`lower_def_op_at` reports every one).
    pub(super) fn note_def_reevaluation(
        &mut self,
        def_site: LoweringSite,
        use_site: LoweringSite,
        expr: &PreHirExpr,
    ) {
        if self.join_web.applied.is_empty() {
            return;
        }
        let mut vars = HashSet::default();
        Self::collect_var_names_in_expr(expr, &mut vars);
        let hits: Vec<usize> = self
            .join_web
            .applied
            .iter()
            .enumerate()
            .filter(|(_, applied)| vars.contains(&applied.name))
            .map(|(web, _)| web)
            .collect();
        for web in hits {
            {
                let record = JoinWebPlacement {
                    read: Some(def_site),
                    placed: Some(use_site),
                    web,
                };
                if self.join_web.placements.last() != Some(&record) {
                    if self.join_web_placement_declines(&record) {
                        self.reject_web_placement(record);
                    }
                    self.join_web.placements.push(record);
                }
            }
        }
    }

    /// Rebuild only: name every seeded web with one fresh name through the
    /// scalar-SSA emission plan. Declines (returns false) on anything the
    /// first lowering did not see; the caller then drops this builder and
    /// keeps the first lowering, so the builder is mutated in place.
    ///
    /// The plan gives each web value its name in `ssa_emission.bindings`.
    /// `operation_bindings` is not set for the leaves: it names multi-piece
    /// writes only (`pieces.len() > 1`), and a web leaf is exactly one
    /// full-width piece (`PartialWidth` declines the rest), so the value's
    /// binding is its whole naming.
    pub(super) fn prepare_join_web_emission(&mut self) -> bool {
        let Some(seed) = self.join_web.seed.clone() else {
            return true;
        };
        #[cfg(test)]
        PRE_PREPARE_HOOK.with(|hook| {
            if let Some(hook) = hook.borrow().as_ref() {
                hook(self);
            }
        });
        // Shared with the builder (an `Rc`), so this is a pointer copy.
        let ssa = std::rc::Rc::clone(&self.scalar_ssa);
        let graph = JoinWebGraph::new(&ssa);
        let mut applied = Vec::new();
        let mut seen = BTreeSet::new();
        for web in &seed.webs {
            let mut phis = BTreeSet::new();
            let mut storage = None;
            for (block, key) in &web.phi_sites {
                let Some(phi) = ssa
                    .phis
                    .get(block)
                    .and_then(|phis| phis.iter().find(|phi| phi.storage == *key))
                else {
                    return join_web_decline_note("prepare#1");
                };
                phis.insert(phi.output);
                storage = Some(*key);
            }
            let mut leaves = BTreeSet::new();
            for site in &web.leaf_sites {
                let Some([piece]) = ssa.operation_outputs.get(site).map(Vec::as_slice) else {
                    return join_web_decline_note("prepare#2");
                };
                leaves.insert(piece.value);
            }
            let (Some(storage), Some(&root)) = (storage, phis.iter().next()) else {
                return join_web_decline_note("prepare#3");
            };
            // The class of any one phi is the whole connected component, so
            // one walk from a phi of the seed is every phi's class.
            let (class_phis, class_leaves, entry) = self.join_web_class(root, &graph);
            if entry
                || class_phis != phis
                || class_leaves != leaves
                || self
                    .join_web_decline_reason(
                        storage,
                        &class_phis,
                        &class_leaves,
                        entry,
                        &web.readers,
                        &graph,
                    )
                    .is_some()
            {
                return join_web_decline_note("prepare#4");
            }
            let values: BTreeSet<SsaValueId> = class_phis.union(&class_leaves).copied().collect();
            if values
                .iter()
                .any(|value| self.ssa_emission.bindings.contains_key(value) || !seen.insert(*value))
            {
                return join_web_decline_note("prepare#5");
            }
            let preserves_load = web.leaf_sites.iter().any(|site| {
                self.pcode.blocks[site.block as usize].ops[site.op as usize].opcode
                    == PcodeOpcode::Load
            });
            let ty = ssa_piece_type(storage.size);
            let name = self.next_unused_temp_binding_name(&ty);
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
            self.record_register_origin(&name, storage.offset, storage.size);
            for value in &values {
                self.ssa_emission.bindings.insert(*value, name.clone());
            }
            applied.push(AppliedWeb {
                name,
                storage,
                values,
                leaves: web.leaf_sites.clone(),
                reader_names: web
                    .readers
                    .iter()
                    .map(|(_, reader)| reader.clone())
                    .collect(),
            });
        }
        // A per-edge copy snapshot (`bVarN = condition`) keeps the condition
        // the prelude lowered, before any web was named: it would read the
        // old name of a register a web leaf no longer writes under it. A
        // block that holds a web leaf, or whose condition mentions a variable
        // of a web's storage, is not repairable.
        let origins = &self.register_origins;
        for (block, condition) in self.ssa_conditional_edge_conditions() {
            // Redundant with touches_web for a valid web: each leaf writes
            // its storage. Keep the explicit check as defensive documentation,
            // not as a separately covered rejection path.
            let holds_leaf = applied
                .iter()
                .any(|web| web.leaves.iter().any(|leaf| leaf.block as usize == block));
            // The prelude also materialized the block's own operations; one
            // that touches a web's storage was named before the web was.
            let touches_web = self.pcode.blocks.get(block).is_some_and(|pcode_block| {
                pcode_block.ops.iter().any(|op| {
                    op.output.iter().chain(op.inputs.iter()).any(|vn| {
                        !vn.is_constant
                            && is_register_space_id(vn.space_id)
                            && applied.iter().any(|web| {
                                storages_overlap(
                                    web.storage,
                                    SsaStorageKey {
                                        space_id: vn.space_id,
                                        offset: vn.offset,
                                        size: vn.size,
                                    },
                                )
                            })
                    })
                })
            });
            let mut vars = HashSet::default();
            Self::collect_var_names_in_expr(&condition, &mut vars);
            let reads_web = vars.iter().any(|name| {
                applied.iter().any(|web| web.reader_names.contains(name))
                    || origins.get(name).is_some_and(|&(offset, size)| {
                        applied.iter().any(|web| {
                            storages_overlap(
                                web.storage,
                                SsaStorageKey {
                                    space_id: web.storage.space_id,
                                    offset,
                                    size,
                                },
                            )
                        })
                    })
            });
            if holds_leaf || touches_web || reads_web {
                return join_web_decline_note("prepare#6");
            }
        }
        self.terminator_cache.clear();
        self.lowered_block_stmts_cache.clear();
        self.ssa_emission.loop_variable_writes.clear();
        self.invalidate_materialization_dependent_caches();
        // Remembered dispatch tables were lowered by the first pass, before
        // any web was named. Only a rebuild clears them (other callers of the
        // invalidation keep the remembered table the first pass relies on).
        self.dispatch.jump_table_exprs.clear();
        self.join_web.leaf_sites = applied
            .iter()
            .flat_map(|web| web.leaves.iter())
            .map(|site| (site.block as usize, site.op as usize))
            .collect();
        self.join_web.applied = applied;
        true
    }

    /// V1: no read of a web name is reached without a write on some path,
    /// over the rebuild's own lowered blocks: the statements the lowering
    /// cached, and the terminators it cached. A terminator the lowering
    /// dropped from its cache (a materialization change clears them) is
    /// lowered on a throwaway clone, as is any block body that is missing;
    /// no block is lowered again otherwise.
    fn join_web_names_are_initialized(&self) -> bool {
        let names: BTreeSet<String> = self
            .join_web
            .applied
            .iter()
            .map(|web| web.name.clone())
            .collect();
        let blocks = &self.pcode.blocks;
        let mut probe = None;
        let lowered: Result<bool, MlilPreviewError> = (|| {
            let mut bodies = Vec::with_capacity(blocks.len());
            let mut terminators = Vec::with_capacity(blocks.len());
            for block in blocks {
                let body_key = self.pcode_block_idx(block.index as usize);
                let index = block.index as usize;
                let body = match self.lowered_block_stmts_cache.get(&body_key) {
                    Some(body) => std::rc::Rc::clone(body),
                    None => {
                        let probe = probe.get_or_insert_with(|| self.clone());
                        std::rc::Rc::new(probe.lower_block_stmts(block)?)
                    }
                };
                let terminator = match self.terminator_cache.get(&index) {
                    Some(terminator) => terminator.clone(),
                    None => {
                        let probe = probe.get_or_insert_with(|| self.clone());
                        probe.lower_block_terminator(index)?
                    }
                };
                bodies.push(body);
                terminators.push(terminator);
            }
            let bodies: Vec<&[PreHirStmt]> = bodies.iter().map(|body| body.as_slice()).collect();
            let terminators: Vec<&LoweredTerminator> = terminators.iter().collect();
            Ok(self.ssa_names_are_initialized(&names, &bodies, &terminators))
        })();
        matches!(lowered, Ok(true))
    }

    /// Whether some write of a web lies on a path from `def` to `usage`
    /// (conservatively: any loop makes every block reach itself).
    pub(in crate::midend::builder) fn join_web_leaf_between(
        &self,
        def: LoweringSite,
        usage: LoweringSite,
        leaf: SsaOpSite,
    ) -> bool {
        let reach = |from: usize, to: usize| -> bool {
            let mut seen = BTreeSet::new();
            let mut pending: Vec<usize> = self.heritage_successors[from].clone();
            while let Some(block) = pending.pop() {
                if block == to {
                    return true;
                }
                if seen.insert(block) {
                    pending.extend(self.heritage_successors[block].iter().copied());
                }
            }
            false
        };
        let (def_block, usage_block) = (
            self.pcode_block_idx(def.block_idx),
            self.pcode_block_idx(usage.block_idx),
        );
        let (leaf_block, leaf_op) = (leaf.block as usize, leaf.op as usize);
        let after_def = if leaf_block == def_block {
            leaf_op >= def.op_idx || reach(def_block, def_block)
        } else {
            reach(def_block, leaf_block)
        };
        let before_usage = if leaf_block == usage_block {
            leaf_op < usage.op_idx || reach(usage_block, usage_block)
        } else {
            reach(leaf_block, usage_block)
        };
        after_def && before_usage
    }

    /// Whether one recorded placement makes the rebuild unsound: its read or
    /// placement site is unknown, or a write of some web lies on a path
    /// between the two sites (either direction). Every web's writes count,
    /// not only the web the read names: a write of another web between the
    /// two sites moves the same statements around, and the cross-web case is
    /// not proven safe.
    pub(in crate::midend::builder) fn join_web_placement_declines(
        &self,
        placement: &JoinWebPlacement,
    ) -> bool {
        let (Some(read), Some(placed)) = (placement.read, placement.placed) else {
            return true;
        };
        self.join_web.applied.iter().any(|web| {
            web.leaves.iter().any(|leaf| {
                self.join_web_leaf_between(read, placed, *leaf)
                    || self.join_web_leaf_between(placed, read, *leaf)
            })
        })
    }

    fn reject_web_placement(&mut self, record: JoinWebPlacement) {
        if self.join_web.aborted.get().is_none() {
            self.join_web.rejected_placement.set(Some(record));
        }
        self.join_web_abort(JoinWebRepairFailure::Reevaluation, &record);
    }

    /// Stop the rebuild at the first violation no later check can clear: the
    /// verdict is already a discard, so the rest of the lowering is wasted
    /// work. The first reason found is kept.
    pub(in crate::midend::builder) fn join_web_abort(
        &mut self,
        reason: JoinWebRepairFailure,
        detail: &dyn std::fmt::Debug,
    ) {
        if self.join_web.aborted.get().is_none() && join_web_diag_enabled() {
            eprintln!("[JOINWEB] rebuild stopped ({reason:?}): {detail:?}");
        }
        if self.join_web.aborted.get().is_none() {
            self.join_web.aborted.set(Some(reason));
        }
    }

    /// Rebuild-only checks against the first lowering's `seed`, including
    /// validate#16 (each conditional-copy snapshot was checked).
    pub(super) fn validate_join_web_repair(
        &self,
        seed: &JoinWebSeed,
    ) -> Result<(), JoinWebRepairFailure> {
        use JoinWebRepairFailure::*;
        let applied = &self.join_web.applied;
        if applied.len() != seed.webs.len() {
            return Err(join_web_failure_note(Validation, "validate#1"));
        }
        // Every materialized definition's name, keyed like the seed's.
        let after: BTreeMap<JoinReadKey, &String> = self
            .materialized_output_names
            .iter()
            .map(|((block, op, key), name)| {
                ((*block, *op, key.space_id, key.offset, key.size), name)
            })
            .collect();
        // V2: every write of a web was emitted under the web's name.
        let mut web_sites = BTreeSet::new();
        for web in applied {
            for site in &web.leaves {
                let op = &self.pcode.blocks[site.block as usize].ops[site.op as usize];
                let Some(output) = op.output.as_ref() else {
                    return Err(join_web_failure_note(Validation, "validate#2"));
                };
                let key = (
                    site.block as usize,
                    site.op as usize,
                    output.space_id,
                    output.offset,
                    output.size,
                );
                web_sites.insert(key);
                if after.get(&key).copied() != Some(&web.name) {
                    return Err(join_web_failure_note(Validation, "validate#3"));
                }
            }
        }
        // A conditional-copy snapshot emits the prelude's condition expression: the
        // rebuild's own lowering must have checked every such branch (see
        // `lower_block_terminator`).
        for (block, _) in self.ssa_conditional_edge_conditions() {
            let is_branch = self.pcode.blocks.get(block).is_some_and(|pcode_block| {
                self.block_terminator_index(pcode_block)
                    .and_then(|index| pcode_block.ops.get(index))
                    .is_some_and(|op| op.opcode == PcodeOpcode::CBranch)
            });
            if is_branch && !self.join_web.conditional_checked.contains(&block) {
                return Err(join_web_failure_note(Validation, "validate#16"));
            }
        }
        // V3: no reader of a web is left on the fallback.
        let web_values: BTreeSet<SsaValueId> = applied
            .iter()
            .flat_map(|web| web.values.iter().copied())
            .collect();
        if self
            .join_web
            .reads
            .values()
            .any(|read| web_values.contains(&read.value))
        {
            return Err(join_web_failure_note(Validation, "validate#4"));
        }
        // V1: no read of a web name is reached without a write on some path.
        if !self.join_web_names_are_initialized() {
            return Err(join_web_failure_note(Validation, "validate#13"));
        }
        // V8: a web write's operands read the value their SSA value names. A
        // register operand that lowered to a plain name must be the name its
        // defining write was emitted under (or the web's own name): a read
        // that lowers to another variable would put a wrong value into the
        // newly emitted write.
        for read in &self.join_web.leaf_reads {
            if self.join_web_value_name_differs(read) {
                if join_web_diag_enabled() {
                    eprintln!(
                        "[JOINWEB] leaf operand {:?} reads `{}` for {:?}",
                        read.key, read.name, read.value
                    );
                }
                return Err(join_web_failure_note(Validation, "validate#14"));
            }
        }
        // V6: no read of a web value was lowered under another name.
        if !self.join_web.leaks.is_empty() {
            if join_web_diag_enabled() {
                eprintln!("[JOINWEB] leaked reads {:?}", self.join_web.leaks);
            }
            return Err(join_web_failure_note(Validation, "validate#11"));
        }
        // V4: every other name equals the first lowering's, up to renaming of
        // fresh temporaries.
        let before_keys: BTreeSet<_> = seed
            .names
            .keys()
            .filter(|key| !web_sites.contains(*key))
            .collect();
        let after_keys: BTreeSet<_> = after
            .keys()
            .filter(|key| !web_sites.contains(*key))
            .collect();
        let mut pairs: Vec<(&str, &str)> = Vec::new();
        if before_keys != after_keys {
            return Err(join_web_failure_note(OffSite, "validate#5"));
        }
        for key in &before_keys {
            pairs.push((seed.names[*key].as_str(), after[*key].as_str()));
        }
        let first_reads: BTreeMap<_, _> = seed
            .reads
            .iter()
            .filter(|(_, (_, value))| !web_values.contains(value))
            .collect();
        if first_reads.len() != self.join_web.reads.len() {
            if join_web_diag_enabled() {
                let second: BTreeSet<_> = self.join_web.reads.keys().collect();
                let first: BTreeSet<_> = first_reads.keys().copied().collect();
                eprintln!(
                    "[JOINWEB] reads only first={:?} only second={:?}",
                    first.difference(&second).collect::<Vec<_>>(),
                    second.difference(&first).collect::<Vec<_>>()
                );
            }
            return Err(join_web_failure_note(OffSite, "validate#6"));
        }
        for (key, (name, value)) in first_reads {
            let Some(read) = self.join_web.reads.get(key) else {
                return Err(join_web_failure_note(OffSite, "validate#7"));
            };
            if read.value != *value {
                return Err(join_web_failure_note(OffSite, "validate#8"));
            }
            pairs.push((name.as_str(), read.name.as_str()));
        }
        if !join_web_names_correspond(pairs) {
            return Err(join_web_failure_note(OffSite, "validate#9"));
        }
        // V5: a read of a web value placed at another site has no write of
        // the web on a path between the two sites (either direction).
        for placement in &self.join_web.placements {
            if self.join_web_placement_declines(placement) {
                return Err(join_web_failure_note(Reevaluation, "validate#10"));
            }
        }
        Ok(())
    }

    /// Whether `name`, the plain name a read of `value` lowered to, is
    /// another variable than the one `value`'s defining write was emitted
    /// under: its SSA binding, or the temporary the write was materialized
    /// under. Only two builder temporaries are compared. A register's own name
    /// (`r0` after a call, a parameter) is routinely a second name for a
    /// materialized value, and a phi reads whatever merge name the join was
    /// given, so neither is judged: a leaf whose operand resolves through a
    /// register name to a different value is a known limit of this check (the
    /// PR body names the function).
    fn join_web_value_name_differs(&self, read: &JoinWebLeafRead) -> bool {
        let (value, name) = (read.value, read.name.as_str());
        if let Some(bound) = self.ssa_emission.bindings.get(&value) {
            return bound != name;
        }
        if !matches!(
            self.scalar_ssa.value(value).map(|fact| fact.definition),
            Some(SsaValueDefinition::Operation(_))
        ) || fresh_temp_prefix(name).is_none()
        {
            return false;
        }
        self.join_web_value_emitted_name(value)
            .is_some_and(|emitted| fresh_temp_prefix(emitted).is_some() && emitted != name)
    }
}

/// V9: whether some path of `function` reads one of `names` before any
/// assignment of it. A forward must-assigned analysis over the statements
/// (structured bodies, labels and gotos), conservative where the shape is
/// not known: every edge a statement could take is followed, and a read that
/// some path reaches unassigned counts. The web names are fresh, so nothing
/// but an assignment initializes them.
pub(super) fn reads_before_assignment(function: &PreHirFunction, names: &[String]) -> bool {
    let as_run = super::stale_reads::is_enabled();
    reads_before_assignment_past(function, names, &[], as_run)
}

/// The statement of the instruction at `address` that assigns `receiver` leaves
/// `holder` with any value, so a read of `holder` past it needs no assignment.
pub(super) struct AnyValueAfter {
    pub(super) address: u64,
    pub(super) receiver: String,
    pub(super) holder: String,
}

/// [`reads_before_assignment`], where the statements of `any_value` count as
/// assignments too.
///
/// `as_run`, for FCS runs, follows only the edges the statements take: a
/// `switch` is left only by the arms that break or run off their end, and past an
/// empty `default`; a loop whose test is never false is left only by a `break` or
/// a jump. Without it a case also runs into the next one, and the statement after
/// a `switch` or a loop is always reached: default output is decided with those
/// edges.
pub(super) fn reads_before_assignment_past(
    function: &PreHirFunction,
    names: &[String],
    any_value: &[AnyValueAfter],
    as_run: bool,
) -> bool {
    if names.is_empty() {
        return false;
    }
    if names.len() > 64 {
        return true;
    }
    struct Node {
        reads: u64,
        assigns: u64,
        succs: Vec<usize>,
    }
    struct Cfg<'n> {
        nodes: Vec<Node>,
        labels: HashMap<String, usize>,
        names: &'n [String],
        any_value: &'n [AnyValueAfter],
        as_run: bool,
    }
    impl Cfg<'_> {
        fn mask(&self, exprs: &[&PreHirExpr]) -> u64 {
            let mut vars = HashSet::default();
            for expr in exprs {
                PreviewBuilder::collect_var_names_in_expr(expr, &mut vars);
            }
            self.names
                .iter()
                .enumerate()
                .filter(|(_, name)| vars.contains(*name))
                .fold(0, |acc, (bit, _)| acc | (1 << bit))
        }
        fn add(&mut self, reads: u64, assigns: u64, succs: Vec<usize>) -> usize {
            self.nodes.push(Node {
                reads,
                assigns,
                succs,
            });
            self.nodes.len() - 1
        }
        /// Where a loop's test goes: into the body, and past the loop unless it
        /// is never false. `None` is the test of a `for` without one.
        fn test_succs(&self, cond: Option<&PreHirExpr>, entry: usize, next: usize) -> Vec<usize> {
            let never_false =
                cond.is_none_or(|cond| matches!(cond, PreHirExpr::Const(value, _) if *value != 0));
            match self.as_run && never_false {
                true => vec![entry],
                false => vec![entry, next],
            }
        }
        fn seq(
            &mut self,
            stmts: &[PreHirStmt],
            next: usize,
            brk: Option<usize>,
            cont: Option<usize>,
        ) -> usize {
            let mut cur = next;
            for stmt in stmts.iter().rev() {
                cur = self.stmt(stmt, cur, brk, cont);
            }
            cur
        }
        fn stmt(
            &mut self,
            stmt: &PreHirStmt,
            next: usize,
            brk: Option<usize>,
            cont: Option<usize>,
        ) -> usize {
            match stmt {
                PreHirStmt::Assign { lhs, rhs, origin } => {
                    let (mut reads, mut assigns) = (self.mask(&[rhs]), 0);
                    match lhs {
                        PreHirLValue::Var(name) => {
                            let holders = (self.any_value.iter()).filter(|after| {
                                after.receiver == *name && Some(after.address) == origin.address()
                            });
                            for target in holders.map(|after| &after.holder).chain([name]) {
                                if let Some(bit) = self.names.iter().position(|n| n == target) {
                                    assigns |= 1 << bit;
                                }
                            }
                        }
                        PreHirLValue::Deref { ptr, .. } => reads |= self.mask(&[ptr]),
                        PreHirLValue::Index { base, index, .. } => {
                            reads |= self.mask(&[base, index])
                        }
                        PreHirLValue::FieldAccess { base, .. } => reads |= self.mask(&[base]),
                    }
                    self.add(reads, assigns, vec![next])
                }
                PreHirStmt::Expr(expr, _) => {
                    let reads = self.mask(&[expr]);
                    self.add(reads, 0, vec![next])
                }
                PreHirStmt::VaStart { va_list, .. } => {
                    let reads = self.mask(&[va_list]);
                    self.add(reads, 0, vec![next])
                }
                PreHirStmt::Return(expr, _) => {
                    let reads = expr.as_ref().map_or(0, |expr| self.mask(&[expr]));
                    self.add(reads, 0, Vec::new())
                }
                PreHirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    let then_entry = self.seq(then_body, next, brk, cont);
                    let else_entry = self.seq(else_body, next, brk, cont);
                    let reads = self.mask(&[cond]);
                    self.add(reads, 0, vec![then_entry, else_entry])
                }
                PreHirStmt::While { cond, body, .. } => {
                    let reads = self.mask(&[cond]);
                    let head = self.add(reads, 0, Vec::new());
                    let entry = self.seq(body, head, Some(next), Some(head));
                    self.nodes[head].succs = self.test_succs(Some(cond), entry, next);
                    head
                }
                PreHirStmt::DoWhile { body, cond, .. } => {
                    let reads = self.mask(&[cond]);
                    let test = self.add(reads, 0, Vec::new());
                    let entry = self.seq(body, test, Some(next), Some(test));
                    self.nodes[test].succs = self.test_succs(Some(cond), entry, next);
                    entry
                }
                PreHirStmt::For {
                    init,
                    cond,
                    update,
                    body,
                    ..
                } => {
                    let reads = cond.as_ref().map_or(0, |cond| self.mask(&[cond]));
                    let test = self.add(reads, 0, Vec::new());
                    let after_body = match update {
                        Some(update) => self.stmt(update, test, None, None),
                        None => test,
                    };
                    let entry = self.seq(body, after_body, Some(next), Some(after_body));
                    self.nodes[test].succs = self.test_succs(cond.as_ref(), entry, next);
                    match init {
                        Some(init) => self.stmt(init, test, None, None),
                        None => test,
                    }
                }
                PreHirStmt::Switch {
                    expr,
                    cases,
                    default,
                    ..
                } => {
                    let entries = if self.as_run {
                        // One arm runs, and only one that breaks or runs off
                        // its end goes on after the `switch`: no case falls
                        // into the next (the printer ends such an arm with
                        // `break`), and an empty `default` is the way past
                        // every case.
                        let arms = cases.iter().map(|case| &case.body).chain([default]);
                        arms.map(|arm| self.seq(arm, next, Some(next), cont))
                            .collect()
                    } else {
                        let mut entry = self.seq(default, next, Some(next), cont);
                        let mut entries = vec![entry];
                        for case in cases.iter().rev() {
                            entry = self.seq(&case.body, entry, Some(next), cont);
                            entries.push(entry);
                        }
                        entries.push(next);
                        entries
                    };
                    let reads = self.mask(&[expr]);
                    self.add(reads, 0, entries)
                }
                PreHirStmt::Block(inner) => self.seq(inner, next, brk, cont),
                PreHirStmt::Label(name) => {
                    let node = self.labels.get(name).copied();
                    match node {
                        Some(node) => {
                            self.nodes[node].succs = vec![next];
                            node
                        }
                        None => next,
                    }
                }
                PreHirStmt::Goto(name) => {
                    let target = self.labels.get(name).copied();
                    self.add(0, 0, target.into_iter().collect())
                }
                PreHirStmt::Break => self.add(0, 0, vec![brk.unwrap_or(next)]),
                PreHirStmt::Continue => self.add(0, 0, vec![cont.unwrap_or(next)]),
            }
        }
    }
    fn labels(stmts: &[PreHirStmt], out: &mut Vec<String>) {
        for stmt in stmts {
            match stmt {
                PreHirStmt::Label(name) => out.push(name.clone()),
                PreHirStmt::Block(body)
                | PreHirStmt::While { body, .. }
                | PreHirStmt::DoWhile { body, .. }
                | PreHirStmt::For { body, .. } => labels(body, out),
                PreHirStmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    labels(then_body, out);
                    labels(else_body, out);
                }
                PreHirStmt::Switch { cases, default, .. } => {
                    for case in cases {
                        labels(&case.body, out);
                    }
                    labels(default, out);
                }
                _ => {}
            }
        }
    }
    let mut cfg = Cfg {
        nodes: Vec::new(),
        labels: HashMap::default(),
        names,
        any_value,
        as_run,
    };
    let mut label_names = Vec::new();
    labels(&function.body, &mut label_names);
    for name in label_names {
        let node = cfg.add(0, 0, Vec::new());
        cfg.labels.insert(name, node);
    }
    let exit = cfg.add(0, 0, Vec::new());
    let entry = cfg.seq(&function.body, exit, None, None);
    // in[n]: the names assigned on every path from the entry to n.
    let all = if names.len() == 64 {
        u64::MAX
    } else {
        (1u64 << names.len()) - 1
    };
    let mut assigned_in = vec![all; cfg.nodes.len()];
    assigned_in[entry] = 0;
    let mut pending = vec![entry];
    while let Some(node) = pending.pop() {
        let out = assigned_in[node] | cfg.nodes[node].assigns;
        for &succ in &cfg.nodes[node].succs {
            let merged = assigned_in[succ] & out;
            if merged != assigned_in[succ] {
                assigned_in[succ] = merged;
                pending.push(succ);
            }
        }
    }
    let mut reached = vec![false; cfg.nodes.len()];
    let mut stack = vec![entry];
    while let Some(node) = stack.pop() {
        if std::mem::replace(&mut reached[node], true) {
            continue;
        }
        stack.extend(cfg.nodes[node].succs.iter().copied());
    }
    cfg.nodes
        .iter()
        .enumerate()
        .any(|(index, node)| reached[index] && node.reads & !assigned_in[index] != 0)
}

/// The work a rebuild may use: what the first lowering left. The outer `None`
/// means that a rebuild cannot fit in it and must not start, the inner one
/// that nothing is metered.
fn rebuild_meter(
    meter: Option<&fission_core::work_budget::WorkMeter>,
    used_before: u64,
) -> Option<Option<fission_core::work_budget::WorkMeter>> {
    let Some(meter) = meter else {
        return Some(None);
    };
    let used = meter.usage().nir_build;
    let headroom = meter.limits().nir_build.saturating_sub(used);
    if meter.exhausted().is_some() || headroom < used.saturating_sub(used_before) {
        return None;
    }
    Some(Some(fission_core::work_budget::WorkMeter::new(
        fission_core::work_budget::StageWorkLimits {
            nir_build: headroom,
            normalize: u64::MAX,
            render: u64::MAX,
        },
    )))
}

/// Whether two register storages share a byte.
fn storages_overlap(a: SsaStorageKey, b: SsaStorageKey) -> bool {
    a.space_id == b.space_id
        && a.offset < b.offset.saturating_add(u64::from(b.size))
        && b.offset < a.offset.saturating_add(u64::from(a.size))
}

fn join_web_decline_note(stage: &str) -> bool {
    #[cfg(test)]
    LAST_GUARD_STAGE.with(|slot| *slot.borrow_mut() = Some(stage.to_owned()));
    if join_web_diag_enabled() {
        eprintln!("[JOINWEB] decline stage={stage}");
    }
    false
}

fn join_web_failure_note(failure: JoinWebRepairFailure, stage: &str) -> JoinWebRepairFailure {
    #[cfg(test)]
    LAST_GUARD_STAGE.with(|slot| *slot.borrow_mut() = Some(stage.to_owned()));
    if join_web_diag_enabled() {
        eprintln!("[JOINWEB] failure stage={stage} {failure:?}");
    }
    failure
}

/// `Debug` text of a statement head with every quoted name erased, so two
/// statements that differ only in names are the same statement.
fn erase_names(text: String) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_name = false;
    for c in text.chars() {
        if c == '"' {
            if !in_name {
                out.push_str("\"_\"");
            }
            in_name = !in_name;
        } else if !in_name {
            out.push(c);
        }
    }
    out
}

/// The statements of `body` that read a builder temporary no statement
/// assigns, keyed by the statement with its names erased. A temporary is
/// "assigned" when it is the target of an assignment, has an initializer,
/// or has its address taken. Registers and parameters are not temporaries:
/// the caller supplies them.
pub(super) fn unassigned_temp_reads(function: &PreHirFunction) -> BTreeMap<String, usize> {
    /// A statement head, kept as references: the text it is keyed by is only
    /// formatted for the few statements that read an unassigned temporary.
    enum Head<'s> {
        Assign(&'s PreHirLValue, &'s PreHirExpr),
        Expr(&'s PreHirExpr),
        Return(&'s PreHirExpr),
        If(&'s PreHirExpr),
        While(&'s PreHirExpr),
        For(&'s PreHirExpr),
        Switch(&'s PreHirExpr),
    }
    impl Head<'_> {
        fn text(&self) -> String {
            erase_names(match self {
                Head::Assign(lhs, rhs) => format!("{lhs:?} = {rhs:?}"),
                Head::Expr(expr) => format!("{expr:?}"),
                Head::Return(expr) => format!("return {expr:?}"),
                Head::If(cond) => format!("if {cond:?}"),
                Head::While(cond) => format!("while {cond:?}"),
                Head::For(cond) => format!("for {cond:?}"),
                Head::Switch(expr) => format!("switch {expr:?}"),
            })
        }
    }
    fn heads<'s>(
        body: &'s [PreHirStmt],
        assigned: &mut BTreeSet<String>,
        out: &mut Vec<(Head<'s>, HashSet<String>)>,
    ) {
        let read = |exprs: &[&PreHirExpr]| {
            let mut vars = HashSet::default();
            for expr in exprs {
                PreviewBuilder::collect_var_names_in_expr(expr, &mut vars);
            }
            vars
        };
        for stmt in body {
            match stmt {
                PreHirStmt::Assign { lhs, rhs, .. } => {
                    let mut vars = read(&[rhs]);
                    match lhs {
                        PreHirLValue::Var(name) => {
                            assigned.insert(name.clone());
                        }
                        PreHirLValue::Deref { ptr, .. } => vars.extend(read(&[ptr])),
                        PreHirLValue::Index { base, index, .. } => {
                            vars.extend(read(&[base, index]))
                        }
                        PreHirLValue::FieldAccess { base, .. } => vars.extend(read(&[base])),
                    }
                    out.push((Head::Assign(lhs, rhs), vars));
                }
                PreHirStmt::Expr(expr, _) => {
                    out.push((Head::Expr(expr), read(&[expr])));
                }
                PreHirStmt::Return(Some(expr), _) => {
                    out.push((Head::Return(expr), read(&[expr])));
                }
                PreHirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    out.push((Head::If(cond), read(&[cond])));
                    heads(then_body, assigned, out);
                    heads(else_body, assigned, out);
                }
                PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
                    out.push((Head::While(cond), read(&[cond])));
                    heads(body, assigned, out);
                }
                PreHirStmt::For {
                    init,
                    cond,
                    update,
                    body,
                    ..
                } => {
                    if let Some(init) = init {
                        heads(std::slice::from_ref(init), assigned, out);
                    }
                    if let Some(cond) = cond {
                        out.push((Head::For(cond), read(&[cond])));
                    }
                    if let Some(update) = update {
                        heads(std::slice::from_ref(update), assigned, out);
                    }
                    heads(body, assigned, out);
                }
                PreHirStmt::Switch {
                    expr,
                    cases,
                    default,
                    ..
                } => {
                    out.push((Head::Switch(expr), read(&[expr])));
                    for case in cases {
                        heads(&case.body, assigned, out);
                    }
                    heads(default, assigned, out);
                }
                PreHirStmt::Block(inner) => heads(inner, assigned, out),
                _ => {}
            }
        }
    }
    let mut assigned: BTreeSet<String> = function
        .locals
        .iter()
        .chain(&function.params)
        .filter(|binding| binding.initializer.is_some())
        .map(|binding| binding.name.clone())
        .collect();
    let mut statements = Vec::new();
    heads(&function.body, &mut assigned, &mut statements);
    // An address taken may be written through the pointer.
    let mut taken = HashSet::default();
    fn address_taken(body: &[PreHirStmt], taken: &mut HashSet<String>) {
        fn note(expr: &PreHirExpr, taken: &mut HashSet<String>) {
            let text = format!("{expr:?}");
            for part in text.split("AddressOfLocal(\"").skip(1) {
                if let Some(name) = part.split('"').next() {
                    taken.insert(name.to_string());
                }
            }
        }
        for stmt in body {
            match stmt {
                PreHirStmt::Assign { rhs, .. } => note(rhs, taken),
                PreHirStmt::Expr(expr, _) => note(expr, taken),
                PreHirStmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    address_taken(then_body, taken);
                    address_taken(else_body, taken);
                }
                PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                    address_taken(body, taken)
                }
                PreHirStmt::For { body, .. } => address_taken(body, taken),
                PreHirStmt::Switch { cases, default, .. } => {
                    for case in cases {
                        address_taken(&case.body, taken);
                    }
                    address_taken(default, taken);
                }
                PreHirStmt::Block(inner) => address_taken(inner, taken),
                _ => {}
            }
        }
    }
    address_taken(&function.body, &mut taken);
    let mut result = BTreeMap::new();
    for (head, vars) in statements {
        if vars.iter().any(|var| {
            fresh_temp_prefix(var).is_some() && !assigned.contains(var) && !taken.contains(var)
        }) {
            *result.entry(head.text()).or_insert(0) += 1;
        }
    }
    result
}

/// A fresh temporary's prefix, when `name` is one the builder numbered.
fn fresh_temp_prefix(name: &str) -> Option<&str> {
    ["bVar", "iVar", "uVar", "xVar"].into_iter().find(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Whether the pairs `(first, second)` are one bijection on fresh temporaries
/// and the identity on every other name.
fn join_web_names_correspond<'n>(pairs: impl IntoIterator<Item = (&'n str, &'n str)>) -> bool {
    let mut forward = BTreeMap::<&str, &str>::new();
    let mut backward = BTreeMap::<&str, &str>::new();
    for (first, second) in pairs {
        match (fresh_temp_prefix(first), fresh_temp_prefix(second)) {
            (Some(a), Some(b)) => {
                if a != b
                    || *forward.entry(first).or_insert(second) != second
                    || *backward.entry(second).or_insert(first) != first
                {
                    return false;
                }
            }
            (None, None) => {
                if first != second {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

/// A register operand of a web's last write that lowered to a plain name.
#[derive(Debug, Clone)]
pub(super) struct JoinWebLeafRead {
    key: JoinReadKey,
    pub(super) value: SsaValueId,
    name: String,
}

#[cfg(test)]
impl JoinWebLeafRead {
    pub(super) fn for_test(value: SsaValueId) -> Self {
        Self {
            key: (0, 0, 0, 0, 0),
            value,
            name: String::new(),
        }
    }
}

// Test-only diagnostics: pin the exact guard that rejected a rebuild, rather
// than just its final failure enum (several guards share Validation).
#[cfg(test)]
thread_local! {
    pub(super) static LAST_GUARD_STAGE: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

// Test seam: edits the rebuilt function before the post-build gate (V7)
// sees it, so a test can prove the gate is wired into `build_hir`.
#[cfg(test)]
thread_local! {
    pub(super) static REBUILD_TAMPER: std::cell::RefCell<Option<Box<dyn Fn(&mut PreHirFunction)>>> =
        const { std::cell::RefCell::new(None) };
}

// Test seam: edits the builder at the start of the rebuild's emission plan,
// where a prelude product (a conditional-copy snapshot) can be planted.
#[cfg(test)]
thread_local! {
    pub(super) static PRE_PREPARE_HOOK: std::cell::RefCell<Option<Box<dyn Fn(&mut PreviewBuilder<'_>)>>> =
        const { std::cell::RefCell::new(None) };
}

// Test seam: runs right after the first lowering, so a test can leave counts
// in the per-thread channels the way a real first lowering does.
#[cfg(test)]
thread_local! {
    pub(super) static FIRST_PASS_HOOK: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
    pub(super) static PRELUDE_RUNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The builder as it stood after the first lowering's prelude (heritage,
/// call-result priming and the SSA emission plan), and the register origins
/// recorded up to there. A rebuild resumes from it instead of repeating the
/// prelude. The prelude is a function of the p-code and the options, but it
/// ran without the seed, so each product the rebuild reuses must not depend on
/// the names the webs get or the hardware names their leaves claimed:
///
/// - heritage and scalar SSA: built from the p-code alone;
/// - call-result priming: names call results, never a web's register (a web
///   register is a phi register the plan does not own, and prime only binds
///   call outputs);
/// - the SSA emission bindings: only storages the plan owns, which a web's
///   storage is not (`prepare#5` declines a web value that has a binding);
/// - `terminator_cache`, `lowered_block_stmts_cache` and the caches that
///   depend on materialization: cleared by `prepare_join_web_emission`;
/// - the conditional-copy plan (`conditional_edges`) and the materializations
///   `prepare_ssa_conditional_copies` made while lowering those blocks: these
///   do depend on the names of web storage, so `prepare_join_web_emission`
///   declines the rebuild when such a block touches a web's storage or its
///   snapshot condition names a variable of one (`prepare#6`).
pub(super) struct JoinWebCheckpoint<'a> {
    pub(super) builder: PreviewBuilder<'a>,
}

impl<'a> PreviewBuilder<'a> {
    /// Run `f` with statements placed at `site` instead of at the outermost
    /// lowering site: a synthesizer that lowers values at their own sites and
    /// emits the statement elsewhere (merge bindings at the head of the merge
    /// block) calls this around its body.
    pub(super) fn with_join_web_pin<T>(
        &mut self,
        site: LoweringSite,
        f: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let prev = self.join_web.pin.replace(site);
        let result = f(self);
        self.join_web.pin = prev;
        result
    }

    /// Take what an isolated structuring fork recorded about the web reads of
    /// the statements it lowered, when its body is adopted. The fork started
    /// as a clone, so its records are a superset of this builder's.
    pub(in crate::midend) fn absorb_join_web_fork(&mut self, fork: &PreviewBuilder<'_>) {
        let (own, theirs) = (&mut self.join_web, &fork.join_web);
        for (key, read) in &theirs.reads {
            own.reads.entry(*key).or_insert_with(|| read.clone());
        }
        if theirs.leaf_reads.len() >= own.leaf_reads.len() {
            own.leaf_reads = theirs.leaf_reads.clone();
        }
        if theirs.placements.len() >= own.placements.len() {
            own.placements = theirs.placements.clone();
        }
        if theirs.leaks.len() >= own.leaks.len() {
            own.leaks = theirs.leaks.clone();
        }
        own.terminator_web_reads
            .extend(theirs.terminator_web_reads.iter().copied());
        own.conditional_checked
            .extend(theirs.conditional_checked.iter().copied());
        own.web_reads = own.web_reads.max(theirs.web_reads);
        self.absorb_named_reads(&fork.join_web.named_reads);
    }

    pub(in crate::midend) fn disable_join_web_repair(&mut self) {
        self.join_web.repair_disabled = true;
        self.join_web.follows_reads = false;
    }

    /// Whether the function has a phi of a register the SSA emission plan does
    /// not own: the precondition of every join web. Cheap, and false for most
    /// functions, so only a function that can have a web keeps a checkpoint.
    pub(super) fn join_web_may_apply(&self) -> bool {
        self.scalar_ssa.phis.values().flatten().any(|phi| {
            is_register_space_id(phi.storage.space_id)
                && !self.ssa_emission.bindings.contains_key(&phi.output)
        })
    }

    /// The join webs `first` found, for a rebuild that replaces it.
    fn carry_join_web_counts(&mut self, first: &Self) {
        let carried = &first.telemetry.materialization;
        let join = &mut self.telemetry.materialization;
        join.join_web_inconsistent_count = carried.join_web_inconsistent_count;
        join.join_web_inconsistent_function_count = carried.join_web_inconsistent_function_count;
        join.join_web_declined_cfg_mismatch_count = carried.join_web_declined_cfg_mismatch_count;
        join.join_web_declined_entry_value_count = carried.join_web_declined_entry_value_count;
        join.join_web_declined_partial_width_count = carried.join_web_declined_partial_width_count;
        join.join_web_declined_guarded_write_count = carried.join_web_declined_guarded_write_count;
        join.join_web_declined_loop_head_count = carried.join_web_declined_loop_head_count;
        join.join_web_declined_excluded_register_count =
            carried.join_web_declined_excluded_register_count;
        join.join_web_declined_edge_copy_count = carried.join_web_declined_edge_copy_count;
        join.join_web_repaired_count = carried.join_web_repaired_count;
        join.join_web_declined_validation_count = carried.join_web_declined_validation_count;
        join.join_web_offsite_change_count = carried.join_web_offsite_change_count;
        join.join_web_declined_reevaluation_count = carried.join_web_declined_reevaluation_count;
        join.join_web_declined_budget_count = carried.join_web_declined_budget_count;
        join.join_web_repaired_function_count = carried.join_web_repaired_function_count;
    }

    /// Build the function body, and rebuild it once more where a register read
    /// came out under a name without its value (`stale_reads.rs`), and to give
    /// supervisor calls their arguments (`supervisor_calls.rs`).
    pub(in crate::midend) fn build_hir(
        &mut self,
        name: &str,
        address: u64,
    ) -> Result<PreHirFunction, MlilPreviewError> {
        let meter = fission_core::work_budget::current_work_meter();
        let used_before = meter.as_ref().map_or(0, |meter| meter.usage().nir_build);
        let wave_before = fission_midend_core::wave_stats::snapshot_normalize_wave_stats();
        self.join_web.gives_call_arguments =
            !self.join_web.repair_disabled && self.enters_the_kernel();
        let mut resume = None;
        let first = self.build_hir_with_join_webs(name, address, &mut resume)?;
        let Some(resume) = resume else {
            return Ok(first);
        };
        let scratch = || rebuild_meter(meter.as_ref(), used_before);
        let kernel_resume = (self.join_web.gives_call_arguments).then(|| resume.copy());
        let mut hir = first;
        if self.join_web.follows_reads
            && !self.join_web.named_reads.is_empty()
            && let Some(scratch) = scratch()
        {
            hir = self.replaced_by_rebuild(hir, scratch, &wave_before, |first| {
                first.rebuild_with_stale_read_repairs(address, Some(resume))
            });
        }
        if let Some(resume) = kernel_resume
            && let Some(scratch) = scratch()
        {
            hir = self.replaced_by_rebuild(hir, scratch, &wave_before, |first| {
                first.rebuild_with_supervisor_call_arguments(address, &resume)
            });
        }
        Ok(hir)
    }

    /// Take the place of this builder and of `first`, its lowering, with what
    /// `rebuild` returns, if it returns anything within the work of `scratch`.
    /// `wave_before` is the structuring wave count the function began with.
    fn replaced_by_rebuild(
        &mut self,
        first: PreHirFunction,
        scratch: Option<fission_core::work_budget::WorkMeter>,
        wave_before: &NirBuildStats,
        rebuild: impl FnOnce(&Self) -> Option<(Self, PreHirFunction)>,
    ) -> PreHirFunction {
        use fission_midend_core::wave_stats;
        // The structuring wave counters are a per-thread channel: they are the
        // first lowering's again if the rebuild is discarded.
        let wave = wave_stats::snapshot_normalize_wave_stats();
        wave_stats::set_normalize_wave_stats(wave_before.clone());
        let rebuild = || rebuild(self);
        let rebuilt = match &scratch {
            Some(scratch) => fission_core::work_budget::with_work_scope(scratch.clone(), rebuild)
                .filter(|_| scratch.exhausted().is_none()),
            None => rebuild(),
        };
        match rebuilt {
            Some((mut fresh, second)) => {
                fresh.carry_join_web_counts(self);
                *self = fresh;
                second
            }
            None => {
                wave_stats::set_normalize_wave_stats(wave);
                first
            }
        }
    }

    /// Build the function body, then rebuild it once when a join web was found
    /// whose last writes were emitted under another name than its readers. The
    /// rebuild names each web with one fresh name and is kept only if every
    /// other name is unchanged (see `validate_join_web_repair`).
    ///
    /// The rebuild is optional work: it runs under a scratch work meter sized
    /// to the budget the first lowering left, and a skipped, failed or
    /// over-budget rebuild leaves the function's budget exactly as the first
    /// lowering did.
    fn build_hir_with_join_webs(
        &mut self,
        name: &str,
        address: u64,
        prelude: &mut Option<super::stale_reads::PreludeResume<'a>>,
    ) -> Result<PreHirFunction, MlilPreviewError> {
        if self.join_web.repair_disabled {
            return self.build_hir_pass(name, address);
        }
        let meter = fission_core::work_budget::current_work_meter();
        let used_before = meter.as_ref().map_or(0, |meter| meter.usage().nir_build);
        let wave_before = fission_midend_core::wave_stats::snapshot_normalize_wave_stats();
        let mut checkpoint = None;
        let first = self.build_hir_pass_with_checkpoint(name, address, &mut checkpoint, prelude);
        #[cfg(test)]
        FIRST_PASS_HOOK.with(|hook| {
            if let Some(hook) = hook.borrow().as_ref() {
                hook();
            }
        });
        // The structuring wave counters are a per-thread channel: the
        // rebuild starts from what the first lowering started from, and a
        // discarded rebuild gives the first lowering's back, so one function
        // is counted once.
        let first_wave = fission_midend_core::wave_stats::snapshot_normalize_wave_stats();
        let Some(seed) = (if first.is_ok() {
            self.join_web.repair.take()
        } else {
            None
        }) else {
            // No web to rename. The function may still have a join that some
            // edge never assigns (`split_joins.rs`).
            let rebuilt = match (
                &first,
                checkpoint,
                rebuild_meter(meter.as_ref(), used_before),
            ) {
                (Ok(first), Some(checkpoint), Some(scratch)) => {
                    fission_midend_core::wave_stats::set_normalize_wave_stats(wave_before);
                    let rebuild =
                        || self.rebuild_with_split_join_copies(address, first, checkpoint);
                    match &scratch {
                        Some(scratch) => {
                            fission_core::work_budget::with_work_scope(scratch.clone(), rebuild)
                                .filter(|_| scratch.exhausted().is_none())
                        }
                        None => rebuild(),
                    }
                }
                _ => None,
            };
            let Some((fresh, second)) = rebuilt else {
                fission_midend_core::wave_stats::set_normalize_wave_stats(first_wave);
                return first;
            };
            *self = fresh;
            return Ok(second);
        };
        let webs = seed.webs.len();
        let Some(scratch) = rebuild_meter(meter.as_ref(), used_before) else {
            self.telemetry
                .materialization
                .join_web_declined_budget_count += webs;
            if join_web_diag_enabled() {
                eprintln!("[JOINWEB] join-web-skipped fn=0x{address:x} budget");
            }
            return first;
        };
        let seed = std::rc::Rc::new(seed);
        let gives_call_arguments = self.join_web.gives_call_arguments;
        let mut rebuild = || {
            fission_midend_core::wave_stats::set_normalize_wave_stats(wave_before.clone());
            let (mut fresh, resumed) = match checkpoint.take() {
                Some(checkpoint) => {
                    let mut fresh = checkpoint.builder;
                    fresh.join_web.aborted = Default::default();
                    fresh.join_web.rejected_placement = Default::default();
                    fresh.join_web.seed = Some(seed.clone());
                    (fresh, true)
                }
                None => {
                    let mut fresh = PreviewBuilder::new_with_binary(
                        self.pcode,
                        self.options,
                        self.binary,
                        self.type_context,
                    );
                    fresh.join_web.seed = Some(seed.clone());
                    fresh.join_web.gives_call_arguments = gives_call_arguments;
                    (fresh, false)
                }
            };
            #[allow(unused_mut)]
            let mut second = if resumed {
                fresh.build_hir_after_prelude(name, address)
            } else {
                fresh.build_hir_pass(name, address)
            };
            #[cfg(test)]
            if let Ok(hir) = &mut second {
                REBUILD_TAMPER.with(|tamper| {
                    if let Some(tamper) = tamper.borrow().as_ref() {
                        tamper(hir);
                    }
                });
            }
            let verdict = if let Some(reason) = fresh.join_web.aborted.get() {
                Err(reason)
            } else {
                match (&second, &first) {
                    (Ok(second_hir), Ok(first_hir)) => {
                        fresh.validate_join_web_repair(&seed).and_then(|()| {
                        // V7: the rebuilt function reads no builder temporary
                        // that no statement assigns, beyond what the first
                        // lowering did. Independent of how a name was
                        // produced: a call-argument plan, a cached expression
                        // or a later pass would all show here.
                        let before = unassigned_temp_reads(first_hir);
                        let after = unassigned_temp_reads(second_hir);
                        if after
                            .iter()
                            .any(|(text, count)| before.get(text).is_none_or(|old| old < count))
                        {
                            if join_web_diag_enabled() {
                                eprintln!(
                                    "[JOINWEB] unassigned temporary read: {after:?} vs {before:?}"
                                );
                            }
                            Err(join_web_failure_note(
                                JoinWebRepairFailure::Validation,
                                "validate#12",
                            ))
                        } else {
                            // V9: no path of the rebuilt function reads a
                            // web's name before assigning it. V7 only sees a
                            // name nothing assigns; a write that was moved or
                            // dropped leaves a name assigned somewhere but
                            // not on the path that reads it.
                            let names: Vec<String> = fresh
                                .join_web
                                .applied
                                .iter()
                                .map(|web| web.name.clone())
                                .collect();
                            if reads_before_assignment(second_hir, &names) {
                                if join_web_diag_enabled() {
                                    eprintln!("[JOINWEB] a web name is read before it is assigned");
                                }
                                Err(join_web_failure_note(
                                    JoinWebRepairFailure::Validation,
                                    "validate#15",
                                ))
                            } else {
                                Ok(())
                            }
                        }
                    })
                    }
                    _ => Err(JoinWebRepairFailure::Validation),
                }
            };
            (fresh, second, verdict)
        };
        let (fresh, second, verdict) = match &scratch {
            Some(scratch) => fission_core::work_budget::with_work_scope(scratch.clone(), rebuild),
            None => rebuild(),
        };
        // A rebuild that ran past its scratch budget is discarded for that
        // reason, whatever the checks said: the work after the last
        // checkpoint (the validation's own lowering included) is charged to
        // the same meter, so a pass verdict from an exhausted rebuild is not
        // trusted.
        let verdict = match &scratch {
            Some(scratch) if scratch.exhausted().is_some() => Err(JoinWebRepairFailure::Budget),
            _ => verdict,
        };
        match (verdict, second) {
            (Ok(()), Ok(hir)) => {
                let mut fresh = fresh;
                fresh.carry_join_web_counts(self);
                let join = &mut fresh.telemetry.materialization;
                join.join_web_repaired_count += webs;
                join.join_web_repaired_function_count += 1;
                if join_web_diag_enabled() {
                    eprintln!("[JOINWEB] join-web-repair fn=0x{address:x} webs={webs}");
                }
                *self = fresh;
                Ok(hir)
            }
            (verdict, _) => {
                fission_midend_core::wave_stats::set_normalize_wave_stats(first_wave);
                let join = &mut self.telemetry.materialization;
                let reason = verdict.err().unwrap_or(JoinWebRepairFailure::Validation);
                match reason {
                    JoinWebRepairFailure::Validation => {
                        join.join_web_declined_validation_count += webs
                    }
                    JoinWebRepairFailure::OffSite => join.join_web_offsite_change_count += webs,
                    JoinWebRepairFailure::Reevaluation => {
                        join.join_web_declined_reevaluation_count += webs
                    }
                    JoinWebRepairFailure::Budget => join.join_web_declined_budget_count += webs,
                }
                if join_web_diag_enabled() {
                    eprintln!(
                        "[JOINWEB] join-web-discarded fn=0x{address:x} webs={webs} reason={reason:?}"
                    );
                }
                first
            }
        }
    }
}
