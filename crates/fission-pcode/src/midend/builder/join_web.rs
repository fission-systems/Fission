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
//! component. The rebuild is kept only if the validation holds (V1-V6 in
//! `validate_join_web_repair` and `prepare_join_web_emission`); otherwise the
//! function keeps its first lowering, byte for byte.
use super::ssa_emission::ssa_piece_type;
use super::*;
use fission_midend_core::ir::SsaStorageKey;
use std::collections::{BTreeMap, BTreeSet};

/// `(block, op, space, offset, size)` of the read that took the fallback.
type JoinReadKey = (usize, usize, u64, u64, u32);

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
    values: BTreeSet<SsaValueId>,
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
    pub(super) seed: Option<JoinWebSeed>,
    /// Rebuild only: the webs named by `prepare_join_web_emission`.
    pub(super) applied: Vec<AppliedWeb>,
    /// Rebuild only: `(definition site, use site)` of every definition that
    /// reads a web name and was re-evaluated at a later use.
    pub(super) reevaluations: Vec<(LoweringSite, LoweringSite)>,
    /// Rebuild only: every lowered read of a web value that did not come out
    /// as the web's name (V6). Recorded at the one entry point every read
    /// goes through, so it does not depend on which fallback produced it.
    pub(super) leaks: Vec<(JoinReadKey, String)>,
}

impl JoinWebState {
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
    fn join_web_class(
        &self,
        root: SsaValueId,
        phi_by_output: &BTreeMap<SsaValueId, &NirPhiNode>,
    ) -> (BTreeSet<SsaValueId>, BTreeSet<SsaValueId>, bool) {
        let mut consumers: BTreeMap<SsaValueId, Vec<SsaValueId>> = BTreeMap::new();
        for (&output, phi) in phi_by_output {
            for operand in &phi.operands {
                consumers.entry(operand.value).or_default().push(output);
            }
        }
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
        phi_by_output: &BTreeMap<SsaValueId, &NirPhiNode>,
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
            let coalesced = phi_by_output.get(&phi).is_none_or(|node| {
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
        let ssa = self.scalar_ssa.clone();
        let phi_by_output: BTreeMap<SsaValueId, &NirPhiNode> = ssa
            .phis
            .values()
            .flatten()
            .map(|phi| (phi.output, phi))
            .collect();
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
            let (phis, leaves, has_entry_leaf) = self.join_web_class(read.value, &phi_by_output);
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
                &phi_by_output,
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
    /// names either: it may be a web value spelled as the register. The check
    /// looks at what `lower_varnode` returned, whichever of the fallbacks
    /// produced it, so it does not depend on the four sites that record
    /// reads.
    pub(super) fn note_join_web_read_result(
        &mut self,
        vn: &Varnode,
        result: &Result<PreHirExpr, MlilPreviewError>,
    ) {
        let (Ok(expr), Some(site)) = (result, self.current_lowering_site) else {
            return;
        };
        if vn.is_constant || !is_register_space_id(vn.space_id) {
            return;
        }
        let storage = SsaStorageKey {
            space_id: vn.space_id,
            offset: vn.offset,
            size: vn.size,
        };
        let value = self.scalar_ssa_value_at_use(vn, site);
        let web = self.join_web.applied.iter().find(|web| match value {
            Some(value) => web.values.contains(&value),
            None => web.storage == storage,
        });
        let Some(web) = web else {
            return;
        };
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
            let key = (
                self.pcode_block_idx(site.block_idx),
                site.op_idx,
                vn.space_id,
                vn.offset,
                vn.size,
            );
            self.join_web.leaks.push((key, format!("{expr:?}")));
        }
    }

    /// Record a definition re-evaluated at the current site whose expression
    /// reads a web name (rebuild only).
    pub(super) fn note_def_reevaluation(&mut self, def_site: LoweringSite, expr: &PreHirExpr) {
        if self.join_web.applied.is_empty() {
            return;
        }
        let Some(use_site) = self.current_lowering_site else {
            return;
        };
        let mut vars = HashSet::default();
        Self::collect_var_names_in_expr(expr, &mut vars);
        if self
            .join_web
            .applied
            .iter()
            .any(|web| vars.contains(&web.name))
        {
            self.join_web.reevaluations.push((def_site, use_site));
        }
    }

    /// Rebuild only: name every seeded web with one fresh name through the
    /// scalar-SSA emission plan. Declines (returns false) on anything the
    /// first lowering did not see: the rebuild is then discarded.
    pub(super) fn prepare_join_web_emission(&mut self) -> bool {
        let Some(seed) = self.join_web.seed.clone() else {
            return true;
        };
        let ssa = self.scalar_ssa.clone();
        let phi_by_output: BTreeMap<SsaValueId, &NirPhiNode> = ssa
            .phis
            .values()
            .flatten()
            .map(|phi| (phi.output, phi))
            .collect();
        let mut trial = self.clone();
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
            // The web is the union of its readers' classes, so close over
            // every phi the seed names, not only the first.
            let mut class_phis = BTreeSet::new();
            let mut class_leaves = BTreeSet::new();
            let mut entry = false;
            for &phi in &phis {
                let (more_phis, more_leaves, more_entry) =
                    trial.join_web_class(phi, &phi_by_output);
                class_phis.extend(more_phis);
                class_leaves.extend(more_leaves);
                entry |= more_entry;
            }
            let _ = root;
            if entry
                || class_phis != phis
                || class_leaves != leaves
                || trial
                    .join_web_decline_reason(
                        storage,
                        &class_phis,
                        &class_leaves,
                        entry,
                        &web.readers,
                        &phi_by_output,
                    )
                    .is_some()
            {
                return join_web_decline_note("prepare#4");
            }
            let values: BTreeSet<SsaValueId> = class_phis.union(&class_leaves).copied().collect();
            if values.iter().any(|value| {
                trial.ssa_emission.bindings.contains_key(value) || !seen.insert(*value)
            }) {
                return join_web_decline_note("prepare#5");
            }
            let preserves_load = web.leaf_sites.iter().any(|site| {
                self.pcode.blocks[site.block as usize].ops[site.op as usize].opcode
                    == PcodeOpcode::Load
            });
            let ty = ssa_piece_type(storage.size);
            let name = trial.next_unused_temp_binding_name(&ty);
            trial.temps.insert(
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
            record_register_origin(&name, storage.offset, storage.size);
            for value in &values {
                trial.ssa_emission.bindings.insert(*value, name.clone());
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
        trial.terminator_cache.clear();
        trial.lowered_block_stmts_cache.clear();
        trial.invalidate_materialization_dependent_caches();
        // V1: no read of a web name is reached without a write on some path.
        let names: BTreeSet<String> = applied.iter().map(|web| web.name.clone()).collect();
        let mut probe = trial.clone();
        let pcode = self.pcode;
        let initialized = with_discarded_register_origins(|| {
            let mut bodies = Vec::new();
            let mut terminators = Vec::new();
            for block in &pcode.blocks {
                bodies.push(probe.lower_block_stmts(block)?);
                terminators.push(probe.lower_block_terminator(block.index as usize)?);
            }
            Ok::<_, MlilPreviewError>(probe.ssa_names_are_initialized(
                &names,
                &bodies,
                &terminators,
            ))
        });
        if !matches!(initialized, Ok(true)) {
            return join_web_decline_note("prepare#6");
        }
        trial.join_web.applied = applied;
        *self = trial;
        true
    }

    /// Whether some write of a web lies on a path from `def` to `usage`
    /// (conservatively: any loop makes every block reach itself).
    fn join_web_leaf_between(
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
            leaf_op > def.op_idx || reach(def_block, def_block)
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

    /// Rebuild only: V2-V5 against the first lowering's `seed`.
    pub(super) fn validate_join_web_repair(
        &self,
        seed: &JoinWebSeed,
    ) -> Result<(), JoinWebRepairFailure> {
        use JoinWebRepairFailure::*;
        let applied = &self.join_web.applied;
        if applied.len() != seed.webs.len() {
            return Err(join_web_failure_note(Validation, "validate#1"));
        }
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
                if self.join_web_leaf_name_at(key) != Some(&web.name) {
                    return Err(join_web_failure_note(Validation, "validate#3"));
                }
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
        // V6: no read of a web value was lowered under another name.
        if !self.join_web.leaks.is_empty() {
            if join_web_diag_enabled() {
                eprintln!("[JOINWEB] leaked reads {:?}", self.join_web.leaks);
            }
            return Err(join_web_failure_note(Validation, "validate#11"));
        }
        // V4: every other name equals the first lowering's, up to renaming of
        // fresh temporaries.
        let after: BTreeMap<JoinReadKey, &String> = self
            .materialized_output_names
            .iter()
            .map(|((block, op, key), name)| {
                ((*block, *op, key.space_id, key.offset, key.size), name)
            })
            .collect();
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
        // V5: a definition reading a web name is not re-evaluated across a
        // later write of the web.
        for (def, usage) in &self.join_web.reevaluations {
            for web in applied {
                if web
                    .leaves
                    .iter()
                    .any(|leaf| self.join_web_leaf_between(*def, *usage, *leaf))
                {
                    return Err(join_web_failure_note(Reevaluation, "validate#10"));
                }
            }
        }
        Ok(())
    }

    fn join_web_leaf_name_at(&self, key: JoinReadKey) -> Option<&String> {
        self.materialized_output_names
            .iter()
            .find_map(|((block, op, vn), name)| {
                ((*block, *op, vn.space_id, vn.offset, vn.size) == key).then_some(name)
            })
    }
}

fn join_web_decline_note(stage: &str) -> bool {
    if join_web_diag_enabled() {
        eprintln!("[JOINWEB] decline stage={stage}");
    }
    false
}

fn join_web_failure_note(failure: JoinWebRepairFailure, stage: &str) -> JoinWebRepairFailure {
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
    fn heads<'s>(
        body: &'s [PreHirStmt],
        assigned: &mut BTreeSet<String>,
        out: &mut Vec<(String, HashSet<String>)>,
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
                    out.push((erase_names(format!("{lhs:?} = {rhs:?}")), vars));
                }
                PreHirStmt::Expr(expr, _) => {
                    out.push((erase_names(format!("{expr:?}")), read(&[expr])));
                }
                PreHirStmt::Return(Some(expr), _) => {
                    out.push((erase_names(format!("return {expr:?}")), read(&[expr])));
                }
                PreHirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    out.push((erase_names(format!("if {cond:?}")), read(&[cond])));
                    heads(then_body, assigned, out);
                    heads(else_body, assigned, out);
                }
                PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
                    out.push((erase_names(format!("while {cond:?}")), read(&[cond])));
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
                        out.push((erase_names(format!("for {cond:?}")), read(&[cond])));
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
                    out.push((erase_names(format!("switch {expr:?}")), read(&[expr])));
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
    for (text, vars) in statements {
        if vars.iter().any(|var| {
            fresh_temp_prefix(var).is_some() && !assigned.contains(var) && !taken.contains(var)
        }) {
            *result.entry(text).or_insert(0) += 1;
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

impl<'a> PreviewBuilder<'a> {
    /// Build the function body, then rebuild it once when a join web was found
    /// whose last writes were emitted under another name than its readers. The
    /// rebuild names each web with one fresh name and is kept only if every
    /// other name is unchanged (see `validate_join_web_repair`).
    pub(in crate::midend) fn build_hir(
        &mut self,
        name: &str,
        address: u64,
    ) -> Result<PreHirFunction, MlilPreviewError> {
        let parent = take_register_origins();
        let first = self.build_hir_pass(name, address);
        let first_origins = take_register_origins();
        let restore = |parent: &HashMap<String, (u64, u32)>, extra: HashMap<String, (u64, u32)>| {
            for (name, origin) in parent.iter() {
                record_register_origin(name, origin.0, origin.1);
            }
            for (name, origin) in extra {
                record_register_origin(&name, origin.0, origin.1);
            }
        };
        let Some(seed) = (if first.is_ok() {
            self.join_web.repair.take()
        } else {
            None
        }) else {
            restore(&parent, first_origins);
            return first;
        };
        let mut fresh = PreviewBuilder::new_with_binary(
            self.pcode,
            self.options,
            self.binary,
            self.type_context,
        );
        fresh.join_web.seed = Some(seed.clone());
        let second = fresh.build_hir_pass(name, address);
        let second_origins = take_register_origins();
        let webs = seed.webs.len();
        let verdict = match (&second, &first) {
            (Ok(second_hir), Ok(first_hir)) => fresh.validate_join_web_repair(&seed).and_then(|()| {
                // V7: the rebuilt function reads no builder temporary that
                // no statement assigns, beyond what the first lowering did.
                // Independent of how a name was produced: a call-argument
                // plan, a cached expression or a later pass would all show
                // here.
                let before = unassigned_temp_reads(first_hir);
                let after = unassigned_temp_reads(second_hir);
                if after
                    .iter()
                    .any(|(text, count)| before.get(text).is_none_or(|old| old < count))
                {
                    if join_web_diag_enabled() {
                        eprintln!("[JOINWEB] unassigned temporary read in rebuild: {after:?} vs {before:?}");
                    }
                    Err(join_web_failure_note(JoinWebRepairFailure::Validation, "validate#12"))
                } else {
                    Ok(())
                }
            }),
            _ => Err(JoinWebRepairFailure::Validation),
        };
        match (verdict, second) {
            (Ok(()), Ok(hir)) => {
                restore(&parent, second_origins);
                let carried = self.telemetry.materialization.clone();
                let join = &mut fresh.telemetry.materialization;
                join.join_web_inconsistent_count = carried.join_web_inconsistent_count;
                join.join_web_inconsistent_function_count =
                    carried.join_web_inconsistent_function_count;
                join.join_web_declined_cfg_mismatch_count =
                    carried.join_web_declined_cfg_mismatch_count;
                join.join_web_declined_entry_value_count =
                    carried.join_web_declined_entry_value_count;
                join.join_web_declined_partial_width_count =
                    carried.join_web_declined_partial_width_count;
                join.join_web_declined_guarded_write_count =
                    carried.join_web_declined_guarded_write_count;
                join.join_web_declined_loop_head_count = carried.join_web_declined_loop_head_count;
                join.join_web_declined_excluded_register_count =
                    carried.join_web_declined_excluded_register_count;
                join.join_web_declined_edge_copy_count = carried.join_web_declined_edge_copy_count;
                join.join_web_repaired_count += webs;
                join.join_web_repaired_function_count += 1;
                if join_web_diag_enabled() {
                    eprintln!("[JOINWEB] join-web-repair fn=0x{address:x} webs={webs}");
                }
                *self = fresh;
                Ok(hir)
            }
            (verdict, _) => {
                restore(&parent, first_origins);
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
