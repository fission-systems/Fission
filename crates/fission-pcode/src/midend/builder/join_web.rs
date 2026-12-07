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
//! This module only observes (stage 0) and, when asked, names one web with one
//! fresh name through the existing scalar-SSA emission plan (stage 1). It
//! never emits a statement.
use super::*;
use fission_midend_core::ir::SsaStorageKey;
use std::collections::{BTreeMap, BTreeSet};

/// `(block, op, space, offset, size)` of the read that took the fallback.
type JoinReadKey = (usize, usize, u64, u64, u32);

#[derive(Debug, Clone)]
struct JoinWebRead {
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

#[derive(Debug, Clone, Default)]
pub(super) struct JoinWebState {
    /// Write-only during lowering. Only reads whose SSA value is a phi of
    /// storage the emission plan does not own are kept, so a trial fork of
    /// the builder stays cheap to clone.
    reads: BTreeMap<JoinReadKey, JoinWebRead>,
    /// Webs found after lowering (all of them, repaired or declined).
    pub(super) webs: Vec<JoinWeb>,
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

    /// The phi-forced class of `root`: the phis reached through phi operands
    /// and the last writes that feed them.
    fn join_web_class(
        &self,
        root: SsaValueId,
        phi_by_output: &BTreeMap<SsaValueId, &NirPhiNode>,
    ) -> (BTreeSet<SsaValueId>, BTreeSet<SsaValueId>, bool) {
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
                }
                SsaValueDefinition::Operation(_) => {
                    leaves.insert(value);
                }
                SsaValueDefinition::Input => has_entry_leaf = true,
            }
        }
        (phis, leaves, has_entry_leaf)
    }

    fn join_web_leaf_site(&self, leaf: SsaValueId) -> Option<SsaOpSite> {
        match self.scalar_ssa.value(leaf)?.definition {
            SsaValueDefinition::Operation(site) => Some(site),
            _ => None,
        }
    }

    /// The name a leaf was emitted under, if it was emitted at all.
    fn join_web_leaf_emitted_name(&self, leaf: SsaValueId) -> Option<&String> {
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

    fn join_web_decline_reason(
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

    /// Stage 0: after lowering, find the webs whose readers took the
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
                class
                    .readers
                    .iter()
                    .any(|(_, name)| emitted != Some(name))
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
        self.join_web.webs = webs;
    }
}
