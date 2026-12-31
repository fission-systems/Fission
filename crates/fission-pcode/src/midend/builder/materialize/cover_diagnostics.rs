//! Read-only cross-check and instruction provenance for name-merge decisions
//! (`materialized_vns` / `explicit_merge_bindings`) and the already-computed
//! SSA `HighVariable` cover data (`crate::midend::ir::ssa`).
//!
//! This module changes no materialize output. It exists to measure, on real
//! corpus functions, how often the existing reachability-proof-based name
//! merge system (`materialize/mod.rs`, `cross_block.rs`) assigns the same
//! rendered name to two SSA values that the separately built
//! Cover analysis proves have interfering live ranges -- Ghidra's
//! `HighIntersectTest` failure mode. See
//! `docs/proposals/2026-07-26-heritage-memory-promotion-and-cover-coalescing.md`
//! for the Cover data's own provenance.
//! The same binding-to-high-variable lookup also projects definition/use
//! instruction addresses into recovered-variable metadata without changing IR.
use super::*;
use fission_midend_core::ir::{SsaHighVariableId, SsaOpSite, SsaStorageKey, SsaValueId};

/// One case where two different (interfering) `SsaHighVariable`s ended up
/// sharing the same rendered PreHIR binding name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CoverViolation {
    pub(crate) name: String,
    pub(crate) high_a: SsaHighVariableId,
    pub(crate) high_b: SsaHighVariableId,
}

/// `(op.address, op.seq_num) -> LoweringSite` over every op in every block of
/// `pcode`. `MaterializedVarnodeKey` identifies a definition this way (not by
/// `(block_idx, op_idx)`), so this is required to correlate it back to the
/// SSA side, which is dense-block/op indexed.
fn build_addr_seq_index_with_duplicates(
    pcode: &PcodeFunction,
) -> (HashMap<(u64, u32), LoweringSite>, HashSet<(u64, u32)>) {
    let mut index = HashMap::default();
    let mut duplicates = HashSet::default();
    for (block_idx, block) in pcode.blocks.iter().enumerate() {
        for (op_idx, op) in block.ops.iter().enumerate() {
            let site = LoweringSite { block_idx, op_idx };
            if index.insert((op.address, op.seq_num), site).is_some() {
                duplicates.insert((op.address, op.seq_num));
            }
        }
    }
    (index, duplicates)
}

fn build_addr_seq_index(pcode: &PcodeFunction) -> HashMap<(u64, u32), LoweringSite> {
    build_addr_seq_index_with_duplicates(pcode).0
}

/// Resolve the `SsaHighVariableId` for the value an op defines at `site`,
/// matching on `key`'s storage identity. Conservative: only resolves whole-
/// varnode (non-partial, `byte_offset == 0`) pieces -- a sub-register/piece
/// definition is skipped rather than guessed at, since a wrong guess here
/// would misreport a "measured" violation count.
fn high_variable_at_output(
    scalar_ssa: &NirScalarSsa,
    site: LoweringSite,
    key: &VarnodeKey,
) -> Option<SsaHighVariableId> {
    high_variable_of(scalar_ssa, whole_value_at_output(scalar_ssa, site, key)?)
}

fn high_variable_of(scalar_ssa: &NirScalarSsa, value: SsaValueId) -> Option<SsaHighVariableId> {
    scalar_ssa
        .value_high_variables
        .get(value.0 as usize)
        .copied()
}

/// The value an op defines at `site` when it is the whole of `key`'s storage.
pub(super) fn whole_value_at_output(
    scalar_ssa: &NirScalarSsa,
    site: LoweringSite,
    key: &VarnodeKey,
) -> Option<SsaValueId> {
    let op_site = SsaOpSite {
        block: u32::try_from(site.block_idx).ok()?,
        op: u32::try_from(site.op_idx).ok()?,
    };
    let storage = SsaStorageKey {
        space_id: key.space_id,
        offset: key.offset,
        size: key.size,
    };
    let pieces = scalar_ssa.operation_outputs.get(&op_site)?;
    let piece = pieces.iter().find(|p| p.byte_offset == 0)?;
    let value = scalar_ssa.values.get(piece.value.0 as usize)?;
    (value.storage == storage).then_some(piece.value)
}

/// Resolve the `SsaHighVariableId` for the phi output at `block_idx` whose
/// storage matches `key` -- the SSA value `explicit_merge_bindings`' block-
/// scoped name is meant to represent at that block's entry.
fn high_variable_at_block_entry(
    scalar_ssa: &NirScalarSsa,
    block_idx: u32,
    key: &VarnodeKey,
) -> Option<SsaHighVariableId> {
    high_variable_of(
        scalar_ssa,
        value_at_block_entry(scalar_ssa, block_idx, key)?,
    )
}

pub(super) fn value_at_block_entry(
    scalar_ssa: &NirScalarSsa,
    block_idx: u32,
    key: &VarnodeKey,
) -> Option<SsaValueId> {
    let storage = SsaStorageKey {
        space_id: key.space_id,
        offset: key.offset,
        size: key.size,
    };
    let phis = scalar_ssa.phis.get(&block_idx)?;
    phis.iter()
        .find(|phi| phi.storage == storage)
        .map(|phi| phi.output)
}

fn high_variables_interfere(
    scalar_ssa: &NirScalarSsa,
    a: SsaHighVariableId,
    b: SsaHighVariableId,
) -> bool {
    let Some(high_a) = scalar_ssa.high_variables.get(a.0 as usize) else {
        return false;
    };
    let Some(high_b) = scalar_ssa.high_variables.get(b.0 as usize) else {
        return false;
    };
    high_a.cover.iter().any(|left| {
        high_b.cover.iter().any(|right| {
            left.block == right.block
                && left.start < right.end_exclusive
                && right.start < left.end_exclusive
        })
    })
}

impl<'a> PreviewBuilder<'a> {
    /// Exact instruction addresses where a uniquely named, register-rooted
    /// scalar high variable is defined or used. Address evidence is attached
    /// only when every materialized definition under a rendered name resolves
    /// to the same SSA high variable; physical register reuse alone is not
    /// enough to join two source variables.
    pub(crate) fn recovered_variable_instruction_addresses(&self) -> HashMap<String, Vec<u64>> {
        instruction_addresses_by_materialized_name(
            self.pcode,
            &self.scalar_ssa,
            &self.materialized_vns,
            &self.explicit_merge_bindings,
        )
    }

    pub(crate) fn recovered_single_definition_addresses(&self) -> HashMap<String, u64> {
        single_definition_addresses(
            self.pcode,
            &self.scalar_ssa,
            &self.materialized_vns,
            &self.explicit_merge_bindings,
        )
    }

    /// Diagnostic-only: see module docs. Pure/read-only, `FISSION_PREVIEW_DIAG`-gated caller.
    pub(crate) fn scan_cover_violations(&self) -> Vec<CoverViolation> {
        scan_cover_violations(
            &self.scalar_ssa,
            self.pcode,
            &self.materialized_vns,
            &self.explicit_merge_bindings,
        )
    }

    /// Live counterpart of `scan_cover_violations`'s core test, for gating a
    /// same-block name-reuse decision before it happens (rather than
    /// reporting it after the fact). `true` only when the SSA Cover
    /// analysis positively proves the values defined at
    /// `(block_idx, op_idx_a)`/`output_a` and `(block_idx, op_idx_b)`/
    /// `output_b` are different, interfering `SsaHighVariable`s (Ghidra's
    /// `HighIntersectTest` failure mode). `false` whenever either side
    /// can't be resolved -- this only ever blocks a reuse the SSA model can
    /// positively disprove, never blocks on missing/ambiguous data.
    pub(crate) fn cover_proves_distinct_and_interfering(
        &self,
        block_idx: usize,
        op_idx_a: usize,
        output_a: &Varnode,
        op_idx_b: usize,
        output_b: &Varnode,
    ) -> bool {
        let site_a = LoweringSite {
            block_idx,
            op_idx: op_idx_a,
        };
        let site_b = LoweringSite {
            block_idx,
            op_idx: op_idx_b,
        };
        let Some(high_a) =
            high_variable_at_output(&self.scalar_ssa, site_a, &VarnodeKey::from(output_a))
        else {
            return false;
        };
        let Some(high_b) =
            high_variable_at_output(&self.scalar_ssa, site_b, &VarnodeKey::from(output_b))
        else {
            return false;
        };
        high_a != high_b && high_variables_interfere(&self.scalar_ssa, high_a, high_b)
    }

    /// `true` when `candidate` is *already* the rendered name of some other,
    /// different, interfering `SsaHighVariable` in this function (per
    /// `materialized_vns`/`explicit_merge_bindings`, the same sources
    /// `scan_cover_violations` reads) -- i.e. reusing `candidate` for the
    /// value defined at `(block_idx, op_idx)`/`output` would create a
    /// `scan_cover_violations`-detectable collision right now. Order-
    /// dependent by construction (like `cover_proves_distinct_and_interfering`):
    /// only ever blocks a reuse whose conflicting claim has *already*
    /// happened, never speculates about bindings not yet made.
    pub(crate) fn cover_proves_existing_name_claim_interferes(
        &self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
        candidate: &str,
    ) -> bool {
        self.cover_proves_claim_interferes_among(block_idx, op_idx, output, candidate, |_, _| true)
    }

    /// `cover_proves_existing_name_claim_interferes`, counting only claims on
    /// storage that does not overlap `output`. Definitions of one register
    /// share its loop variable however their values interfere.
    pub(crate) fn cover_proves_other_storage_claim_interferes(
        &self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
        candidate: &str,
    ) -> bool {
        self.cover_proves_claim_interferes_among(
            block_idx,
            op_idx,
            output,
            candidate,
            |_, claimed| {
                self.scalar_ssa.value(claimed).is_some_and(|claimed| {
                    let other = claimed.storage;
                    other.space_id != output.space_id
                        || other.offset >= output.offset + u64::from(output.size)
                        || output.offset >= other.offset + u64::from(other.size)
                })
            },
        )
    }

    /// `cover_proves_existing_name_claim_interferes`, not counting claims by
    /// values that stay in one variable with the value defined here
    /// (`RegisterWebs`): a loop's seed, its updates and the writes a branch
    /// skips are one variable, though the cover calls them interfering. A claim
    /// by an unrelated use of the same register still counts.
    pub(crate) fn cover_proves_claim_outside_register_web_interferes(
        &self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
        candidate: &str,
    ) -> bool {
        self.cover_proves_claim_interferes_among(
            block_idx,
            op_idx,
            output,
            candidate,
            |defined, claimed| !self.register_webs().same_variable(defined, claimed),
        )
    }

    /// The site of each operation by its address and sequence number. Built
    /// from the p-code alone, so once per function rather than once per
    /// definition whose candidate name is already claimed.
    pub(super) fn sites_by_address(&self) -> &HashMap<(u64, u32), LoweringSite> {
        self.addr_seq_index
            .get_or_init(|| build_addr_seq_index(self.pcode))
    }

    /// The claims on `candidate` that interfere with the value defined at the
    /// site, among those `counts` accepts: it is given that value and the one
    /// the claim was made for.
    fn cover_proves_claim_interferes_among(
        &self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
        candidate: &str,
        counts: impl Fn(SsaValueId, SsaValueId) -> bool,
    ) -> bool {
        let ssa = &self.scalar_ssa;
        let site = LoweringSite { block_idx, op_idx };
        let Some((defined, high_a)) = whole_value_at_output(ssa, site, &VarnodeKey::from(output))
            .and_then(|value| Some((value, high_variable_of(ssa, value)?)))
        else {
            return false;
        };
        let conflicts = |claimed: SsaValueId| {
            counts(defined, claimed)
                && high_variable_of(ssa, claimed).is_some_and(|high_b| {
                    high_a != high_b && high_variables_interfere(ssa, high_a, high_b)
                })
        };
        for (key, name) in &self.materialized_vns {
            if name != candidate {
                continue;
            }
            let Some(&other_site) = self.sites_by_address().get(&(key.def_addr, key.def_seq))
            else {
                continue;
            };
            if other_site == site {
                continue;
            }
            if whole_value_at_output(ssa, other_site, &key.varnode).is_some_and(&conflicts) {
                return true;
            }
        }
        for ((other_block_idx, key), name) in &self.explicit_merge_bindings {
            if name != candidate {
                continue;
            }
            let Ok(other_block_idx) = u32::try_from(*other_block_idx) else {
                continue;
            };
            if value_at_block_entry(ssa, other_block_idx, key).is_some_and(&conflicts) {
                return true;
            }
        }
        false
    }

    /// Live counterpart for name-reuse decisions that bind a value's LHS
    /// name to whatever storage-identical name is live at *another* block's
    /// entry (loop-carried / live-register merge bindings), rather than to
    /// one specific same-block prior definition. `true` only when the SSA
    /// Cover analysis positively proves the value defined at
    /// `(block_idx, op_idx)`/`output` is a different, interfering
    /// `SsaHighVariable` from whatever phi is live at `target_block_idx`'s
    /// entry under the same storage key.
    pub(crate) fn cover_proves_block_entry_reuse_unsafe(
        &self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
        target_block_idx: usize,
    ) -> bool {
        let site = LoweringSite { block_idx, op_idx };
        let Some(high_a) =
            high_variable_at_output(&self.scalar_ssa, site, &VarnodeKey::from(output))
        else {
            return false;
        };
        let Ok(target_block_idx) = u32::try_from(target_block_idx) else {
            return false;
        };
        let Some(high_b) = high_variable_at_block_entry(
            &self.scalar_ssa,
            target_block_idx,
            &VarnodeKey::from(output),
        ) else {
            return false;
        };
        high_a != high_b && high_variables_interfere(&self.scalar_ssa, high_a, high_b)
    }
}

fn high_variable_has_register_storage(scalar_ssa: &NirScalarSsa, high: SsaHighVariableId) -> bool {
    scalar_ssa
        .high_variables
        .get(high.0 as usize)
        .is_some_and(|high| {
            high.storage_family
                .iter()
                .any(|storage| is_register_space_id(storage.space_id))
        })
}

fn pcode_instruction_address(pcode: &PcodeFunction, block: u32, op: u32) -> Option<u64> {
    pcode
        .blocks
        .get(block as usize)?
        .ops
        .get(op as usize)
        .map(|operation| operation.address)
}

#[derive(Clone, Copy)]
enum SingleHigh {
    One(SsaHighVariableId),
    Multiple,
}

fn record_single_high<'a>(
    map: &mut HashMap<&'a str, SingleHigh>,
    name: &'a str,
    high: SsaHighVariableId,
) {
    if let Some(entry) = map.get_mut(name) {
        match entry {
            SingleHigh::One(prev) if *prev != high => *entry = SingleHigh::Multiple,
            SingleHigh::One(_) | SingleHigh::Multiple => {}
        }
    } else {
        map.insert(name, SingleHigh::One(high));
    }
}

fn instruction_addresses_by_materialized_name(
    pcode: &PcodeFunction,
    scalar_ssa: &NirScalarSsa,
    materialized_vns: &HashMap<MaterializedVarnodeKey, String>,
    explicit_merge_bindings: &HashMap<(usize, VarnodeKey), String>,
) -> HashMap<String, Vec<u64>> {
    let addr_seq_index = build_addr_seq_index(pcode);
    instruction_addresses_by_materialized_name_with_index(
        pcode,
        scalar_ssa,
        materialized_vns,
        explicit_merge_bindings,
        &addr_seq_index,
    )
}

fn instruction_addresses_by_materialized_name_with_index(
    pcode: &PcodeFunction,
    scalar_ssa: &NirScalarSsa,
    materialized_vns: &HashMap<MaterializedVarnodeKey, String>,
    explicit_merge_bindings: &HashMap<(usize, VarnodeKey), String>,
    addr_seq_index: &HashMap<(u64, u32), LoweringSite>,
) -> HashMap<String, Vec<u64>> {
    let mut high_variables_by_name = HashMap::<&str, SingleHigh>::default();

    for (key, name) in materialized_vns {
        let Some(&site) = addr_seq_index.get(&(key.def_addr, key.def_seq)) else {
            continue;
        };
        let Some(high) = high_variable_at_output(scalar_ssa, site, &key.varnode) else {
            continue;
        };
        record_single_high(&mut high_variables_by_name, name.as_str(), high);
    }

    for ((block_idx, key), name) in explicit_merge_bindings {
        let Ok(block_idx) = u32::try_from(*block_idx) else {
            continue;
        };
        let Some(high) = high_variable_at_block_entry(scalar_ssa, block_idx, key) else {
            continue;
        };
        record_single_high(&mut high_variables_by_name, name.as_str(), high);
    }

    let num_highs = scalar_ssa.high_variables.len();
    let mut candidate_high = vec![false; num_highs];
    let mut any_candidate = false;
    for state in high_variables_by_name.values() {
        if let SingleHigh::One(high) = *state
            && (high.0 as usize) < num_highs
            && high_variable_has_register_storage(scalar_ssa, high)
        {
            candidate_high[high.0 as usize] = true;
            any_candidate = true;
        }
    }
    if !any_candidate {
        return HashMap::default();
    }

    let mut addresses_by_high: Vec<Vec<u64>> = vec![Vec::new(); num_highs];
    for (site, pieces) in &scalar_ssa.operation_outputs {
        let Some(address) = pcode_instruction_address(pcode, site.block, site.op) else {
            continue;
        };
        for piece in pieces {
            let Some(high) = scalar_ssa
                .value_high_variables
                .get(piece.value.0 as usize)
                .copied()
            else {
                continue;
            };
            let idx = high.0 as usize;
            if idx < num_highs && candidate_high[idx] {
                let list = &mut addresses_by_high[idx];
                if list.last() != Some(&address) {
                    list.push(address);
                }
            }
        }
    }

    for (site, pieces) in &scalar_ssa.operation_inputs {
        let Some(address) = pcode_instruction_address(pcode, site.block, site.op) else {
            continue;
        };
        for piece in pieces {
            let Some(high) = scalar_ssa
                .value_high_variables
                .get(piece.value.0 as usize)
                .copied()
            else {
                continue;
            };
            let idx = high.0 as usize;
            if idx < num_highs && candidate_high[idx] {
                let list = &mut addresses_by_high[idx];
                if list.last() != Some(&address) {
                    list.push(address);
                }
            }
        }
    }

    for (idx, list) in addresses_by_high.iter_mut().enumerate() {
        if candidate_high[idx] && list.len() > 1 {
            list.sort_unstable();
            list.dedup();
        }
    }

    high_variables_by_name
        .into_iter()
        .filter_map(|(name, state)| {
            let SingleHigh::One(high) = state else {
                return None;
            };
            let idx = high.0 as usize;
            if idx >= num_highs || !candidate_high[idx] {
                return None;
            }
            let addresses = &addresses_by_high[idx];
            (!addresses.is_empty()).then(|| (name.to_owned(), addresses.clone()))
        })
        .collect()
}

/// A result's defining instruction, never its entire def/use lifetime.
fn single_definition_addresses(
    pcode: &PcodeFunction,
    scalar_ssa: &NirScalarSsa,
    materialized_vns: &HashMap<MaterializedVarnodeKey, String>,
    explicit_merge_bindings: &HashMap<(usize, VarnodeKey), String>,
) -> HashMap<String, u64> {
    use fission_midend_core::ir::SsaValueDefinition;
    let (sites, duplicate_sites) = build_addr_seq_index_with_duplicates(pcode);
    let admitted = instruction_addresses_by_materialized_name_with_index(
        pcode,
        scalar_ssa,
        materialized_vns,
        explicit_merge_bindings,
        &sites,
    );
    let joins: HashSet<&str> = explicit_merge_bindings
        .values()
        .map(String::as_str)
        .collect();
    let mut output = HashMap::default();
    let mut rejected: HashSet<&str> = HashSet::default();
    for (key, name) in materialized_vns {
        if !admitted.contains_key(name.as_str()) || joins.contains(name.as_str()) {
            continue;
        }
        let addr_seq = (key.def_addr, key.def_seq);
        let Some(site) = (!duplicate_sites.contains(&addr_seq))
            .then(|| sites.get(&addr_seq))
            .flatten()
        else {
            rejected.insert(name.as_str());
            continue;
        };
        let Some(high_id) = high_variable_at_output(scalar_ssa, *site, &key.varnode) else {
            rejected.insert(name.as_str());
            continue;
        };
        let Some(high) = scalar_ssa.high_variables.get(high_id.0 as usize) else {
            continue;
        };
        let proved = !high.members.is_empty()
            && high.members.iter().all(|member| {
                let Some(value) = scalar_ssa.values.get(member.0 as usize) else {
                    return false;
                };
                let SsaValueDefinition::Operation(definition) = value.definition else {
                    return false;
                };
                pcode_instruction_address(pcode, definition.block, definition.op)
                    == Some(key.def_addr)
            });
        if !proved
            || output
                .get(name)
                .is_some_and(|address| *address != key.def_addr)
        {
            rejected.insert(name.as_str());
        } else {
            output.insert(name.clone(), key.def_addr);
        }
    }
    output.retain(|name, _| !rejected.contains(name.as_str()));
    output
}

/// Scan every rendered binding name for cases where it was assigned to more
/// than one interfering `SsaHighVariable`. Pure/read-only: does not touch
/// `materialized_vns`/`explicit_merge_bindings`/output.
fn scan_cover_violations(
    scalar_ssa: &NirScalarSsa,
    pcode: &PcodeFunction,
    materialized_vns: &HashMap<MaterializedVarnodeKey, String>,
    explicit_merge_bindings: &HashMap<(usize, VarnodeKey), String>,
) -> Vec<CoverViolation> {
    let addr_seq_index = build_addr_seq_index(pcode);
    // `(SsaHighVariableId, source_instruction_address)`. The address is kept
    // alongside the id so a same-name pair can be told apart from a same-
    // *instruction* pair below: a single source instruction commonly lowers
    // to several p-code ops touching the same storage at different widths
    // (e.g. a CALL's 32-bit EAX result immediately zero-extended into RAX,
    // both at the call's own address) -- the SSA model correctly treats
    // those as distinct values, but sharing a display name between them is
    // the intended "same value, different width view" case, not the
    // cross-block/cross-value name reuse this diagnostic targets. Block-
    // entry (`explicit_merge_bindings`) sites carry no single instruction
    // address, so they use `None` and are never exempted by this rule.
    let mut by_name: HashMap<&str, Vec<(SsaHighVariableId, Option<u64>)>> = HashMap::default();

    for (key, name) in materialized_vns {
        let Some(&site) = addr_seq_index.get(&(key.def_addr, key.def_seq)) else {
            continue;
        };
        if let Some(high) = high_variable_at_output(scalar_ssa, site, &key.varnode) {
            by_name
                .entry(name.as_str())
                .or_default()
                .push((high, Some(key.def_addr)));
        }
    }
    for ((block_idx, key), name) in explicit_merge_bindings {
        let Ok(block_idx) = u32::try_from(*block_idx) else {
            continue;
        };
        if let Some(high) = high_variable_at_block_entry(scalar_ssa, block_idx, key) {
            by_name.entry(name.as_str()).or_default().push((high, None));
        }
    }

    let mut violations = Vec::new();
    for (name, entries) in &by_name {
        for i in 0..entries.len() {
            for j in (i + 1)..entries.len() {
                let (high_a, addr_a) = entries[i];
                let (high_b, addr_b) = entries[j];
                let same_instruction = addr_a.is_some() && addr_a == addr_b;
                if high_a != high_b
                    && !same_instruction
                    && high_variables_interfere(scalar_ssa, high_a, high_b)
                {
                    violations.push(CoverViolation {
                        name: (*name).to_string(),
                        high_a,
                        high_b,
                    });
                }
            }
        }
    }
    violations
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcode::PcodeBasicBlock;
    use fission_midend_core::ir::{
        SsaAccessPiece, SsaCoverBlock, SsaHighVariable, SsaHighVariableId, SsaStorageKey,
        SsaUseSite, SsaValue, SsaValueDefinition, SsaValueId,
    };

    fn sample_value(id: u32, space_id: u64, offset: u64, size: u32) -> SsaValue {
        SsaValue {
            id: SsaValueId(id),
            storage: SsaStorageKey {
                space_id,
                offset,
                size,
            },
            definition: SsaValueDefinition::Input,
        }
    }

    fn sample_ssa_with_two_high_variables(covers_intersect: bool) -> NirScalarSsa {
        let mut ssa = NirScalarSsa::default();
        // Two distinct values, same storage identity (space_id/offset/size),
        // as would happen when a register is reused for two logically
        // different variables at different points in the function.
        ssa.values.push(sample_value(0, 4, 0x10, 4));
        ssa.values.push(sample_value(1, 4, 0x10, 4));
        ssa.value_high_variables = vec![SsaHighVariableId(0), SsaHighVariableId(1)];
        ssa.high_variables = vec![
            SsaHighVariable {
                id: SsaHighVariableId(0),
                members: vec![SsaValueId(0)],
                storage_family: vec![SsaStorageKey {
                    space_id: 4,
                    offset: 0x10,
                    size: 4,
                }],
                crossing_guards: vec![],
                cover: vec![SsaCoverBlock {
                    block: 0,
                    start: 0,
                    end_exclusive: 5,
                }],
            },
            SsaHighVariable {
                id: SsaHighVariableId(1),
                members: vec![SsaValueId(1)],
                storage_family: vec![SsaStorageKey {
                    space_id: 4,
                    offset: 0x10,
                    size: 4,
                }],
                crossing_guards: vec![],
                cover: vec![SsaCoverBlock {
                    block: 0,
                    start: if covers_intersect { 3 } else { 10 },
                    end_exclusive: if covers_intersect { 8 } else { 15 },
                }],
            },
        ];
        ssa.operation_outputs.insert(
            SsaOpSite { block: 0, op: 0 },
            vec![fission_midend_core::ir::SsaAccessPiece {
                byte_offset: 0,
                value: SsaValueId(0),
            }],
        );
        ssa.operation_outputs.insert(
            SsaOpSite { block: 0, op: 1 },
            vec![fission_midend_core::ir::SsaAccessPiece {
                byte_offset: 0,
                value: SsaValueId(1),
            }],
        );
        ssa.operation_inputs.insert(
            SsaUseSite {
                block: 0,
                op: 1,
                input: 0,
            },
            vec![SsaAccessPiece {
                byte_offset: 0,
                value: SsaValueId(0),
            }],
        );
        ssa
    }

    fn sample_pcode_two_defs(space_id: u64, offset: u64, size: u32) -> PcodeFunction {
        let vn = Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let op0 = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Copy,
            address: 0x1000,
            output: Some(vn.clone()),
            inputs: vec![vn.clone()],
            asm_mnemonic: None,
        };
        let op1 = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Copy,
            address: 0x1004,
            output: Some(vn.clone()),
            inputs: vec![vn],
            asm_mnemonic: None,
        };
        PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![op0, op1],
            }],
        }
    }

    fn materialized_vns_sharing_one_name(
        space_id: u64,
        offset: u64,
        size: u32,
    ) -> HashMap<MaterializedVarnodeKey, String> {
        let varnode = VarnodeKey {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let mut map = HashMap::default();
        map.insert(
            MaterializedVarnodeKey {
                varnode: varnode.clone(),
                def_addr: 0x1000,
                def_seq: 0,
            },
            "shared_name".to_string(),
        );
        map.insert(
            MaterializedVarnodeKey {
                varnode,
                def_addr: 0x1004,
                def_seq: 0,
            },
            "shared_name".to_string(),
        );
        map
    }

    #[test]
    fn intersecting_covers_under_same_name_are_flagged() {
        let ssa = sample_ssa_with_two_high_variables(true);
        let pcode = sample_pcode_two_defs(4, 0x10, 4);
        let materialized = materialized_vns_sharing_one_name(4, 0x10, 4);
        let violations = scan_cover_violations(&ssa, &pcode, &materialized, &HashMap::default());
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].name, "shared_name");
    }

    #[test]
    fn nonintersecting_covers_under_same_name_are_not_flagged() {
        let ssa = sample_ssa_with_two_high_variables(false);
        let pcode = sample_pcode_two_defs(4, 0x10, 4);
        let materialized = materialized_vns_sharing_one_name(4, 0x10, 4);
        let violations = scan_cover_violations(&ssa, &pcode, &materialized, &HashMap::default());
        assert!(violations.is_empty());
    }

    #[test]
    fn instruction_provenance_collects_exact_definition_and_use_addresses() {
        let ssa = sample_ssa_with_two_high_variables(false);
        let pcode = sample_pcode_two_defs(4, 0x10, 4);
        let key = MaterializedVarnodeKey {
            varnode: VarnodeKey {
                space_id: 4,
                offset: 0x10,
                size: 4,
                is_constant: false,
                constant_val: 0,
            },
            def_addr: 0x1000,
            def_seq: 0,
        };
        let mut materialized = HashMap::default();
        materialized.insert(key, "source_local".to_string());

        let addresses = instruction_addresses_by_materialized_name(
            &pcode,
            &ssa,
            &materialized,
            &HashMap::default(),
        );

        assert_eq!(addresses.get("source_local"), Some(&vec![0x1000, 0x1004]));
    }

    #[test]
    fn single_definition_projection_rejects_inputs_phis_and_cloned_sites() {
        let mut ssa = sample_ssa_with_two_high_variables(false);
        let mut pcode = sample_pcode_two_defs(4, 0x10, 4);
        let key = MaterializedVarnodeKey {
            varnode: VarnodeKey {
                space_id: 4,
                offset: 0x10,
                size: 4,
                is_constant: false,
                constant_val: 0,
            },
            def_addr: 0x1000,
            def_seq: 0,
        };
        let materialized = HashMap::from_iter([(key, "value".to_string())]);
        assert!(
            single_definition_addresses(&pcode, &ssa, &materialized, &HashMap::default())
                .is_empty()
        );
        ssa.values[0].definition = SsaValueDefinition::Operation(SsaOpSite { block: 0, op: 0 });
        assert_eq!(
            single_definition_addresses(&pcode, &ssa, &materialized, &HashMap::default())["value"],
            0x1000
        );
        ssa.values[0].definition = SsaValueDefinition::Phi { block: 0 };
        assert!(
            single_definition_addresses(&pcode, &ssa, &materialized, &HashMap::default())
                .is_empty()
        );
        ssa.values[0].definition = SsaValueDefinition::Operation(SsaOpSite { block: 0, op: 0 });
        pcode.blocks.push(pcode.blocks[0].clone());
        assert!(
            single_definition_addresses(&pcode, &ssa, &materialized, &HashMap::default())
                .is_empty()
        );
    }

    #[test]
    fn instruction_provenance_drops_a_name_reused_for_distinct_values() {
        let ssa = sample_ssa_with_two_high_variables(false);
        let pcode = sample_pcode_two_defs(4, 0x10, 4);
        let materialized = materialized_vns_sharing_one_name(4, 0x10, 4);

        let addresses = instruction_addresses_by_materialized_name(
            &pcode,
            &ssa,
            &materialized,
            &HashMap::default(),
        );

        assert!(addresses.is_empty());
    }

    #[test]
    fn instruction_provenance_drops_a_name_shared_with_non_register_storage() {
        let mut ssa = sample_ssa_with_two_high_variables(false);
        ssa.values[1].storage.space_id = 6;
        ssa.high_variables[1].storage_family[0].space_id = 6;

        let mut pcode = sample_pcode_two_defs(4, 0x10, 4);
        pcode.blocks[0].ops[1].output.as_mut().unwrap().space_id = 6;

        let mut materialized = HashMap::default();
        materialized.insert(
            MaterializedVarnodeKey {
                varnode: VarnodeKey {
                    space_id: 4,
                    offset: 0x10,
                    size: 4,
                    is_constant: false,
                    constant_val: 0,
                },
                def_addr: 0x1000,
                def_seq: 0,
            },
            "source_local".to_string(),
        );
        materialized.insert(
            MaterializedVarnodeKey {
                varnode: VarnodeKey {
                    space_id: 6,
                    offset: 0x10,
                    size: 4,
                    is_constant: false,
                    constant_val: 0,
                },
                def_addr: 0x1004,
                def_seq: 0,
            },
            "source_local".to_string(),
        );

        let addresses = instruction_addresses_by_materialized_name(
            &pcode,
            &ssa,
            &materialized,
            &HashMap::default(),
        );

        assert!(addresses.is_empty());
    }

    #[test]
    fn instruction_provenance_preserves_aliases_of_one_high_variable() {
        let mut ssa = sample_ssa_with_two_high_variables(false);
        ssa.value_high_variables[1] = SsaHighVariableId(0);
        let pcode = sample_pcode_two_defs(4, 0x10, 4);
        let mut materialized = HashMap::default();
        for (def_addr, name) in [(0x1000, "source_local"), (0x1004, "source_alias")] {
            materialized.insert(
                MaterializedVarnodeKey {
                    varnode: VarnodeKey {
                        space_id: 4,
                        offset: 0x10,
                        size: 4,
                        is_constant: false,
                        constant_val: 0,
                    },
                    def_addr,
                    def_seq: 0,
                },
                name.to_string(),
            );
        }

        let addresses = instruction_addresses_by_materialized_name(
            &pcode,
            &ssa,
            &materialized,
            &HashMap::default(),
        );

        assert_eq!(addresses.get("source_local"), Some(&vec![0x1000, 0x1004]));
        assert_eq!(addresses.get("source_alias"), Some(&vec![0x1000, 0x1004]));
    }

    #[test]
    fn same_high_variable_under_same_name_is_never_flagged() {
        let mut ssa = sample_ssa_with_two_high_variables(true);
        // Collapse both values into the *same* HighVariable id -- a
        // legitimate merge, must never be flagged regardless of cover.
        ssa.value_high_variables = vec![SsaHighVariableId(0), SsaHighVariableId(0)];
        let pcode = sample_pcode_two_defs(4, 0x10, 4);
        let materialized = materialized_vns_sharing_one_name(4, 0x10, 4);
        let violations = scan_cover_violations(&ssa, &pcode, &materialized, &HashMap::default());
        assert!(violations.is_empty());
    }

    #[test]
    fn distinct_names_are_never_flagged_even_if_covers_intersect() {
        let ssa = sample_ssa_with_two_high_variables(true);
        let pcode = sample_pcode_two_defs(4, 0x10, 4);
        let varnode = VarnodeKey {
            space_id: 4,
            offset: 0x10,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let mut materialized = HashMap::default();
        materialized.insert(
            MaterializedVarnodeKey {
                varnode: varnode.clone(),
                def_addr: 0x1000,
                def_seq: 0,
            },
            "name_a".to_string(),
        );
        materialized.insert(
            MaterializedVarnodeKey {
                varnode,
                def_addr: 0x1004,
                def_seq: 0,
            },
            "name_b".to_string(),
        );
        let violations = scan_cover_violations(&ssa, &pcode, &materialized, &HashMap::default());
        assert!(violations.is_empty());
    }

    /// Two p-code ops at the *same* source instruction address (e.g. a
    /// CALL's 32-bit EAX result immediately zero-extended into 64-bit RAX)
    /// sharing a name must never be flagged, even with intersecting covers
    /// -- reusing the display name across the same instruction's own
    /// sub-defs is the intended "same value, different width" case, not a
    /// cross-value name collision. Regression test for the false positive
    /// found tracing a real corpus function (`apply_binop`): two defs both
    /// named `uVar16` at the same address, different sizes, flagged before
    /// this exemption existed.
    #[test]
    fn same_instruction_widening_chain_is_never_flagged() {
        let ssa = sample_ssa_with_two_high_variables(true);
        let vn = Varnode {
            space_id: 4,
            offset: 0x10,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let op0 = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Copy,
            address: 0x1000,
            output: Some(vn.clone()),
            inputs: vec![vn.clone()],
            asm_mnemonic: None,
        };
        let op1 = PcodeOp {
            seq_num: 1,
            opcode: PcodeOpcode::Copy,
            address: 0x1000, // same instruction as op0
            output: Some(vn.clone()),
            inputs: vec![vn],
            asm_mnemonic: None,
        };
        let pcode = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![op0, op1],
            }],
        };
        let varnode = VarnodeKey {
            space_id: 4,
            offset: 0x10,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let mut materialized = HashMap::default();
        materialized.insert(
            MaterializedVarnodeKey {
                varnode: varnode.clone(),
                def_addr: 0x1000,
                def_seq: 0,
            },
            "shared_name".to_string(),
        );
        materialized.insert(
            MaterializedVarnodeKey {
                varnode,
                def_addr: 0x1000,
                def_seq: 1,
            },
            "shared_name".to_string(),
        );
        let violations = scan_cover_violations(&ssa, &pcode, &materialized, &HashMap::default());
        assert!(violations.is_empty());
    }

    #[test]
    fn dense_address_collection_and_lazy_name_claim_handle_matches_and_misses() {
        let ssa = sample_ssa_with_two_high_variables(true);
        let pcode = sample_pcode_two_defs(4, 0x10, 4);
        let vn = Varnode {
            space_id: 4,
            offset: 0x10,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let mut materialized = HashMap::default();
        materialized.insert(
            MaterializedVarnodeKey {
                varnode: VarnodeKey::from(&vn),
                def_addr: 0x1000,
                def_seq: 0,
            },
            "claimed_name".to_string(),
        );
        let addrs = instruction_addresses_by_materialized_name(
            &pcode,
            &ssa,
            &materialized,
            &HashMap::default(),
        );
        assert_eq!(addrs.get("claimed_name"), Some(&vec![0x1000, 0x1004]));

        let mut options = MlilPreviewOptions::default();
        options.is_64bit = true;
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.scalar_ssa = std::rc::Rc::new(ssa);
        builder.materialized_vns = materialized.into();

        assert!(!builder.cover_proves_existing_name_claim_interferes(0, 1, &vn, "unclaimed"));
        assert!(builder.cover_proves_existing_name_claim_interferes(0, 1, &vn, "claimed_name"));
    }
}
