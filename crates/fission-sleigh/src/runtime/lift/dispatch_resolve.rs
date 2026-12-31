use super::dispatch_match::{
    dispatch_at_branch, dispatch_at_branch_with, overlaps, varnode_key, Dispatch, VarnodeKey,
};
use super::jump_table::{
    add_signed_base, jump_table_targets_from, read_signed_entry, read_unsigned_entry,
    readonly_bytes_at,
};
use super::*;
use std::collections::BTreeMap;

/// Indirect-branch targets recoverable from an already-decoded function.
///
/// This is the analysis half of the decode fixpoint. Recursive descent cannot
/// enumerate the successors of a computed jump, so a `switch` dispatch leaves
/// every case unreachable and undecoded -- on `bzip2`'s `BZ2_decompress` that
/// was 232 of ~6,000 instructions, and the emitted C had no control flow at
/// all. The decoder is not wrong about what it reaches; it simply cannot know
/// where to go. Only an analysis over decoded code can say, so the caller
/// feeds what this returns back into `additional_decode_entries` and lifts
/// again, to a fixed point.
///
/// Definitions are taken **per block**, which is what makes this answer
/// trustworthy where the in-lift reader is not: during the lift the only
/// available definition of a varnode is the last write to it anywhere decoded
/// so far, and at a dispatch that is routinely a write from an unrelated
/// block -- on `BZ2_decompress` it resolved the jump register to a stack slot
/// 376 bytes into the frame. A compiler-generated dispatch computes its target
/// inside one basic block, and nothing can branch into the middle of a block,
/// so the block's own writes are exactly the definitions that reach its
/// terminator.
pub fn resolve_indirect_branch_targets(
    function: &PcodeFunction,
    entry_address: u64,
    bytes: &[u8],
    memory_context: &DecodeMemoryContext,
    little_endian: bool,
) -> BTreeMap<u64, Vec<u64>> {
    resolve_indirect_branch_dispatches(
        function,
        entry_address,
        bytes,
        memory_context,
        little_endian,
    )
    .into_iter()
    .map(|(source, dispatch)| (source, dispatch.targets))
    .collect()
}

/// One dispatch whose table [`resolve_indirect_branch_dispatches`] read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDispatch {
    /// The table's distinct in-function targets, in table order.
    pub targets: Vec<u64>,
    /// Whether the table was found with facts about the rest of the CFG --
    /// a constant flowing in from another block, or the bound a predecessor's
    /// range check puts on a narrow table's index -- rather than from the
    /// dispatch block alone. Such a fact holds for the CFG the resolver was
    /// shown, and the decode loop shows it a CFG that is missing every edge it
    /// has not found yet, so the caller re-checks these once the CFG is
    /// complete. A range check also ends a table the block names itself; that
    /// only removes entries past it, and is not counted here.
    pub depends_on_cfg: bool,
}

/// [`resolve_indirect_branch_targets`], saying for each dispatch whether its
/// answer rests on facts from outside the dispatch block.
///
/// A dispatch block is read on its own first; a range check into the block,
/// when there is one, ends that table. Only when the block names no table does
/// the reader look further: at the constants every path into the block agrees
/// on (conditional constant propagation over the decoded CFG,
/// `fission_pcode_ir`'s analysis), which is where a table address hoisted out
/// of a loop lives; and, for an entry narrower than four bytes, at the range
/// check that guards the index. A byte entry can only be read against a proven
/// bound: every byte value points somewhere near the base, so "read until a
/// target leaves the function" -- what ends a 4- or 8-byte table -- would
/// never end it.
pub fn resolve_indirect_branch_dispatches(
    function: &PcodeFunction,
    entry_address: u64,
    bytes: &[u8],
    memory_context: &DecodeMemoryContext,
    little_endian: bool,
) -> BTreeMap<u64, ResolvedDispatch> {
    resolve_indirect_branch_dispatches_with_callee_saved(
        function,
        entry_address,
        bytes,
        memory_context,
        little_endian,
        &[],
    )
}

/// Like [`resolve_indirect_branch_dispatches`], preserving `callee_saved_ranges`
/// (`(space_id, offset, size)`) across `Call`/`CallInd` when tracking hoisted
/// jump-table bases.
pub fn resolve_indirect_branch_dispatches_with_callee_saved(
    function: &PcodeFunction,
    entry_address: u64,
    bytes: &[u8],
    memory_context: &DecodeMemoryContext,
    little_endian: bool,
    callee_saved_ranges: &[(u64, u64, u32)],
) -> BTreeMap<u64, ResolvedDispatch> {
    // Keyed by the `BranchInd` instruction's own address, not flattened, so
    // the caller can wire each dispatch's *own* targets as its CFG successors
    // (`attach_inferred_indirect_edges`) rather than only seeding the decode
    // worklist with the union of every table in the function. Seeding the
    // worklist alone decodes the case bodies as bytes but leaves them
    // unreachable: nothing connects the `BranchInd` to them, so reachability
    // pruning (or structuring, walking the CFG) never sees them as anything
    // but dead code after a computed jump -- confirmed on a minimal 12-case
    // `switch` reproduction, where the fixed point decoded all 72 case-body
    // instructions but the emitted C still had 4 blocks and one straight-line
    // concatenation of every case, because the fixed point only ever called
    // this for its *flat* return value, never to attach edges.
    let mut found: BTreeMap<u64, ResolvedDispatch> = BTreeMap::new();
    let mut cfg_facts: Option<Option<DispatchCfgFacts<'_>>> = None;
    let instruction_addresses = function
        .blocks
        .iter()
        .flat_map(|block| block.ops.iter().map(|op| op.address))
        .collect();
    let table = TableWindow {
        entry_address,
        bytes,
        memory_context,
        little_endian,
        instruction_addresses,
    };

    for (block_idx, block) in function.blocks.iter().enumerate() {
        let Some(source) = block
            .ops
            .iter()
            .rev()
            .find(|op| op.opcode == PcodeOpcode::BranchInd)
            .map(|op| op.address)
        else {
            continue;
        };
        let Some(local) = dispatch_at_branch(&block.ops) else {
            continue;
        };
        if let Some(targets) = table.read_address_or_displacement_table(local, None) {
            // The block names its table, but where it ends is still the range
            // check's to say: the next table may follow, and its entries land
            // in the function too. A dispatch the check does not bound, or
            // whose bounded read finds no table, keeps the unbounded answer.
            let bounded = local
                .index_source
                .filter(|_| local.index_exact)
                .and_then(|index| {
                    let facts = cfg_facts
                        .get_or_insert_with(|| {
                            DispatchCfgFacts::new(function, little_endian, callee_saved_ranges)
                        })
                        .as_ref()?;
                    let cases = facts.guard_case_count(block_idx, index)?;
                    table.read_address_or_displacement_table(local, Some(cases))
                });
            found.insert(
                source,
                ResolvedDispatch {
                    targets: bounded.unwrap_or(targets),
                    depends_on_cfg: false,
                },
            );
            continue;
        }
        let Some(facts) = cfg_facts
            .get_or_insert_with(|| {
                DispatchCfgFacts::new(function, little_endian, callee_saved_ranges)
            })
            .as_ref()
        else {
            continue;
        };
        let Some(value) = dispatch_at_branch_with(&block.ops, Some(little_endian), &|vn| {
            facts.constant_at_entry(block_idx, vn)
        }) else {
            continue;
        };
        let cases = value
            .index_source
            .and_then(|index| facts.guard_case_count(block_idx, index));
        let targets = table
            .read_address_or_displacement_table(value, cases.filter(|_| value.index_exact))
            .or_else(|| table.read_narrow_scaled_table(value, cases?));
        if let Some(targets) = targets {
            found.insert(
                source,
                ResolvedDispatch {
                    targets,
                    depends_on_cfg: true,
                },
            );
        }
    }
    found
}

/// Where a post-decode table read may look.
struct TableWindow<'a> {
    entry_address: u64,
    bytes: &'a [u8],
    memory_context: &'a DecodeMemoryContext,
    little_endian: bool,
    instruction_addresses: std::collections::BTreeSet<u64>,
}

impl TableWindow<'_> {
    fn targets_function(&self, target: u64) -> bool {
        internal_byte_offset(self.entry_address, self.bytes.len(), target).is_some()
    }

    /// A table of 4- or 8-byte absolute addresses, or of displacements from
    /// the constant the dispatch adds back. In read-only data it ends when a
    /// target leaves the function; an inline table ends where decoded
    /// instructions resume. Either ends after `cases` entries when a range
    /// check proves that many: what follows may be another table, whose
    /// entries can land in the function too.
    fn read_address_or_displacement_table(
        &self,
        value: Dispatch,
        cases: Option<u64>,
    ) -> Option<Vec<u64>> {
        const MAX_JUMP_TABLE_CASES: u64 = 4096;
        if value.opaque {
            return None;
        }
        // The table's own address, from the load the dispatch reads it with.
        let table_base = value.table?;
        // A scaled entry is the narrow-table shape; this reader adds entries
        // to the base as they are.
        if value.entry_scale.is_some_and(|scale| scale != 1) {
            return None;
        }
        // What entries are displacements *from*: the constant the dispatch adds
        // back, when it adds one. GCC uses the table's own address. Absent
        // means the entries are absolute addresses.
        let displacement_base = value.added_const;

        // The stride the dispatch indexed by *is* the entry width. Trying
        // both widths and keeping whichever produced two plausible targets is
        // how a run of unrelated `.rodata` gets accepted as a table.
        let entry_width = value
            .table_scale
            .filter(|scale| *scale == 4 || *scale == 8)
            .and_then(|scale| usize::try_from(scale).ok())?;
        let entry_width_u64 = u64_from_usize(entry_width)?;
        // A branch can read an inline jump table from executable bytes. The
        // ordinary table reader uses read-only sections only; for an in-function
        // table, accept bytes only at non-instruction addresses and only when
        // every decoded target is an instruction start. This lets the exact
        // post-decode expression recover tables the in-lift reader may have
        // truncated after consulting a stale register definition, without
        // treating arbitrary instruction words as table entries.
        let inline_table = readonly_bytes_at(self.memory_context, table_base, entry_width)
            .is_none()
            && internal_byte_offset(self.entry_address, self.bytes.len(), table_base).is_some();
        let mut targets = Vec::new();
        let mut inline_table_terminated = !inline_table;
        let limit = cases.map_or(MAX_JUMP_TABLE_CASES, |cases| {
            cases.min(MAX_JUMP_TABLE_CASES)
        });
        let mut entries_read = 0;
        for ordinal in 0..limit {
            let Some(entry_addr) = ordinal
                .checked_mul(entry_width_u64)
                .and_then(|delta| table_base.checked_add(delta))
            else {
                break;
            };
            if inline_table && self.instruction_addresses.contains(&entry_addr) {
                inline_table_terminated = true;
                break;
            }
            let raw =
                readonly_bytes_at(self.memory_context, entry_addr, entry_width).or_else(|| {
                    if !inline_table {
                        return None;
                    }
                    let offset =
                        internal_byte_offset(self.entry_address, self.bytes.len(), entry_addr)?;
                    let end = offset.checked_add(entry_width)?;
                    self.bytes.get(offset..end)
                });
            let Some(raw) = raw else { break };
            let target = match displacement_base {
                Some(base) => read_signed_entry(raw, self.little_endian)
                    .and_then(|disp| add_signed_base(base, disp)),
                None => read_unsigned_entry(raw, self.little_endian),
            };
            let Some(target) = target else {
                break;
            };
            let target = if value.target_clears_low_bit {
                target & !1
            } else {
                target
            };
            // When a dominating range check proves `cases` entries, an inline
            // table's targets need not already be decoded (they are the case
            // bodies this dispatch discovers); still reject any target pointing
            // back into the table itself. Without a range check, require each
            // target to be an already-decoded instruction start.
            let in_table = cases.is_some_and(|n| {
                let table_end = table_base.saturating_add(n.saturating_mul(entry_width_u64));
                target >= table_base && target < table_end
            });
            if inline_table
                && (in_table || (cases.is_none() && !self.instruction_addresses.contains(&target)))
            {
                break;
            }
            // A target outside the function is how a table ends: the bytes
            // after it are some other table, or not a table at all.
            if !self.targets_function(target) {
                break;
            }
            if !targets.contains(&target) {
                targets.push(target);
            }
            entries_read = ordinal + 1;
        }
        // Every case the range check admits was read: the table ends there.
        inline_table_terminated |= cases == Some(entries_read);
        // One entry proves nothing -- any four readable bytes that happen
        // to point into the function would pass. An inline table must also
        // end exactly where decoded instructions resume; stopping at an
        // invalid target or exhausting the scan is not enough evidence.
        (inline_table_terminated && targets.len() >= 2).then_some(targets)
    }

    /// A table of 1- or 2-byte entries, each widened as the dispatch widens
    /// it, scaled, and added to the dispatch's base: `cases` entries, the
    /// count the index's range check proves. Every entry must land in the
    /// function; one that does not means this is not the table it looks like.
    fn read_narrow_scaled_table(&self, value: Dispatch, cases: u64) -> Option<Vec<u64>> {
        if value.opaque {
            return None;
        }
        let table_base = value.table?;
        let width = value
            .entry_width
            .filter(|width| *width == 1 || *width == 2)?;
        // Indexed by its own width: entry `i` is at `table + i * width`.
        if value.table_scale != Some(u64::from(width)) {
            return None;
        }
        let signed = value.entry_signed?;
        let base = value.added_const?;
        let scale = i128::from(value.entry_scale.unwrap_or(1));
        let width_usize = usize::try_from(width).ok()?;
        let mut targets = Vec::new();
        for ordinal in 0..cases {
            let entry_addr = table_base.checked_add(ordinal.checked_mul(u64::from(width))?)?;
            let raw = readonly_bytes_at(self.memory_context, entry_addr, width_usize)?;
            let unsigned = match (raw, self.little_endian) {
                ([b], _) => u64::from(*b),
                ([a, b], true) => u64::from(u16::from_le_bytes([*a, *b])),
                ([a, b], false) => u64::from(u16::from_be_bytes([*a, *b])),
                _ => return None,
            };
            let entry = if signed {
                let shift = 64 - 8 * width;
                i128::from(((unsigned << shift) as i64) >> shift)
            } else {
                i128::from(unsigned)
            };
            let target = add_signed_base(base, entry.checked_mul(scale)?)?;
            if !self.targets_function(target) {
                return None;
            }
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
        (targets.len() >= 2).then_some(targets)
    }
}

/// CFG-wide facts a dispatch may need, computed once per resolver pass and
/// only when some dispatch block on its own was not enough.
struct DispatchCfgFacts<'a> {
    function: &'a PcodeFunction,
    analysis: fission_pcode_ir::pcode::optimizer::passes::ConditionalConstantAnalysis,
    constants: fission_pcode_ir::pcode::optimizer::passes::ConditionalConstFacts,
    order: fission_pcode_ir::pcode::optimizer::passes::ByteOrder,
    /// Per block, the block its terminating branch's explicit target names.
    branch_target: Vec<Option<usize>>,
    layout: Vec<Option<usize>>,
    predecessors: Vec<Vec<usize>>,
}

impl<'a> DispatchCfgFacts<'a> {
    fn new(
        function: &'a PcodeFunction,
        little_endian: bool,
        callee_saved_ranges: &[(u64, u64, u32)],
    ) -> Option<Self> {
        use fission_pcode_ir::block_cfg::{
            block_terminator_op, build_address_to_index_map, build_layout_fallthrough_map,
            build_predecessor_index_map, build_successor_index_map, resolve_branch_target_index,
        };
        use fission_pcode_ir::pcode::optimizer::passes::{
            AnalysisOutcome, ByteOrder, ConditionalConstConfig, ConditionalConstantAnalysis,
        };
        let order = if little_endian {
            ByteOrder::Little
        } else {
            ByteOrder::Big
        };
        let analysis = ConditionalConstantAnalysis::new(ConditionalConstConfig {
            byte_order: order,
            callee_saved_ranges: callee_saved_ranges.to_vec(),
            ..ConditionalConstConfig::default()
        });
        let constants = analysis.analyze(function);
        if constants.outcome != AnalysisOutcome::Converged {
            return None;
        }
        let address_to_index = build_address_to_index_map(function);
        let layout = build_layout_fallthrough_map(function);
        let successors = build_successor_index_map(function, &address_to_index, &layout);
        let predecessors = build_predecessor_index_map(&successors);
        let branch_target = function
            .blocks
            .iter()
            .enumerate()
            .map(|(idx, block)| {
                let term = block_terminator_op(block)?;
                resolve_branch_target_index(
                    function,
                    &address_to_index,
                    idx,
                    term,
                    term.inputs.first()?,
                )
            })
            .collect();
        Some(Self {
            function,
            analysis,
            constants,
            order,
            branch_target,
            layout,
            predecessors,
        })
    }

    fn constant_at_entry(&self, block_idx: usize, vn: &Varnode) -> Option<u64> {
        self.constants.constant_at_entry(block_idx, vn, self.order)
    }

    /// How many table entries the range check guarding `index` proves can be
    /// read: `n` when the dispatch block is entered for exactly the index
    /// values `0..n`.
    ///
    /// The check is the conditional branch that ends the dispatch block's
    /// only predecessor, one edge into the dispatch and the other elsewhere.
    /// Rather than recognise the flag arithmetic each ISA lifts a compare to,
    /// the condition is *evaluated*: the ops after the predecessor's last
    /// write to the index run from a state holding only the index, once per
    /// value. A check that reads anything else is unknown and proves nothing.
    /// Values `0..=4096` are tried exhaustively and a spread of large and
    /// sign-boundary values after them, so a signed compare (which admits
    /// "negative" indices) is refused rather than read as a bound.
    fn guard_case_count(&self, dispatch_idx: usize, index: VarnodeKey) -> Option<u64> {
        use fission_pcode_ir::block_cfg::block_terminator_op;
        const EXHAUSTIVE: u64 = 4096;
        let [guard_idx] = self.predecessors.get(dispatch_idx)?.as_slice() else {
            return None;
        };
        let guard = self.function.blocks.get(*guard_idx)?;
        let term = block_terminator_op(guard)?;
        if term.opcode != PcodeOpcode::CBranch || term.inputs.len() != 2 {
            return None;
        }
        let term_pos = guard.ops.iter().position(|op| std::ptr::eq(op, term))?;
        let taken = self.branch_target.get(*guard_idx).copied().flatten();
        let fallthrough = self.layout.get(*guard_idx).copied().flatten();
        let dispatch_on_taken = match (
            taken == Some(dispatch_idx),
            fallthrough == Some(dispatch_idx),
        ) {
            (true, false) => true,
            (false, true) => false,
            _ => return None,
        };
        let mut start = guard.ops[..term_pos]
            .iter()
            .rposition(|op| {
                op.output
                    .as_ref()
                    .is_some_and(|out| overlaps(varnode_key(out), index))
            })
            .map_or(0, |last_write| last_write + 1);
        let mut seed = Varnode {
            space_id: index.0,
            offset: index.1,
            size: index.2,
            is_constant: false,
            constant_val: 0,
        };
        // An index the guard block last wrote by widening a narrower value
        // (`x16 = zext(w16 - 0x61)`) holds only what that value can: seeding
        // the wide register freely would hand the compare `0x1_0000_0000`,
        // whose low half passes a 32-bit range check. Seed the value being
        // widened instead, and evaluate from the widening on.
        while let Some(at) = start.checked_sub(1) {
            let widen = &guard.ops[at];
            let widens_seed = matches!(
                widen.opcode,
                PcodeOpcode::IntZExt | PcodeOpcode::IntSExt | PcodeOpcode::Copy
            ) && widen.output.as_ref() == Some(&seed);
            match widen.inputs.as_slice() {
                [source] if widens_seed && !source.is_constant && source.size <= seed.size => {
                    seed = source.clone();
                    start = at;
                }
                _ => break,
            }
        }
        let ops = &guard.ops[start..term_pos];
        let size_mask = if seed.size >= 8 {
            u64::MAX
        } else {
            (1u64 << (8 * seed.size)) - 1
        };
        let mut condition = self.analysis.straight_run(
            self.function,
            ops,
            std::slice::from_ref(&seed),
            &term.inputs[1],
        )?;
        let mut enters_dispatch = |value: u64| -> Option<bool> {
            let cond = condition.value(&[value & size_mask])?;
            Some((cond != 0) == dispatch_on_taken)
        };
        // The values that enter the dispatch must be exactly `0..cases`. A
        // seed narrower than the exhaustive range is tried over its own values
        // only: a byte has no 256, and seeding one would wrap to zero and read
        // as a value past the bound entering the dispatch.
        let mut cases = None;
        for value in 0..=EXHAUSTIVE.min(size_mask) {
            match (enters_dispatch(value)?, cases) {
                (true, None) => {}
                (false, None) => cases = Some(value),
                (true, Some(_)) => return None,
                (false, Some(_)) => {}
            }
        }
        let cases = cases?;
        let high = size_mask >> 1;
        for value in [
            EXHAUSTIVE + 1,
            0xffff,
            0x1_0000,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            0x1_0000_0000,
            high,
            high.wrapping_add(1),
            size_mask,
            size_mask.wrapping_sub(1),
        ] {
            // A sample the seed's width folds back into the range already
            // tried says nothing new.
            let value = value & size_mask;
            if value > EXHAUSTIVE && enters_dispatch(value)? {
                return None;
            }
        }
        (cases >= 2).then_some(cases)
    }
}

/// Wires each `BranchInd` at a key address in `inferred_edges` to the block
/// starting at each of its listed targets, as that block's CFG successors.
///
/// Used internally by the lift's own in-lift table inference (weak: only
/// "the last write to this varnode anywhere decoded so far" is available
/// mid-lift, see [`jump_table_targets_from`]'s doc comment). Also exposed for
/// [`resolve_indirect_branch_targets`]'s caller: that function runs *after* a
/// full decode, with real per-block definitions, and is the one that reliably
/// finds a table's targets -- but finding them and decoding their bytes is
/// not the same as the dispatch actually branching to them. Without also
/// calling this on the result, the target blocks exist (seeded into
/// `additional_decode_entries`, decoded) but are unreachable: nothing
/// connects the `BranchInd` to them, so structuring sees a dead-ended
/// computed jump and every case body after it as orphaned straight-line code.
pub fn attach_inferred_indirect_edges(
    function: &mut PcodeFunction,
    inferred_edges: &BTreeMap<u64, Vec<u64>>,
) {
    if inferred_edges.is_empty() {
        return;
    }

    // First block per start address: a block split inside one instruction
    // (see `split_blocks_at_inner_conditional_exits`) shares its start with
    // the piece before it, and a branch to the address enters the first.
    let mut block_start_to_index = BTreeMap::new();
    for block in &function.blocks {
        block_start_to_index
            .entry(block.start_address)
            .or_insert(block.index);
    }
    let source_to_block_index = function
        .blocks
        .iter()
        .filter_map(|block| {
            block
                .ops
                .iter()
                .rev()
                .find(|op| op.opcode == PcodeOpcode::BranchInd)
                .map(|op| (op.address, block.index))
        })
        .collect::<BTreeMap<_, _>>();

    for (source, targets) in inferred_edges {
        let Some(source_idx) = source_to_block_index.get(source).copied() else {
            continue;
        };
        let Some(block) = function
            .blocks
            .iter_mut()
            .find(|block| block.index == source_idx)
        else {
            continue;
        };
        // The CFG builder wires every `BranchInd` to the function-wide union of
        // indirect targets (it cannot know which dispatch owns which target
        // before the fixed point has run), so a function with two switches
        // gives each dispatcher the other's case bodies as well. A dispatch
        // whose own targets were resolved owns exactly those successors.
        let mut own = Vec::new();
        for target in targets {
            let Some(target_idx) = block_start_to_index.get(target).copied() else {
                continue;
            };
            if !own.contains(&target_idx) {
                own.push(target_idx);
            }
        }
        if !own.is_empty() {
            block.successors = own;
        }
    }
}

/// Re-read every dispatch in `cfg_dependent` on `final_function` with all of
/// `discovered_edges` wired. They stand only together: when the function has
/// an indirect branch that is not in `discovered_edges`, or any of them no
/// longer reads the same, all of them are removed from `discovered_edges`.
/// With no final decode there is no complete CFG to check against, so they
/// are all removed too. Returns the removed sources.
///
/// Removing a dispatch from the map only stops *these* edges being attached.
/// Its targets are still decode entries, and the CFG builder wires every
/// `BranchInd` to the union of those, so the caller must also drop the
/// targets nothing else claims and [`detach_indirect_edges`] the dispatch.
pub fn confirm_cfg_dependent_dispatches(
    final_function: Option<&PcodeFunction>,
    discovered_edges: &mut BTreeMap<u64, Vec<u64>>,
    cfg_dependent: &std::collections::BTreeSet<u64>,
    entry_address: u64,
    bytes: &[u8],
    memory_context: &DecodeMemoryContext,
    little_endian: bool,
) -> std::collections::BTreeSet<u64> {
    confirm_cfg_dependent_dispatches_with_callee_saved(
        final_function,
        discovered_edges,
        cfg_dependent,
        entry_address,
        bytes,
        memory_context,
        little_endian,
        &[],
    )
}

/// Like [`confirm_cfg_dependent_dispatches`], preserving `callee_saved_ranges`
/// across `Call`/`CallInd` during re-confirmation.
#[allow(clippy::too_many_arguments)]
pub fn confirm_cfg_dependent_dispatches_with_callee_saved(
    final_function: Option<&PcodeFunction>,
    discovered_edges: &mut BTreeMap<u64, Vec<u64>>,
    cfg_dependent: &std::collections::BTreeSet<u64>,
    entry_address: u64,
    bytes: &[u8],
    memory_context: &DecodeMemoryContext,
    little_endian: bool,
    callee_saved_ranges: &[(u64, u64, u32)],
) -> std::collections::BTreeSet<u64> {
    if cfg_dependent.is_empty() {
        return std::collections::BTreeSet::new();
    }
    // A constant at a block's entry is the value on every path the CFG shows.
    // An indirect branch whose own targets were not resolved is a path it does
    // not show: the CFG builder wires it to the union of every indirect target
    // in the function, but its real targets may be elsewhere, write the base
    // and loop back. So with one in the function no outside fact holds.
    let confirmed = final_function
        .filter(|function| unresolved_indirect_branches(function, discovered_edges).is_empty())
        .map(|function| {
            let mut complete = function.clone();
            attach_inferred_indirect_edges(&mut complete, discovered_edges);
            resolve_indirect_branch_dispatches_with_callee_saved(
                &complete,
                entry_address,
                bytes,
                memory_context,
                little_endian,
                callee_saved_ranges,
            )
        });
    let as_set = |targets: &[u64]| {
        targets
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
    };
    let every_one_holds = cfg_dependent.iter().all(|source| {
        confirmed
            .as_ref()
            .and_then(|confirmed| confirmed.get(source))
            .zip(discovered_edges.get(source))
            .is_some_and(|(again, found)| as_set(&again.targets) == as_set(found))
    });
    if every_one_holds {
        return std::collections::BTreeSet::new();
    }
    // The check read every table on a CFG carrying all of these edges. Once
    // one of them is wrong its dispatch's targets are unknown, which is the
    // unresolved branch above: the others' entry constants were read on a
    // CFG missing that dispatch's real paths, so none of them holds either.
    for source in cfg_dependent {
        discovered_edges.remove(source);
    }
    cfg_dependent.clone()
}

/// The `BranchInd` sources in `function` whose own targets are not in
/// `resolved`: each is wired to the function-wide union of indirect targets,
/// which says nothing about where it really goes.
pub fn unresolved_indirect_branches(
    function: &PcodeFunction,
    resolved: &BTreeMap<u64, Vec<u64>>,
) -> std::collections::BTreeSet<u64> {
    function
        .blocks
        .iter()
        .filter_map(|block| {
            block
                .ops
                .iter()
                .rev()
                .find(|op| op.opcode == PcodeOpcode::BranchInd)
                .map(|op| op.address)
        })
        .filter(|source| !resolved.contains_key(source))
        .collect()
}

/// Leave the dispatches at `sources` with no successors: their targets are
/// not known, so they must not inherit the function-wide union of indirect
/// targets the CFG builder gives every `BranchInd`.
pub fn detach_indirect_edges(
    function: &mut PcodeFunction,
    sources: &std::collections::BTreeSet<u64>,
) {
    if sources.is_empty() {
        return;
    }
    for block in &mut function.blocks {
        let dispatches = block
            .ops
            .iter()
            .rev()
            .find(|op| op.opcode == PcodeOpcode::BranchInd)
            .is_some_and(|op| sources.contains(&op.address));
        if dispatches {
            block.successors.clear();
        }
    }
}
