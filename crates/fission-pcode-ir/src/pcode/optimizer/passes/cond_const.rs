//! Conditional constant propagation over lifted p-code (research prototype, #1225).
//!
//! # What this is
//!
//! A forward dataflow analysis that propagates exact integer constants along the
//! block CFG while discovering which edges can execute (Wegman–Zadeck style
//! conditional constant propagation). It **publishes facts and rewrites nothing**:
//! it is not part of the default [`PcodeOptimizer`](crate::PcodeOptimizer)
//! pipeline and no consumer is wired to it. See "Status" below.
//!
//! The lifted p-code is not SSA: registers and temporaries are re-defined, and
//! sub-registers overlap. A per-name map would therefore be unsound, so the
//! abstract state is a **byte-granular environment**: `(space, offset) -> u8`,
//! where a missing byte means *unknown*. An entry exists only for a byte whose
//! value is the same on every executable path to that program point.
//!
//! # Lattice
//!
//! Three states, kept apart on purpose:
//!
//! * *not yet visited* — a block with no executable incoming edge yet
//!   (`entry_envs[b] == None`);
//! * *constant* — the byte is present in the environment;
//! * *unknown* — the byte is absent. Live-in storage, storage written by
//!   unsupported operations, and storage clobbered by calls are all unknown.
//!   A live-in is **never** treated as zero and never as unreachable.
//!
//! Join is intersection of equal bytes, so a state only ever shrinks and the
//! worklist terminates; a visit budget bounds it anyway and turns exhaustion
//! into [`AnalysisOutcome::BudgetExhausted`] with all facts discarded.
//!
//! # Soundness contract
//!
//! Facts are consumable only when [`ConditionalConstFacts::outcome`] is
//! [`AnalysisOutcome::Converged`]; every accessor degrades to the conservative
//! answer otherwise (every block executable, every branch unknown).
//!
//! Claims made:
//!
//! * a byte in an entry environment holds that value whenever the block is
//!   entered by an execution from the function entry (block 0);
//! * `AlwaysTaken` / `NeverTaken`: the terminating `CBranch` resolves that way
//!   on every such execution that reaches it;
//! * a block that is not executable is not entered by any such execution.
//!
//! "Unreachable" additionally requires [`ConditionalConstFacts::reachability_complete`]
//! (see [`ConditionalConstFacts::proven_unreachable`]): a function with indirect
//! branches or unresolved direct targets has edges this analysis cannot see, so
//! non-executable blocks may still be reached through them. A consumer must not
//! delete code on the executable-edge result alone.
//!
//! Assumptions, stated rather than hidden:
//!
//! * Only register and unique (temporary) storage is tracked. Which spaces
//!   those are is taken from the function's own numbering evidence
//!   ([`function_unique_space_id`]); with no evidence the analysis reports
//!   [`AnalysisOutcome::Unsupported`].
//! * `STORE` writes RAM, never register or unique storage. When the explicit
//!   space operand of a 3-operand `STORE` names a tracked space, the whole
//!   environment is dropped instead.
//! * Calls, `CALLOTHER` and `INDIRECT` effects are modelled conservatively:
//!   a call or user op drops the whole environment; `INDIRECT` and `LOAD`
//!   outputs become unknown.
//! * Overlapping storage of different widths depends on byte order, so the
//!   order is an explicit input ([`ConditionalConstConfig::byte_order`]) rather
//!   than an assumption.
//! * Operations that can fault (division by zero) produce an unknown output.
//!   Execution does not continue past a fault, so this loses precision only.
//! * Floating point, `MULTIEQUAL`, `PTRADD`/`PTRSUB`, `INSERT`/`EXTRACT`, signed
//!   division and anything wider than 8 bytes yield an unknown output.
//! * A block containing an instruction-local branch (a cmov-style skip or a
//!   bit-scan loop), or whose terminator is not its last control op, is
//!   *opaque*: all its CFG successors are executable and its exit state is
//!   empty. This is conservative, not precise.
//!
//! # Status
//!
//! Analysis-only, opt-in, with no consumer. Per the repository's measurement
//! rule it makes **no decompiler-quality claim**: nothing here was measured on
//! a corpus row. The checks that back the soundness contract are the
//! differential tests in `cond_const/tests.rs` (an independent reference
//! interpreter, with negative controls, and a comparison against the existing
//! optimizer's constant folding).

use std::collections::{BTreeMap, VecDeque};

use super::function_unique_space_id;
use crate::block_cfg::{
    block_terminator_op, build_address_to_index_map, build_layout_fallthrough_map,
    build_successor_index_map, is_instruction_local_branch, resolve_branch_target_index,
};
use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use crate::space::{
    REGISTER_SPACE_ID, RUST_SLEIGH_ALT_REGISTER_SPACE_ID, RUST_SLEIGH_REGISTER_SPACE_ID,
    RUST_SLEIGH_UNIQUE_SPACE_ID, UNIQUE_SPACE_ID,
};

mod straight_run;
#[cfg(test)]
mod tests;

pub use straight_run::StraightRun;

/// Byte order used to place the bytes of a multi-byte value into storage.
///
/// P-code is byte-order neutral until two varnodes of different widths overlap;
/// then it matters which byte of the wider one the narrower one names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    /// Least significant byte at the lowest offset.
    Little,
    /// Most significant byte at the lowest offset.
    Big,
}

/// Knobs for [`ConditionalConstantAnalysis`].
#[derive(Debug, Clone)]
pub struct ConditionalConstConfig {
    /// Byte order of the lifted ISA.
    pub byte_order: ByteOrder,
    /// Maximum number of block transfer evaluations before the analysis gives up.
    pub max_block_visits: usize,
    /// Register byte ranges `(space_id, offset, size)` preserved across
    /// `Call` and `CallInd` by the active calling convention (callee-saved).
    /// Empty (the default) clears the entire environment on every call.
    pub callee_saved_ranges: Vec<(u64, u64, u32)>,
}

impl Default for ConditionalConstConfig {
    fn default() -> Self {
        Self {
            byte_order: ByteOrder::Little,
            max_block_visits: 20_000,
            callee_saved_ranges: Vec::new(),
        }
    }
}

/// Why facts may or may not be consumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnalysisOutcome {
    /// Fixed point reached; facts satisfy the soundness contract.
    Converged,
    /// Visit budget exhausted before a fixed point; facts were discarded.
    BudgetExhausted,
    /// The function is outside the supported subset; facts were not computed.
    Unsupported(&'static str),
}

/// What is known about a block's conditional terminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchFact {
    /// The block does not end in a (supported) conditional branch.
    NotConditional,
    /// The condition is not a known constant.
    Unknown,
    /// The condition is a non-zero constant on every execution.
    AlwaysTaken,
    /// The condition is zero on every execution.
    NeverTaken,
}

/// Work accounting, reported by the differential tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConditionalConstStats {
    /// Block transfer evaluations performed.
    pub block_visits: usize,
    /// Executable out-edges an exit state was joined along.
    pub edges_propagated: usize,
    /// Largest number of known bytes in any block exit state.
    pub max_env_bytes: usize,
}

type ByteKey = (u64, u64);

/// Known bytes at one program point. Absent = unknown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Env(BTreeMap<ByteKey, u8>);

impl Env {
    fn join_from(&mut self, other: &Env) -> bool {
        let before = self.0.len();
        self.0.retain(|key, value| other.0.get(key) == Some(value));
        self.0.len() != before
    }

    fn erase(&mut self, space: u64, offset: u64, size: u32) {
        let end = offset.saturating_add(u64::from(size));
        let doomed: Vec<ByteKey> = self
            .0
            .range((space, offset)..(space, end))
            .map(|(key, _)| *key)
            .collect();
        for key in doomed {
            self.0.remove(&key);
        }
    }
}

/// Published result of one analysis run.
#[derive(Debug, Clone)]
pub struct ConditionalConstFacts {
    /// Whether a fixed point was reached; facts are only meaningful when converged.
    pub outcome: AnalysisOutcome,
    /// `false` when the CFG has edges this analysis cannot enumerate (indirect
    /// branches, unresolved direct targets).
    pub reachability_complete: bool,
    /// Work accounting for this run.
    pub stats: ConditionalConstStats,
    executable: Vec<bool>,
    branch: Vec<BranchFact>,
    entry_envs: Vec<Option<Env>>,
    block_count: usize,
}

impl ConditionalConstFacts {
    fn conservative(block_count: usize, outcome: AnalysisOutcome) -> Self {
        Self {
            outcome,
            reachability_complete: false,
            stats: ConditionalConstStats::default(),
            executable: vec![true; block_count],
            branch: vec![BranchFact::Unknown; block_count],
            entry_envs: vec![None; block_count],
            block_count,
        }
    }

    fn is_converged(&self) -> bool {
        self.outcome == AnalysisOutcome::Converged
    }

    /// Whether some execution from the entry may enter `block`. Conservative
    /// (`true`) unless the analysis converged.
    #[must_use]
    pub fn block_executable(&self, block: usize) -> bool {
        !self.is_converged() || self.executable.get(block).copied().unwrap_or(true)
    }

    /// The conditional-branch fact of `block`, `Unknown` unless converged.
    #[must_use]
    pub fn branch_fact(&self, block: usize) -> BranchFact {
        if !self.is_converged() {
            return BranchFact::Unknown;
        }
        self.branch
            .get(block)
            .copied()
            .unwrap_or(BranchFact::Unknown)
    }

    /// `true` only when `block` is provably never entered: the analysis
    /// converged, found no executable edge into it, and the CFG is complete.
    #[must_use]
    pub fn proven_unreachable(&self, block: usize) -> bool {
        self.is_converged()
            && self.reachability_complete
            && !self.executable.get(block).copied().unwrap_or(true)
    }

    /// The value `vn` holds on entry to `block`, if it is the same constant on
    /// every execution that enters the block. Constant varnodes return their
    /// own value. `None` means unknown, never "zero".
    #[must_use]
    pub fn constant_at_entry(
        &self,
        block: usize,
        vn: &Varnode,
        byte_order: ByteOrder,
    ) -> Option<u64> {
        if vn.is_constant {
            return const_value(vn);
        }
        if !self.is_converged() {
            return None;
        }
        let env = self.entry_envs.get(block)?.as_ref()?;
        read_bytes(env, vn, byte_order)
    }

    /// Number of blocks analysed.
    #[must_use]
    pub fn block_count(&self) -> usize {
        self.block_count
    }

    /// Conditional branches proven constant (always or never taken).
    #[must_use]
    pub fn proven_branch_count(&self) -> usize {
        (0..self.block_count)
            .filter(|&b| {
                matches!(
                    self.branch_fact(b),
                    BranchFact::AlwaysTaken | BranchFact::NeverTaken
                )
            })
            .count()
    }
}

/// The analysis driver.
#[derive(Debug, Clone, Default)]
pub struct ConditionalConstantAnalysis {
    config: ConditionalConstConfig,
}

/// Per-block control-flow summary.
struct BlockShape {
    /// Executable-regardless successor set (all CFG successors).
    successors: Vec<usize>,
    /// Block contains control flow this analysis does not model.
    opaque: bool,
    /// `(taken, fallthrough, condition)` for a plain 2-operand terminating `CBranch`.
    conditional: Option<(Option<usize>, Option<usize>, Varnode)>,
}

impl ConditionalConstantAnalysis {
    /// An analysis with the given configuration.
    #[must_use]
    pub fn new(config: ConditionalConstConfig) -> Self {
        Self { config }
    }

    /// Analyse `func` without modifying it.
    #[must_use]
    pub fn analyze(&self, func: &PcodeFunction) -> ConditionalConstFacts {
        let n = func.blocks.len();
        if n == 0 {
            return ConditionalConstFacts {
                reachability_complete: true,
                ..ConditionalConstFacts::conservative(0, AnalysisOutcome::Converged)
            };
        }
        if func.validate().is_err() {
            return ConditionalConstFacts::conservative(
                n,
                AnalysisOutcome::Unsupported("structurally invalid p-code"),
            );
        }
        let Some(unique_space) = function_unique_space_id(func) else {
            return ConditionalConstFacts::conservative(
                n,
                AnalysisOutcome::Unsupported("no address-space numbering evidence"),
            );
        };
        let tracked = TrackedSpaces::for_unique_space(unique_space);

        // Blocks sharing a `start_address` (e.g. intra-instruction `rep` loops)
        // have unambiguous explicit `successors`, but any branch resolving by
        // address into a duplicate start could pick the wrong sibling, so those
        // blocks stay conservatively opaque rather than aborting the entire
        // function's analysis.
        let mut start_counts: BTreeMap<u64, usize> = BTreeMap::new();
        for block in &func.blocks {
            *start_counts.entry(block.start_address).or_default() += 1;
        }
        let duplicate_starts: std::collections::BTreeSet<u64> = start_counts
            .into_iter()
            .filter_map(|(addr, count)| (count > 1).then_some(addr))
            .collect();

        let address_to_index = build_address_to_index_map(func);
        let layout = build_layout_fallthrough_map(func);
        let successor_map = build_successor_index_map(func, &address_to_index, &layout);

        let mut reachability_complete = true;
        let shapes: Vec<BlockShape> = func
            .blocks
            .iter()
            .enumerate()
            .map(|(idx, block)| {
                block_shape(
                    func,
                    idx,
                    block,
                    &address_to_index,
                    &layout,
                    &successor_map[idx],
                    &duplicate_starts,
                    &mut reachability_complete,
                )
            })
            .collect();

        let mut entry_envs: Vec<Option<Env>> = vec![None; n];
        let mut executable = vec![false; n];
        let mut branch = vec![BranchFact::NotConditional; n];
        let mut stats = ConditionalConstStats::default();
        let mut worklist: VecDeque<usize> = VecDeque::new();
        let mut queued = vec![false; n];

        entry_envs[0] = Some(Env::default());
        executable[0] = true;
        worklist.push_back(0);
        queued[0] = true;

        while let Some(idx) = worklist.pop_front() {
            queued[idx] = false;
            stats.block_visits += 1;
            if stats.block_visits > self.config.max_block_visits {
                let mut facts =
                    ConditionalConstFacts::conservative(n, AnalysisOutcome::BudgetExhausted);
                facts.stats = stats;
                return facts;
            }

            let shape = &shapes[idx];
            let mut env = entry_envs[idx].clone().unwrap_or_default();
            let successors: Vec<usize> = if shape.opaque {
                env = Env::default();
                branch[idx] = if shape.conditional.is_some() {
                    BranchFact::Unknown
                } else {
                    BranchFact::NotConditional
                };
                shape.successors.clone()
            } else {
                for op in &func.blocks[idx].ops {
                    self.transfer(&mut env, op, &tracked);
                }
                match &shape.conditional {
                    None => {
                        branch[idx] = BranchFact::NotConditional;
                        shape.successors.clone()
                    }
                    Some((taken, fall, cond)) => {
                        match read_bytes(&env, cond, self.config.byte_order) {
                            Some(0) => {
                                branch[idx] = BranchFact::NeverTaken;
                                fall.iter().copied().collect()
                            }
                            Some(_) => {
                                branch[idx] = BranchFact::AlwaysTaken;
                                taken.iter().copied().collect()
                            }
                            None => {
                                branch[idx] = BranchFact::Unknown;
                                shape.successors.clone()
                            }
                        }
                    }
                }
            };
            stats.max_env_bytes = stats.max_env_bytes.max(env.0.len());

            for succ in successors {
                stats.edges_propagated += 1;
                let changed = match &mut entry_envs[succ] {
                    slot @ None => {
                        *slot = Some(env.clone());
                        true
                    }
                    Some(existing) => existing.join_from(&env),
                };
                let newly_executable = !executable[succ];
                executable[succ] = true;
                if (changed || newly_executable) && !queued[succ] {
                    queued[succ] = true;
                    worklist.push_back(succ);
                }
            }
        }

        ConditionalConstFacts {
            outcome: AnalysisOutcome::Converged,
            reachability_complete,
            stats,
            executable,
            branch,
            entry_envs,
            block_count: n,
        }
    }

    /// The value `query` holds after `ops` run from a state in which only
    /// `seed` is known, evaluated with this analysis's own transfer function.
    ///
    /// `func` supplies the address-space numbering (as for [`Self::analyze`]);
    /// `ops` are usually a tail of one of its blocks. Everything not seeded is
    /// unknown, so a `None` means the answer depends on something the seed does
    /// not fix -- never "zero". The run must be straight-line: a branch inside
    /// it (an instruction-local `CBranch` skipping a conditional instruction's
    /// writes, a Thumb `IT` block) would make some writes conditional, and
    /// applying them unconditionally answers for a path that may not run, so
    /// any control op makes the answer `None`.
    ///
    /// This is how a caller asks a branch condition "what are you for this
    /// input?" without pattern-matching the flag arithmetic each ISA lifts a
    /// compare to: seed the compared register, evaluate, read the condition.
    #[must_use]
    pub fn value_after_ops(
        &self,
        func: &PcodeFunction,
        ops: &[PcodeOp],
        seed: &[(Varnode, u64)],
        query: &Varnode,
    ) -> Option<u64> {
        let (seeds, values): (Vec<_>, Vec<_>) = seed.iter().cloned().unzip();
        self.straight_run(func, ops, &seeds, query)?.value(&values)
    }

    /// [`Self::value_after_ops`] read once for many seed values: the ops that
    /// `query` rests on, or `None` when no value of `seeds` gives an answer.
    #[must_use]
    pub fn straight_run(
        &self,
        func: &PcodeFunction,
        ops: &[PcodeOp],
        seeds: &[Varnode],
        query: &Varnode,
    ) -> Option<StraightRun> {
        let tracked = TrackedSpaces::for_unique_space(function_unique_space_id(func)?);
        StraightRun::new(ops, seeds, query, &tracked, self.config.byte_order)
    }

    fn transfer(&self, env: &mut Env, op: &PcodeOp, tracked: &TrackedSpaces) {
        let order = self.config.byte_order;
        match op.opcode {
            PcodeOpcode::Call | PcodeOpcode::CallInd => {
                if self.config.callee_saved_ranges.is_empty() {
                    env.0.clear();
                } else {
                    env.0.retain(|&(space, offset), _| {
                        self.config.callee_saved_ranges.iter().any(|&(s, off, sz)| {
                            space == s
                                && offset >= off
                                && offset < off.saturating_add(u64::from(sz))
                        })
                    });
                }
                return;
            }
            PcodeOpcode::CallOther => {
                // User ops may write any tracked storage.
                env.0.clear();
                return;
            }
            PcodeOpcode::Store => {
                if op.inputs.len() == 3
                    && op.inputs[0].is_constant
                    && tracked.contains(op.inputs[0].constant_val as u64)
                {
                    env.0.clear();
                }
                return;
            }
            PcodeOpcode::Branch
            | PcodeOpcode::CBranch
            | PcodeOpcode::BranchInd
            | PcodeOpcode::Return => return,
            _ => {}
        }

        let Some(out) = &op.output else { return };
        if out.is_constant || !tracked.contains(out.space_id) {
            return;
        }

        let value = self.evaluate(env, op, order);
        env.erase(out.space_id, out.offset, out.size);
        if let Some(value) = value {
            write_bytes(env, out, value, order);
        }
    }

    /// The constant `op` computes in `env`, or `None` if unknown or unsupported.
    fn evaluate(&self, env: &Env, op: &PcodeOp, order: ByteOrder) -> Option<u64> {
        let out = op.output.as_ref()?;
        if !(1..=8).contains(&out.size) {
            return None;
        }
        let mut ins = Vec::with_capacity(op.inputs.len());
        for input in &op.inputs {
            if !(1..=8).contains(&input.size) {
                return None;
            }
            let value = if input.is_constant {
                const_value(input)?
            } else {
                read_bytes(env, input, order)?
            };
            ins.push((value, input.size));
        }
        eval_pure(op.opcode, &ins, out.size)
    }
}

/// The register and unique spaces of one numbering scheme.
pub(super) struct TrackedSpaces {
    spaces: [Option<u64>; 3],
}

impl TrackedSpaces {
    pub(super) fn for_unique_space(unique_space: u64) -> Self {
        let spaces = if unique_space == RUST_SLEIGH_UNIQUE_SPACE_ID {
            [
                Some(RUST_SLEIGH_UNIQUE_SPACE_ID),
                Some(RUST_SLEIGH_REGISTER_SPACE_ID),
                Some(RUST_SLEIGH_ALT_REGISTER_SPACE_ID),
            ]
        } else {
            debug_assert_eq!(unique_space, UNIQUE_SPACE_ID);
            [Some(UNIQUE_SPACE_ID), Some(REGISTER_SPACE_ID), None]
        };
        Self { spaces }
    }

    pub(super) fn contains(&self, space_id: u64) -> bool {
        self.spaces.contains(&Some(space_id))
    }
}

fn block_shape(
    func: &PcodeFunction,
    idx: usize,
    block: &PcodeBasicBlock,
    address_to_index: &rustc_hash::FxHashMap<u64, usize>,
    layout: &[Option<usize>],
    successors: &[usize],
    duplicate_starts: &std::collections::BTreeSet<u64>,
    reachability_complete: &mut bool,
) -> BlockShape {
    let terminator = block_terminator_op(block);
    let terminator_idx =
        terminator.and_then(|t| block.ops.iter().position(|op| std::ptr::eq(op, t)));

    let has_local_branch = block.ops.iter().enumerate().any(|(op_idx, op)| {
        matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
            && is_instruction_local_branch(block, op_idx, op)
    });
    let terminator_is_last = terminator_idx.is_none_or(|t| t + 1 == block.ops.len());
    let targets_duplicate_start = !duplicate_starts.is_empty()
        && terminator.is_some_and(|term| {
            matches!(term.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
                && term
                    .inputs
                    .first()
                    .and_then(|input| {
                        resolve_branch_target_index(func, address_to_index, idx, term, input)
                    })
                    .is_some_and(|target_idx| {
                        duplicate_starts.contains(&func.blocks[target_idx].start_address)
                    })
        });
    let opaque = has_local_branch || !terminator_is_last || targets_duplicate_start;

    let mut conditional = None;
    if let Some(term) = terminator {
        match term.opcode {
            PcodeOpcode::BranchInd => *reachability_complete = false,
            PcodeOpcode::Branch | PcodeOpcode::CBranch => {
                let target = term.inputs.first().and_then(|input| {
                    resolve_branch_target_index(func, address_to_index, idx, term, input)
                });
                if target.is_none() {
                    *reachability_complete = false;
                }
                if term.opcode == PcodeOpcode::CBranch && term.inputs.len() == 2 {
                    conditional = Some((target, layout[idx], term.inputs[1].clone()));
                }
            }
            _ => {}
        }
    }

    BlockShape {
        successors: successors.to_vec(),
        opaque,
        conditional,
    }
}

pub(super) fn mask(size: u32) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * size)) - 1
    }
}

pub(super) fn const_value(vn: &Varnode) -> Option<u64> {
    (1..=8)
        .contains(&vn.size)
        .then(|| (vn.constant_val as u64) & mask(vn.size))
}

pub(super) fn byte_position(index: u32, size: u32, order: ByteOrder) -> u64 {
    match order {
        ByteOrder::Little => u64::from(index),
        ByteOrder::Big => u64::from(size - 1 - index),
    }
}

/// Read `vn` from `env`; `None` unless every byte is known.
fn read_bytes(env: &Env, vn: &Varnode, order: ByteOrder) -> Option<u64> {
    if vn.is_constant {
        return const_value(vn);
    }
    if !(1..=8).contains(&vn.size) {
        return None;
    }
    let mut value = 0u64;
    for index in 0..vn.size {
        let offset = vn
            .offset
            .checked_add(byte_position(index, vn.size, order))?;
        let byte = *env.0.get(&(vn.space_id, offset))?;
        value |= u64::from(byte) << (8 * index);
    }
    Some(value)
}

fn write_bytes(env: &mut Env, vn: &Varnode, value: u64, order: ByteOrder) {
    for index in 0..vn.size {
        let Some(offset) = vn.offset.checked_add(byte_position(index, vn.size, order)) else {
            continue;
        };
        env.0
            .insert((vn.space_id, offset), (value >> (8 * index)) as u8);
    }
}

fn sext(value: u64, size: u32) -> i64 {
    if size >= 8 {
        value as i64
    } else {
        let shift = 64 - 8 * size;
        ((value << shift) as i64) >> shift
    }
}

/// Evaluate a pure integer operation over exact operand values.
///
/// `ins` are `(value, byte size)` with `value` already truncated to its size.
/// Returns `None` for unsupported opcodes, mismatched widths, and faulting
/// inputs. Shift counts at or beyond the operand width saturate (logical:
/// zero, arithmetic: sign fill) rather than wrapping.
pub(super) fn eval_pure(opcode: PcodeOpcode, ins: &[(u64, u32)], out_size: u32) -> Option<u64> {
    use PcodeOpcode::*;
    let m = mask(out_size);
    let bits = 8 * out_size;

    let same_width_binary = |ins: &[(u64, u32)]| {
        (ins.len() == 2 && ins[0].1 == ins[1].1 && ins[0].1 == out_size)
            .then(|| (ins[0].0, ins[1].0))
    };
    let bool_out_binary = |ins: &[(u64, u32)]| {
        (ins.len() == 2 && ins[0].1 == ins[1].1 && out_size == 1)
            .then(|| (ins[0].0, ins[1].0, ins[0].1))
    };

    match opcode {
        Copy => (ins.len() == 1 && ins[0].1 == out_size).then(|| ins[0].0),
        IntZExt => (ins.len() == 1 && ins[0].1 < out_size).then(|| ins[0].0),
        IntSExt => {
            (ins.len() == 1 && ins[0].1 < out_size).then(|| (sext(ins[0].0, ins[0].1) as u64) & m)
        }
        IntAdd => same_width_binary(ins).map(|(a, b)| a.wrapping_add(b) & m),
        IntSub => same_width_binary(ins).map(|(a, b)| a.wrapping_sub(b) & m),
        IntMult => same_width_binary(ins).map(|(a, b)| a.wrapping_mul(b) & m),
        IntAnd => same_width_binary(ins).map(|(a, b)| a & b),
        IntOr => same_width_binary(ins).map(|(a, b)| a | b),
        IntXor => same_width_binary(ins).map(|(a, b)| a ^ b),
        IntNegate => (ins.len() == 1 && ins[0].1 == out_size).then(|| !ins[0].0 & m),
        Int2Comp => (ins.len() == 1 && ins[0].1 == out_size).then(|| ins[0].0.wrapping_neg() & m),
        IntDiv => same_width_binary(ins).and_then(|(a, b)| (b != 0).then(|| a / b)),
        IntRem => same_width_binary(ins).and_then(|(a, b)| (b != 0).then(|| a % b)),
        IntLeft | IntRight | IntSRight => {
            if ins.len() != 2 || ins[0].1 != out_size {
                return None;
            }
            let (value, count) = (ins[0].0, ins[1].0);
            Some(match opcode {
                IntLeft => {
                    if count >= u64::from(bits) {
                        0
                    } else {
                        (value << count) & m
                    }
                }
                IntRight => {
                    if count >= u64::from(bits) {
                        0
                    } else {
                        value >> count
                    }
                }
                _ => {
                    let signed = sext(value, out_size);
                    if count >= u64::from(bits) {
                        if signed < 0 { m } else { 0 }
                    } else {
                        ((signed >> count) as u64) & m
                    }
                }
            })
        }
        IntEqual => bool_out_binary(ins).map(|(a, b, _)| u64::from(a == b)),
        IntNotEqual => bool_out_binary(ins).map(|(a, b, _)| u64::from(a != b)),
        IntLess => bool_out_binary(ins).map(|(a, b, _)| u64::from(a < b)),
        IntLessEqual => bool_out_binary(ins).map(|(a, b, _)| u64::from(a <= b)),
        IntSLess => bool_out_binary(ins).map(|(a, b, s)| u64::from(sext(a, s) < sext(b, s))),
        IntSLessEqual => bool_out_binary(ins).map(|(a, b, s)| u64::from(sext(a, s) <= sext(b, s))),
        IntCarry => bool_out_binary(ins)
            .map(|(a, b, s)| u64::from(u128::from(a) + u128::from(b) > u128::from(mask(s)))),
        IntSCarry => bool_out_binary(ins).map(|(a, b, s)| {
            let sum = i128::from(sext(a, s)) + i128::from(sext(b, s));
            u64::from(sum != i128::from(sext(sum as u64 & mask(s), s)))
        }),
        IntSBorrow => bool_out_binary(ins).map(|(a, b, s)| {
            let diff = i128::from(sext(a, s)) - i128::from(sext(b, s));
            u64::from(diff != i128::from(sext(diff as u64 & mask(s), s)))
        }),
        BoolNegate => (ins.len() == 1 && ins[0].1 == 1 && out_size == 1).then(|| ins[0].0 ^ 1),
        BoolAnd | BoolOr | BoolXor => {
            let (a, b, _) = bool_out_binary(ins)?;
            if ins[0].1 != 1 {
                return None;
            }
            Some(match opcode {
                BoolAnd => a & b,
                BoolOr => a | b,
                _ => a ^ b,
            })
        }
        SubPiece => {
            if ins.len() != 2 || ins[1].0 >= u64::from(ins[0].1) {
                return None;
            }
            let dropped = ins[1].0 as u32;
            (dropped + out_size <= ins[0].1).then(|| (ins[0].0 >> (8 * dropped)) & m)
        }
        Piece => {
            if ins.len() != 2 || ins[0].1 + ins[1].1 != out_size {
                return None;
            }
            Some((ins[0].0 << (8 * ins[1].1)) | ins[1].0)
        }
        PopCount => (ins.len() == 1).then(|| u64::from(ins[0].0.count_ones())),
        _ => None,
    }
}

/// Entry point used by [`tests`] to reach the evaluator without the driver.
#[cfg(test)]
pub(crate) fn eval_pure_for_tests(
    opcode: PcodeOpcode,
    ins: &[(u64, u32)],
    out_size: u32,
) -> Option<u64> {
    eval_pure(opcode, ins, out_size)
}
