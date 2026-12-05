//! Dynamic analysis: watch a run without paying for what nobody watches.
//!
//! # Where the instrumentation is decided
//!
//! QEMU's TCG plugins settle this at *translation* time: a plugin sees each
//! block once, when it is compiled, and asks for callbacks only on the
//! instructions it cares about. A block nobody asked about compiles to exactly
//! the code it would have compiled to with no plugin loaded. This module works
//! the same way, for the same reason -- there is no interpreter here, so an
//! "if observing" branch per instruction would live inside the hot compiled
//! code forever.
//!
//! The consequence is [`ObserveMask`]: the union of what every registered
//! observer wants, read once per block by the compiler. Changing it has to
//! flush the block cache ([`crate::block_cache::BlockCache::flush_all`]), because
//! blocks compiled earlier carry the older decision.
//!
//! # What an observer is handed
//!
//! Plain values, never the emulator. A callback that could reach back into
//! `Emulator` would alias the `&mut` the callback was reached through, which
//! is live at every hook site.
//! Anything an observer needs is read at the hook site and passed in --
//! syscall arguments, for instance, are pulled from the ABI's registers by the
//! syscall hook rather than by the observer.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// Which callbacks any observer has asked for.
///
/// `syscall` and `hle` are not here: those hooks are host-side already (the OS
/// layer handles them outside compiled code), so they cost nothing to leave
/// on and every observer gets them.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ObserveMask {
    /// Called once on entry to each translation block.
    pub block: bool,
    /// Called once per guest instruction. Much more expensive than `block`;
    /// coverage does not need it.
    pub insn: bool,
    /// Called on each RAM read and write.
    pub mem: bool,
    /// Called on each indirect call and indirect jump, with its target.
    pub indirect: bool,
    /// Called on each integer comparison p-code op (`INT_EQUAL`,
    /// `INT_NOTEQUAL`, `INT_LESS`, `INT_SLESS`, `INT_LESSEQUAL`,
    /// `INT_SLESSEQUAL`, `INT_SBORROW`) up to eight bytes wide, with both
    /// operands: what a fuzzer's input-to-state stage looks for in its input.
    /// At the p-code level, so one hook serves every ISA: x86's `CMP` sets
    /// `CF` with `INT_LESS` of the original operands, a MIPS `BEQ` is an
    /// `INT_EQUAL`.
    pub cmp: bool,
}

impl ObserveMask {
    pub const NONE: Self = Self {
        block: false,
        insn: false,
        mem: false,
        indirect: false,
        cmp: false,
    };

    pub fn cmp() -> Self {
        Self {
            cmp: true,
            ..Self::NONE
        }
    }

    pub fn block() -> Self {
        Self {
            block: true,
            ..Self::NONE
        }
    }

    pub fn indirect() -> Self {
        Self {
            indirect: true,
            ..Self::NONE
        }
    }

    pub fn any(&self) -> bool {
        self.block || self.insn || self.mem || self.indirect || self.cmp
    }

    pub fn union(self, other: Self) -> Self {
        Self {
            block: self.block || other.block,
            insn: self.insn || other.insn,
            mem: self.mem || other.mem,
            indirect: self.indirect || other.indirect,
            cmp: self.cmp || other.cmp,
        }
    }
}

/// What the per-byte shadow layer carries, if anything.
///
/// Shadow propagation after every op used to be unconditional, so every
/// arithmetic op in every run paid a lookup of two empty shadow bytes. Same
/// decision as [`ObserveMask`]: a run that wants none pays for none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShadowMode {
    /// No shadow at all.
    #[default]
    Off,
    /// Per-byte labels, unioned when values combine. No solver: a label says
    /// *that* a byte derives from a source, not what expression produced it.
    Taint,
    /// Full symbolic expressions -- what the concolic explorer needs, and far
    /// more than taint needs.
    Symbolic,
}

impl ShadowMode {
    pub fn is_on(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// Most bytes read at an indirect transfer's target.
pub const INDIRECT_TARGET_WINDOW: usize = 16;

/// How an indirect transfer left its instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IndirectKind {
    /// p-code `CALLIND`.
    Call,
    /// p-code `BRANCHIND`. A `RETURN` is not reported.
    Jump,
}

/// One indirect call or jump, as it happened.
///
/// The bytes are read when the transfer runs, because the guest may rewrite
/// either end afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndirectTransfer {
    pub kind: IndirectKind,
    pub thread: u64,
    /// Address of the transferring instruction.
    pub site: u64,
    /// That instruction's bytes; empty if they could not be read.
    pub site_bytes: Vec<u8>,
    /// Where control went.
    pub target: u64,
    /// Up to [`INDIRECT_TARGET_WINDOW`] readable bytes at `target`; empty when
    /// nothing is readable there, as for a host-emulated import.
    pub target_bytes: Vec<u8>,
    /// The decoder's context override when the site was decoded.
    pub decode_context: Option<fission_sleigh::runtime::PackedContextOverride>,
}

/// Default upper bound on per-instruction / per-revision coverage records so
/// long-running sandbox sessions stay bounded in memory while flagging truncation.
pub const DEFAULT_COVERAGE_RECORD_LIMIT: usize = 100_000;

/// Granularity / cost trade-off used by [`Coverage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageMode {
    /// Default fast path: instruments block entries only (`ObserveMask::block()`).
    /// Reports translated and entered-block upper bounds with an explicit note
    /// that per-instruction retirement data is not collected in this mode.
    #[default]
    BlockEntry,
    /// Opt-in exact instruction observation (`ObserveMask::block() | ObserveMask::insn()`).
    /// Tracks translated, entered-block, attempted, retired, and faulted
    /// instructions separately per [`CodeRevisionId`].
    ExactInstruction,
}

/// Stable identity of a translated basic block version across retranslations
/// and mapping-epoch changes at the same virtual address.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct CodeRevisionId {
    pub entry_pc: u64,
    pub mapping_epoch: u64,
    pub translation_revision: u64,
    pub code_hash: u64,
}

impl CodeRevisionId {
    pub const fn untracked(entry_pc: u64, mapping_epoch: u64) -> Self {
        Self {
            entry_pc,
            mapping_epoch,
            translation_revision: 0,
            code_hash: 0,
        }
    }
}

/// Translated shape and entry count retained per [`CodeRevisionId`] so later
/// retranslations at the same address never overwrite earlier observations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslatedBlockRecord {
    pub revision: CodeRevisionId,
    pub insns: Vec<(u64, u32)>,
    pub block_entries: u64,
}

/// Per-instruction observation key qualified by [`CodeRevisionId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InsnRevisionKey {
    pub pc: u64,
    pub len: u32,
    pub revision: CodeRevisionId,
}

/// One watcher of a run.
///
/// Every method has a default, so an observer implements only the events it
/// wants -- but [`Observer::interest`] must still name them, or the compiler
/// never emits the calls.
pub trait Observer: Send {
    /// What this observer wants instrumented. Read when it is registered.
    fn interest(&self) -> ObserveMask {
        ObserveMask::NONE
    }

    /// A block was compiled: `insns` is `(pc, len)` per guest instruction.
    ///
    /// Fires once per block, whatever the mask says, because translation is
    /// already a slow path and the block's shape is what most observers need
    /// in order to interpret the cheap events that follow.
    fn on_translate(&mut self, _entry_pc: u64, _insns: &[(u64, u32)]) {}

    /// Revision-qualified translation callback. Default delegates to [`Self::on_translate`].
    fn on_translate_revision(&mut self, revision: CodeRevisionId, insns: &[(u64, u32)]) {
        self.on_translate(revision.entry_pc, insns);
    }

    fn on_block(&mut self, _pc: u64) {}

    /// Revision-qualified block entry callback. Default delegates to [`Self::on_block`].
    fn on_block_revision(&mut self, revision: CodeRevisionId) {
        self.on_block(revision.entry_pc);
    }

    fn on_insn(&mut self, _pc: u64) {}

    /// Revision-qualified instruction-attempt callback emitted right before a
    /// guest instruction begins executing. Default delegates to [`Self::on_insn`].
    fn on_insn_attempt(&mut self, _revision: CodeRevisionId, pc: u64, _len: u32) {
        self.on_insn(pc);
    }

    /// Emitted once a previously attempted guest instruction completes without
    /// raising a synchronous architectural/memory fault.
    fn on_insn_retire(&mut self, _revision: CodeRevisionId, _pc: u64, _len: u32) {}

    /// Emitted when an attempted guest instruction faults instead of retiring.
    fn on_insn_fault(&mut self, _revision: CodeRevisionId, _pc: u64, _len: u32) {}

    fn on_mem(&mut self, _addr: u64, _size: u32, _write: bool, _value: u64) {}

    /// An integer comparison of `size` bytes at `pc` is about to run on `a`
    /// and `b` (its first and second operands, zero-extended). See
    /// [`ObserveMask::cmp`].
    fn on_cmp(&mut self, _pc: u64, _size: u32, _a: u64, _b: u64) {}

    fn on_indirect_transfer(&mut self, _transfer: &IndirectTransfer) {}

    /// A guest syscall, with the ABI's argument registers already read.
    ///
    /// The OS layer calls [`Observer::on_syscall_detailed`] when it can name
    /// the call; that default forwards here, so an observer that only wants
    /// numbers implements this one and gets both.
    fn on_syscall(&mut self, _pc: u64, _number: u64, _args: &[u64; 6]) {}

    /// The same call, with its arguments read the way its ABI says to.
    ///
    /// Pointer arguments are resolved here, at call time, because the buffer
    /// they point at is the guest's to reuse the moment the call returns.
    fn on_syscall_detailed(
        &mut self,
        pc: u64,
        number: u64,
        _name: Option<&'static str>,
        args: &[u64; 6],
        _detail: Vec<SyscallArg>,
    ) {
        self.on_syscall(pc, number, args);
    }

    /// A structured syscall attempt, emitted before dispatch including for
    /// unmapped raw syscall numbers.
    fn on_syscall_attempt(&mut self, attempt: &SyscallAttempt) {
        self.on_syscall_detailed(
            attempt.pc,
            attempt.canonical_number.unwrap_or(attempt.raw_number),
            attempt.name,
            &attempt.args,
            attempt.detail.clone(),
        );
    }

    /// Completion outcome correlated to a prior [`Self::on_syscall_attempt`] by
    /// `event_id` and `task_id`.
    fn on_syscall_complete(&mut self, _event_id: u64, _task_id: u64, _outcome: &CallOutcome) {}

    /// A high-level-emulation stub stood in for a real call.
    fn on_hle(&mut self, _pc: u64, _name: &str) {}

    /// A structured HLE dispatch attempt captured before running the stub.
    fn on_hle_attempt(&mut self, attempt: &HleAttempt) {
        self.on_hle(attempt.pc, &attempt.name);
    }

    /// Completion outcome correlated to a prior [`Self::on_hle_attempt`] by
    /// `event_id` and `task_id`.
    fn on_hle_complete(&mut self, _event_id: u64, _task_id: u64, _outcome: &CallOutcome) {}

    fn as_any(&self) -> &dyn std::any::Any;

    /// The observer as `Any`, mutably, for an owner that keeps its state in
    /// the observer and reads it back through
    /// [`crate::core::Emulator::observers_mut`]. `None` unless implemented.
    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        None
    }
}

/// Observation of translated, entered-block, attempted, faulted, and retired code.
///
/// In [`CoverageMode::BlockEntry`] (default), only block entries are
/// instrumented so overhead stays near zero; per-instruction queries distinguish
/// translated and entered-block upper bounds while leaving retired/attempted
/// instruction sets unavailable (`None`). In [`CoverageMode::ExactInstruction`],
/// instruction attempts, faults, and retirements are tracked per [`CodeRevisionId`]
/// so an early exit, halt, or fault inside a block never attributes unexecuted
/// tail instructions as retired, and retranslating the same VA preserves
/// earlier code revisions.
#[derive(Debug)]
pub struct Coverage {
    /// Legacy aggregate block entry PC → times entered.
    pub blocks: BTreeMap<u64, u64>,
    /// Legacy latest translated block shape keyed by entry PC.
    pub block_insns: BTreeMap<u64, Vec<(u64, u32)>>,
    /// Observation granularity mode (`BlockEntry` vs `ExactInstruction`).
    pub mode: CoverageMode,
    /// Per-revision translated shapes and entry counts (never overwritten on retranslation).
    pub block_revisions: BTreeMap<CodeRevisionId, TranslatedBlockRecord>,
    /// Per-(pc, revision) attempted instruction counts (`ExactInstruction` mode).
    pub attempted_revisions: BTreeMap<InsnRevisionKey, u64>,
    /// Per-(pc, revision) retired instruction counts (`ExactInstruction` mode).
    pub retired_revisions: BTreeMap<InsnRevisionKey, u64>,
    /// Per-(pc, revision) faulted (unretired) instruction counts (`ExactInstruction` mode).
    pub faulted_revisions: BTreeMap<InsnRevisionKey, u64>,
    /// Cap on distinct revision-keyed records retained across maps.
    pub max_records: usize,
    /// True once any map hits [`Self::max_records`] and new keys are omitted.
    pub truncated: bool,
    /// Count of distinct/new event insertions omitted due to [`Self::max_records`].
    pub dropped_records: u64,
    latest_revision_by_pc: HashMap<u64, CodeRevisionId>,
    synthetic_revision_seq: u64,
}

impl Default for Coverage {
    fn default() -> Self {
        Self::with_mode(CoverageMode::BlockEntry)
    }
}

impl Coverage {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct an opt-in exact instruction observer distinguishing attempted,
    /// faulted, and retired instructions per [`CodeRevisionId`].
    pub fn exact() -> Self {
        Self::with_mode(CoverageMode::ExactInstruction)
    }

    pub fn with_mode(mode: CoverageMode) -> Self {
        Self {
            blocks: BTreeMap::new(),
            block_insns: BTreeMap::new(),
            mode,
            block_revisions: BTreeMap::new(),
            attempted_revisions: BTreeMap::new(),
            retired_revisions: BTreeMap::new(),
            faulted_revisions: BTreeMap::new(),
            max_records: DEFAULT_COVERAGE_RECORD_LIMIT,
            truncated: false,
            dropped_records: 0,
            latest_revision_by_pc: HashMap::new(),
            synthetic_revision_seq: 1,
        }
    }

    pub fn with_limit(mut self, max_records: usize) -> Self {
        self.max_records = max_records.max(1);
        self
    }

    pub fn mode(&self) -> CoverageMode {
        self.mode
    }

    pub fn retirement_data_available(&self) -> bool {
        self.mode == CoverageMode::ExactInstruction
    }

    pub fn scope_note(&self) -> &'static str {
        match self.mode {
            CoverageMode::BlockEntry => {
                "Block-entry coverage mode: counts whole translated blocks upon entry as a coarse upper bound; per-instruction retirement data is unavailable (early block fault/halt may overstate executed instructions). Absence of an observed event does not prove code is unreachable."
            }
            CoverageMode::ExactInstruction => {
                "Exact instruction retirement mode: separates translated, entered-block, attempted, faulted, and retired instructions per code revision. Absence of an observed event does not prove code is unreachable."
            }
        }
    }

    fn total_stored_records(&self) -> usize {
        self.block_revisions.len()
            + self.attempted_revisions.len()
            + self.retired_revisions.len()
            + self.faulted_revisions.len()
    }

    fn can_insert_record(&mut self) -> bool {
        if self.total_stored_records() < self.max_records {
            true
        } else {
            self.truncated = true;
            self.dropped_records = self.dropped_records.saturating_add(1);
            false
        }
    }

    /// All distinct `(pc, len, revision)` entries translated during the run.
    pub fn translated_instructions(&self) -> Vec<InsnRevisionKey> {
        let mut out = Vec::new();
        for (rev, rec) in &self.block_revisions {
            for &(pc, len) in &rec.insns {
                out.push(InsnRevisionKey {
                    pc,
                    len,
                    revision: *rev,
                });
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// All `(pc, len, revision)` entries belonging to translated blocks that were
    /// entered at least once (coarse upper bound; preserves earlier revisions).
    pub fn entered_block_instructions(&self) -> Vec<InsnRevisionKey> {
        let mut out = Vec::new();
        for (rev, rec) in &self.block_revisions {
            if rec.block_entries > 0 {
                for &(pc, len) in &rec.insns {
                    out.push(InsnRevisionKey {
                        pc,
                        len,
                        revision: *rev,
                    });
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Distinct guest instruction VAs covered by entered blocks across revisions.
    pub fn entered_block_instruction_pcs(&self) -> Vec<u64> {
        let mut out: Vec<u64> = self
            .entered_block_instructions()
            .into_iter()
            .map(|k| k.pc)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Distinct bytes covered by entered blocks (counted once per unique VA unless
    /// retranslated at a distinct instruction length; in single-revision runs
    /// this equals the sum of instruction lengths in entered blocks).
    pub fn entered_block_bytes(&self) -> u64 {
        let mut seen: BTreeMap<u64, u32> = BTreeMap::new();
        for key in self.entered_block_instructions() {
            seen.insert(key.pc, key.len);
        }
        seen.values().map(|&l| u64::from(l)).sum()
    }

    /// Distinct `(pc, len, revision)` instructions that began execution (`ExactInstruction` mode).
    pub fn attempted_instructions(&self) -> Option<Vec<InsnRevisionKey>> {
        self.retirement_data_available()
            .then(|| self.attempted_revisions.keys().copied().collect())
    }

    /// Distinct `(pc, len, revision)` instructions that retired cleanly (`ExactInstruction` mode).
    pub fn retired_instructions(&self) -> Option<Vec<InsnRevisionKey>> {
        self.retirement_data_available()
            .then(|| self.retired_revisions.keys().copied().collect())
    }

    /// Distinct `(pc, len, revision)` instructions that faulted before retiring (`ExactInstruction` mode).
    pub fn faulted_instructions(&self) -> Option<Vec<InsnRevisionKey>> {
        self.retirement_data_available()
            .then(|| self.faulted_revisions.keys().copied().collect())
    }

    /// Distinct guest bytes of retired instructions (`ExactInstruction` mode).
    pub fn retired_bytes(&self) -> Option<u64> {
        if !self.retirement_data_available() {
            return None;
        }
        let mut seen: BTreeMap<u64, u32> = BTreeMap::new();
        for key in self.retired_revisions.keys() {
            seen.insert(key.pc, key.len);
        }
        Some(seen.values().map(|&l| u64::from(l)).sum())
    }

    /// Code revisions whose block entry executed at least once.
    pub fn entered_code_revisions(&self) -> Vec<CodeRevisionId> {
        self.block_revisions
            .iter()
            .filter_map(|(&rev, rec)| (rec.block_entries > 0).then_some(rev))
            .collect()
    }

    /// Distinct guest instruction VAs observed as executed:
    /// - In `ExactInstruction` mode: only **retired** instructions.
    /// - In `BlockEntry` mode: entered-block upper bound across all entered
    ///   revisions (honestly qualified via [`Self::retirement_data_available`] and
    ///   [`Self::scope_note`]).
    pub fn executed_instructions(&self) -> Vec<u64> {
        if let Some(retired) = self.retired_instructions() {
            let mut out: Vec<u64> = retired.into_iter().map(|k| k.pc).collect();
            out.sort_unstable();
            out.dedup();
            return out;
        }
        let mut out = self.entered_block_instruction_pcs();
        for (&pc, &entries) in &self.blocks {
            if entries > 0
                && !self.latest_revision_by_pc.contains_key(&pc)
                && let Some(insns) = self.block_insns.get(&pc)
            {
                out.extend(insns.iter().map(|(ipc, _)| *ipc));
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Bytes covered: retired bytes in `ExactInstruction` mode, or entered-block
    /// upper-bound bytes in `BlockEntry` mode.
    pub fn bytes_covered(&self) -> u64 {
        if let Some(bytes) = self.retired_bytes() {
            return bytes;
        }
        let mut seen: BTreeMap<u64, u32> = BTreeMap::new();
        for key in self.entered_block_instructions() {
            seen.insert(key.pc, key.len);
        }
        for (&pc, &entries) in &self.blocks {
            if entries > 0
                && !self.latest_revision_by_pc.contains_key(&pc)
                && let Some(insns) = self.block_insns.get(&pc)
            {
                for &(ipc, len) in insns {
                    seen.insert(ipc, len);
                }
            }
        }
        seen.values().map(|l| u64::from(*l)).sum()
    }
}

impl Observer for Coverage {
    fn interest(&self) -> ObserveMask {
        match self.mode {
            CoverageMode::BlockEntry => ObserveMask::block(),
            CoverageMode::ExactInstruction => ObserveMask {
                block: true,
                insn: true,
                ..ObserveMask::NONE
            },
        }
    }

    fn on_translate(&mut self, entry_pc: u64, insns: &[(u64, u32)]) {
        let rev_num = self.synthetic_revision_seq;
        self.synthetic_revision_seq = self.synthetic_revision_seq.saturating_add(1);
        let revision = CodeRevisionId {
            entry_pc,
            mapping_epoch: 0,
            translation_revision: rev_num,
            code_hash: 0,
        };
        self.on_translate_revision(revision, insns);
    }

    fn on_translate_revision(&mut self, revision: CodeRevisionId, insns: &[(u64, u32)]) {
        self.block_insns.insert(revision.entry_pc, insns.to_vec());
        self.latest_revision_by_pc
            .insert(revision.entry_pc, revision);
        if let Some(existing) = self.block_revisions.get_mut(&revision) {
            if existing.insns.is_empty() && !insns.is_empty() {
                existing.insns = insns.to_vec();
            }
            return;
        }
        if self.can_insert_record() {
            self.block_revisions.insert(
                revision,
                TranslatedBlockRecord {
                    revision,
                    insns: insns.to_vec(),
                    block_entries: 0,
                },
            );
        }
    }

    fn on_block(&mut self, pc: u64) {
        let revision = self
            .latest_revision_by_pc
            .get(&pc)
            .copied()
            .unwrap_or_else(|| CodeRevisionId::untracked(pc, 0));
        self.on_block_revision(revision);
    }

    fn on_block_revision(&mut self, revision: CodeRevisionId) {
        *self.blocks.entry(revision.entry_pc).or_insert(0) += 1;
        if let Some(rec) = self.block_revisions.get_mut(&revision) {
            rec.block_entries = rec.block_entries.saturating_add(1);
        } else if self.can_insert_record() {
            let insns = self
                .block_insns
                .get(&revision.entry_pc)
                .cloned()
                .unwrap_or_default();
            self.block_revisions.insert(
                revision,
                TranslatedBlockRecord {
                    revision,
                    insns,
                    block_entries: 1,
                },
            );
        }
    }

    fn on_insn_attempt(&mut self, revision: CodeRevisionId, pc: u64, len: u32) {
        if !self.retirement_data_available() {
            return;
        }
        let key = InsnRevisionKey { pc, len, revision };
        if let Some(count) = self.attempted_revisions.get_mut(&key) {
            *count = count.saturating_add(1);
        } else if self.can_insert_record() {
            self.attempted_revisions.insert(key, 1);
        }
    }

    fn on_insn_retire(&mut self, revision: CodeRevisionId, pc: u64, len: u32) {
        if !self.retirement_data_available() {
            return;
        }
        let key = InsnRevisionKey { pc, len, revision };
        if let Some(count) = self.retired_revisions.get_mut(&key) {
            *count = count.saturating_add(1);
        } else if self.can_insert_record() {
            self.retired_revisions.insert(key, 1);
        }
    }

    fn on_insn_fault(&mut self, revision: CodeRevisionId, pc: u64, len: u32) {
        if !self.retirement_data_available() {
            return;
        }
        let key = InsnRevisionKey { pc, len, revision };
        if let Some(count) = self.faulted_revisions.get_mut(&key) {
            *count = count.saturating_add(1);
        } else if self.can_insert_record() {
            self.faulted_revisions.insert(key, 1);
        }
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Policy controlling how sensitive string/buffer arguments are retained in
/// behavior logs and reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorArgPolicy {
    /// Keep bounded string/buffer previews while preserving truncation markers.
    #[default]
    Bounded,
    /// Minimize sensitive string/buffer payloads to byte counts and pointers only.
    Redacted,
}

/// Whether an observed event produced any modeled guest effect.
///
/// The sandbox never executes host-forwarded effects for observed syscalls or
/// HLE stubs, so there is intentionally no host-effect variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectScope {
    /// Failed, unsupported, missed, deadlocked, or uncompleted attempt.
    #[default]
    None,
    /// Effect occurred only within modeled emulator/guest state (VFS/memory/task).
    ModeledGuest,
}

/// Correlated completion status for a syscall or HLE dispatch attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallStatus {
    Attempted,
    Succeeded,
    Error,
    Unsupported,
    Blocked,
    Resumed,
    Halted,
    Deadlocked,
    HleMiss,
}

/// Structured outcome correlated to an attempted syscall or HLE dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallOutcome {
    pub status: CallStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_value: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errno: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u32>,
    pub effect_scope: EffectScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl CallOutcome {
    pub fn succeeded_guest(return_value: Option<u64>) -> Self {
        Self {
            status: CallStatus::Succeeded,
            return_value,
            errno: None,
            exit_code: None,
            effect_scope: EffectScope::ModeledGuest,
            detail: None,
        }
    }

    pub fn error(return_value: Option<u64>, errno: Option<i64>, detail: Option<String>) -> Self {
        Self {
            status: CallStatus::Error,
            return_value,
            errno,
            exit_code: None,
            effect_scope: EffectScope::None,
            detail,
        }
    }

    pub fn unsupported(return_value: Option<u64>, errno: Option<i64>, detail: String) -> Self {
        Self {
            status: CallStatus::Unsupported,
            return_value,
            errno,
            exit_code: None,
            effect_scope: EffectScope::None,
            detail: Some(detail),
        }
    }

    pub fn blocked(detail: Option<String>) -> Self {
        Self {
            status: CallStatus::Blocked,
            return_value: None,
            errno: None,
            exit_code: None,
            effect_scope: EffectScope::ModeledGuest,
            detail,
        }
    }

    pub fn resumed_guest(return_value: Option<u64>) -> Self {
        Self {
            status: CallStatus::Resumed,
            return_value,
            errno: None,
            exit_code: None,
            effect_scope: EffectScope::ModeledGuest,
            detail: None,
        }
    }

    pub fn halted(exit_code: u32) -> Self {
        Self {
            status: CallStatus::Halted,
            return_value: None,
            errno: None,
            exit_code: Some(exit_code),
            effect_scope: EffectScope::ModeledGuest,
            detail: None,
        }
    }

    pub fn deadlocked(detail: Option<String>) -> Self {
        Self {
            status: CallStatus::Deadlocked,
            return_value: None,
            errno: None,
            exit_code: None,
            effect_scope: EffectScope::None,
            detail,
        }
    }

    pub fn hle_miss(return_value: Option<u64>, detail: String) -> Self {
        Self {
            status: CallStatus::HleMiss,
            return_value,
            errno: None,
            exit_code: None,
            effect_scope: EffectScope::None,
            detail: Some(detail),
        }
    }

    /// True only when the call completed within modeled guest state without
    /// error, unsupported status, HLE miss, or deadlock.
    pub fn is_successful_effect(&self) -> bool {
        self.effect_scope == EffectScope::ModeledGuest
            && matches!(
                self.status,
                CallStatus::Succeeded | CallStatus::Resumed | CallStatus::Halted
            )
    }
}

/// Entry-time metadata for one attempted guest syscall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyscallAttempt {
    pub event_id: u64,
    pub task_id: u64,
    pub pc: u64,
    pub guest_abi: &'static str,
    pub raw_number: u64,
    pub canonical_number: Option<u64>,
    pub name: Option<&'static str>,
    pub args: [u64; 6],
    pub detail: Vec<SyscallArg>,
}

/// Entry-time metadata for one attempted HLE procedure dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HleAttempt {
    pub event_id: u64,
    pub task_id: u64,
    pub pc: u64,
    pub name: String,
    pub args: [u64; 6],
}

/// One syscall argument, read the way its ABI says to read it.
///
/// Captured **when the call happens**, not when a report is written: a path
/// name lives in a buffer the guest is free to reuse the moment the call
/// returns, so resolving it later reads whatever happens to be there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum SyscallArg {
    Int(i64),
    Hex(u64),
    Fd(i64),
    Ptr(u64),
    Str {
        ptr: u64,
        text: String,
        truncated: bool,
    },
    RedactedStr {
        ptr: u64,
        byte_len: usize,
        truncated: bool,
    },
    Buf {
        ptr: u64,
        len: u64,
        preview: Vec<u8>,
    },
    RedactedBuf {
        ptr: u64,
        len: u64,
    },
    Flags {
        raw: u64,
        decoded: String,
    },
}

impl SyscallArg {
    /// Apply `policy` to minimize sensitive string/buffer payloads while
    /// retaining structural metadata (pointers, lengths, truncation, flags).
    pub fn apply_policy(self, policy: BehaviorArgPolicy) -> Self {
        match (policy, self) {
            (BehaviorArgPolicy::Bounded, other) => other,
            (
                BehaviorArgPolicy::Redacted,
                Self::Str {
                    ptr,
                    text,
                    truncated,
                },
            ) => Self::RedactedStr {
                ptr,
                byte_len: text.len(),
                truncated,
            },
            (BehaviorArgPolicy::Redacted, Self::Buf { ptr, len, .. }) => {
                Self::RedactedBuf { ptr, len }
            }
            (BehaviorArgPolicy::Redacted, other) => other,
        }
    }
}

impl std::fmt::Display for SyscallArg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Int(v) => write!(f, "{v}"),
            Self::Hex(v) => write!(f, "0x{v:X}"),
            Self::Fd(v) => write!(f, "{v}"),
            Self::Ptr(0) => write!(f, "NULL"),
            Self::Ptr(v) => write!(f, "0x{v:X}"),
            Self::Str {
                text, truncated, ..
            } => {
                write!(
                    f,
                    "\"{}\"{}",
                    text.escape_debug(),
                    if *truncated { "..." } else { "" }
                )
            }
            Self::RedactedStr {
                byte_len,
                truncated,
                ..
            } => {
                write!(
                    f,
                    "<redacted:{byte_len}B{}>",
                    if *truncated { "+" } else { "" }
                )
            }
            Self::Buf { len, preview, .. } => {
                let shown: String = preview
                    .iter()
                    .map(|b| {
                        if b.is_ascii_graphic() || *b == b' ' {
                            (*b as char).to_string()
                        } else {
                            format!("\\x{b:02x}")
                        }
                    })
                    .collect();
                let more = if (preview.len() as u64) < *len {
                    "..."
                } else {
                    ""
                };
                write!(f, "\"{shown}\"{more} ({len})")
            }
            Self::RedactedBuf { len, .. } => write!(f, "<redacted:{len}B>"),
            Self::Flags { decoded, .. } => write!(f, "{decoded}"),
        }
    }
}

/// What the run attempted in modeled guest state, in order.
///
/// Needs no compiled-code instrumentation at all: syscalls and HLE stubs are
/// dispatched by the OS layer, outside block execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BehaviorEvent {
    Syscall {
        event_id: u64,
        task_id: u64,
        pc: u64,
        guest_abi: Option<&'static str>,
        raw_number: u64,
        canonical_number: Option<u64>,
        /// Compatibility number: canonical ID when mapped, otherwise `raw_number`.
        number: u64,
        /// The ABI name, when the table knows this number. `None` is not a
        /// failure -- a report shows `syscall_<n>` rather than guessing.
        name: Option<&'static str>,
        /// The raw argument registers, always. The faithful record: `detail`
        /// is an interpretation of these, and an interpretation can be wrong.
        args: [u64; 6],
        detail: Vec<SyscallArg>,
        outcome: Option<CallOutcome>,
    },
    Hle {
        event_id: u64,
        task_id: u64,
        pc: u64,
        name: String,
        args: [u64; 6],
        outcome: Option<CallOutcome>,
    },
}

impl BehaviorEvent {
    /// One line, the way an analyst reads it (compatibility projection).
    pub fn render(&self) -> String {
        match self {
            Self::Syscall {
                raw_number,
                number,
                name,
                args,
                detail,
                ..
            } => {
                let fallback_num = if name.is_none() && *raw_number != 0 {
                    *raw_number
                } else {
                    *number
                };
                let name = name
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| format!("syscall_{fallback_num}"));
                if detail.is_empty() {
                    // No spec: show the registers rather than an empty call,
                    // since an unknown syscall is exactly what wants looking at.
                    let raw: Vec<String> = args.iter().map(|a| format!("0x{a:X}")).collect();
                    format!("{name}({})", raw.join(", "))
                } else {
                    let rendered: Vec<String> = detail.iter().map(|a| a.to_string()).collect();
                    format!("{name}({})", rendered.join(", "))
                }
            }
            Self::Hle { name, .. } => format!("{name}()"),
        }
    }

    pub fn event_id(&self) -> u64 {
        match self {
            Self::Syscall { event_id, .. } | Self::Hle { event_id, .. } => *event_id,
        }
    }

    pub fn task_id(&self) -> u64 {
        match self {
            Self::Syscall { task_id, .. } | Self::Hle { task_id, .. } => *task_id,
        }
    }

    pub fn outcome(&self) -> Option<&CallOutcome> {
        match self {
            Self::Syscall { outcome, .. } | Self::Hle { outcome, .. } => outcome.as_ref(),
        }
    }

    fn set_outcome(&mut self, next: CallOutcome) {
        match self {
            Self::Syscall { outcome, .. } | Self::Hle { outcome, .. } => *outcome = Some(next),
        }
    }
}

/// Ordered log of [`BehaviorEvent`]s, bounded so a long run cannot exhaust
/// memory on its own.
#[derive(Debug)]
pub struct BehaviorLog {
    pub events: Vec<BehaviorEvent>,
    /// Attempt events dropped after `limit` was reached.
    pub dropped: u64,
    /// Completion events that could not be attached (attempt dropped or absent).
    pub dropped_completions: u64,
    limit: usize,
    arg_policy: BehaviorArgPolicy,
    event_index: HashMap<u64, usize>,
}

impl Default for BehaviorLog {
    fn default() -> Self {
        Self::new()
    }
}

impl BehaviorLog {
    pub const DEFAULT_LIMIT: usize = 100_000;

    pub fn new() -> Self {
        Self::with_limit(Self::DEFAULT_LIMIT)
    }

    pub fn with_limit(limit: usize) -> Self {
        Self::with_policy(limit, BehaviorArgPolicy::Bounded)
    }

    pub fn with_policy(limit: usize, arg_policy: BehaviorArgPolicy) -> Self {
        Self {
            events: Vec::new(),
            dropped: 0,
            dropped_completions: 0,
            limit,
            arg_policy,
            event_index: HashMap::new(),
        }
    }

    pub fn arg_policy(&self) -> BehaviorArgPolicy {
        self.arg_policy
    }

    fn push(&mut self, event: BehaviorEvent) {
        if self.events.len() >= self.limit {
            self.dropped += 1;
            return;
        }
        let id = event.event_id();
        let idx = self.events.len();
        self.events.push(event);
        if id != 0 {
            self.event_index.insert(id, idx);
        }
    }

    fn record_completion(&mut self, event_id: u64, task_id: u64, outcome: &CallOutcome) {
        if event_id == 0 {
            self.dropped_completions += 1;
            return;
        }
        let Some(&idx) = self.event_index.get(&event_id) else {
            self.dropped_completions += 1;
            return;
        };
        if let Some(event) = self.events.get_mut(idx) {
            if event.task_id() == task_id || task_id == 0 {
                event.set_outcome(outcome.clone());
                return;
            }
        }
        self.dropped_completions += 1;
    }
}

impl Observer for BehaviorLog {
    fn interest(&self) -> ObserveMask {
        ObserveMask::NONE
    }

    fn on_syscall(&mut self, pc: u64, number: u64, args: &[u64; 6]) {
        self.push(BehaviorEvent::Syscall {
            event_id: 0,
            task_id: 0,
            pc,
            guest_abi: None,
            raw_number: number,
            canonical_number: Some(number),
            number,
            name: None,
            args: *args,
            detail: Vec::new(),
            outcome: None,
        });
    }

    fn on_syscall_detailed(
        &mut self,
        pc: u64,
        number: u64,
        name: Option<&'static str>,
        args: &[u64; 6],
        detail: Vec<SyscallArg>,
    ) {
        let detail = detail
            .into_iter()
            .map(|arg| arg.apply_policy(self.arg_policy))
            .collect();
        self.push(BehaviorEvent::Syscall {
            event_id: 0,
            task_id: 0,
            pc,
            guest_abi: None,
            raw_number: number,
            canonical_number: Some(number),
            number,
            name,
            args: *args,
            detail,
            outcome: None,
        });
    }

    fn on_syscall_attempt(&mut self, attempt: &SyscallAttempt) {
        let detail = attempt
            .detail
            .iter()
            .cloned()
            .map(|arg| arg.apply_policy(self.arg_policy))
            .collect();
        self.push(BehaviorEvent::Syscall {
            event_id: attempt.event_id,
            task_id: attempt.task_id,
            pc: attempt.pc,
            guest_abi: Some(attempt.guest_abi),
            raw_number: attempt.raw_number,
            canonical_number: attempt.canonical_number,
            number: attempt.canonical_number.unwrap_or(attempt.raw_number),
            name: attempt.name,
            args: attempt.args,
            detail,
            outcome: None,
        });
    }

    fn on_syscall_complete(&mut self, event_id: u64, task_id: u64, outcome: &CallOutcome) {
        self.record_completion(event_id, task_id, outcome);
    }

    fn on_hle(&mut self, pc: u64, name: &str) {
        self.push(BehaviorEvent::Hle {
            event_id: 0,
            task_id: 0,
            pc,
            name: name.to_string(),
            args: [0; 6],
            outcome: None,
        });
    }

    fn on_hle_attempt(&mut self, attempt: &HleAttempt) {
        self.push(BehaviorEvent::Hle {
            event_id: attempt.event_id,
            task_id: attempt.task_id,
            pc: attempt.pc,
            name: attempt.name.clone(),
            args: attempt.args,
            outcome: None,
        });
    }

    fn on_hle_complete(&mut self, event_id: u64, task_id: u64, outcome: &CallOutcome) {
        self.record_completion(event_id, task_id, outcome);
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mask_is_the_union_of_what_observers_asked_for() {
        let cov = Coverage::new();
        assert_eq!(cov.interest(), ObserveMask::block());
        let log = BehaviorLog::new();
        assert_eq!(log.interest(), ObserveMask::NONE);
        let union = cov.interest().union(log.interest());
        assert!(union.block);
        assert!(!union.insn, "coverage must not force per-instruction calls");
        assert!(union.any());
    }

    #[test]
    fn coverage_reports_instructions_from_the_blocks_that_ran() {
        let mut cov = Coverage::new();
        cov.on_translate(0x1000, &[(0x1000, 2), (0x1002, 3)]);
        cov.on_translate(0x2000, &[(0x2000, 4)]);
        // Only the first block ever executes.
        cov.on_block(0x1000);
        cov.on_block(0x1000);

        assert_eq!(cov.blocks.get(&0x1000), Some(&2));
        assert_eq!(cov.executed_instructions(), vec![0x1000, 0x1002]);
        assert_eq!(cov.bytes_covered(), 5, "the untaken block must not count");
    }

    #[test]
    fn a_behavior_log_stops_growing_and_says_how_much_it_dropped() {
        let mut log = BehaviorLog::with_limit(2);
        for i in 0..5 {
            log.on_syscall(0x400000 + i, i, &[0; 6]);
        }
        assert_eq!(log.events.len(), 2);
        assert_eq!(log.dropped, 3);
    }
}
