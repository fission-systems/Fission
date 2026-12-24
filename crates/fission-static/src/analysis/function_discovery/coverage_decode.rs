//! The one decode cache of function discovery.
//!
//! The linear sweep decodes every executable byte once. Every pass after it
//! decodes the same instructions again: candidate validation for each scanner
//! (call targets, symbol seeds, data pointers, signature patterns, tail
//! calls), the coverage walk, the pattern scan's contiguity check and the
//! boundary check before a start. On a large x86-64 image those passes issued
//! about five decodes per swept instruction, all but a few hundred of them at
//! addresses the sweep had already decoded in the same context. So the sweep
//! keeps a compact row for each instruction it decoded, every later decode in
//! discovery asks [`DecodeCache`] first, and only an address the sweep did not
//! reach -- another mode, a start inside a swept instruction, a chunk boundary
//! -- is decoded again.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use fission_loader::LoadedBinary;
use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::{
    DecodedFlowKind, DecodedInstruction, DecodedReferenceKind, PackedContextOverride,
    RuntimeSleighFrontend,
};
use rustc_hash::FxHashSet;

use super::targets::normalize_target;
use crate::analysis::control_flow_facts::resolve_call_target_name_direct;

pub(super) const COVERAGE_WINDOW_BYTES: usize = 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CoverageFlow {
    Fallthrough,
    Stop,
    Call(u64),
    ConditionalJump(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CoverageInstruction {
    pub(super) flow: CoverageFlow,
    pub(super) length: u64,
}

impl CoverageInstruction {
    pub(super) fn from_decoded(inst: &DecodedInstruction) -> Option<Self> {
        if mnemonic_rejected(&inst.mnemonic) {
            return None;
        }
        let target = |kind| {
            inst.direct_target.or_else(|| {
                inst.references.iter().find_map(|reference| {
                    (reference.kind == kind
                        || reference.kind == DecodedReferenceKind::RipRelativeAddress)
                        .then_some(reference.target)
                })
            })
        };
        let flow = match inst.flow_kind {
            DecodedFlowKind::Return
            | DecodedFlowKind::Jump
            | DecodedFlowKind::Interrupt
            | DecodedFlowKind::Syscall => CoverageFlow::Stop,
            DecodedFlowKind::Call => target(DecodedReferenceKind::CallTarget)
                .map_or(CoverageFlow::Fallthrough, CoverageFlow::Call),
            DecodedFlowKind::ConditionalJump => target(DecodedReferenceKind::BranchTarget)
                .map_or(CoverageFlow::Fallthrough, CoverageFlow::ConditionalJump),
            DecodedFlowKind::None => CoverageFlow::Fallthrough,
        };
        Some(Self {
            flow,
            length: inst.length as u64,
        })
    }
}

/// The mnemonic test shared by candidate validation and the coverage walk:
/// empty, or `invalid` in any case. No allocation for an ASCII mnemonic.
fn mnemonic_rejected(mnemonic: &str) -> bool {
    mnemonic.is_empty()
        || mnemonic.eq_ignore_ascii_case("invalid")
        || !mnemonic.is_ascii() && mnemonic.to_lowercase() == "invalid"
}

/// Mnemonics of instructions that stop execution rather than pass it on.
/// SLEIGH gives them assorted flow kinds (`hlt` is a jump, `int3` a return),
/// so the name decides.
const TRAP_MNEMONICS: [&str; 7] = ["hlt", "ud0", "ud1", "ud2", "int3", "udf", "brk"];

/// The traps execution can go on past: a debugger resumes `int3` and `brk`,
/// and an interrupt ends `hlt`.
const RESUMABLE_TRAP_MNEMONICS: [&str; 3] = ["int3", "hlt", "brk"];

/// Condition suffixes a Thumb `udf` takes inside an IT block (`udfeq`).
const ARM_CONDITIONS: [&str; 16] = [
    "eq", "ne", "cs", "cc", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
];

/// Mnemonics compilers pad with between functions and between blocks.
const FILLER_MNEMONICS: [&str; 3] = ["nop", "nop.w", "int3"];

fn is_trap(mnemonic: &str) -> bool {
    let is = |name: &&str| mnemonic.eq_ignore_ascii_case(name);
    TRAP_MNEMONICS.iter().any(is)
        || mnemonic
            .split_at_checked(3)
            .is_some_and(|(name, condition)| {
                name.eq_ignore_ascii_case("udf")
                    && ARM_CONDITIONS
                        .iter()
                        .any(|known| condition.eq_ignore_ascii_case(known))
            })
}

pub(super) fn is_resumable_trap(mnemonic: &str) -> bool {
    RESUMABLE_TRAP_MNEMONICS
        .iter()
        .any(|name| mnemonic.eq_ignore_ascii_case(name))
}

/// The literal-pool words a PC-relative load reads that its reference does not
/// name: those past the first of a wide literal (`ldrd`, AArch64 `ldr x0` or
/// `q0`), and all of a `vldr` literal, which has no reference at all. The
/// extent walk needs every word; start discovery keeps to the slots the
/// decoder names.
pub(super) fn literal_words(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    instruction: &DecodedInstruction,
    bytes: &[u8],
    context: Option<PackedContextOverride>,
) -> Vec<u64> {
    let mnemonic = instruction.mnemonic.as_str();
    let vldr = mnemonic.starts_with("vldr");
    if !vldr && !mnemonic.starts_with("ldr") {
        return Vec::new();
    }
    let slot = instruction
        .references
        .iter()
        .find(|reference| reference.kind == DecodedReferenceKind::RipRelativeAddress)
        .map(|reference| normalize_target(binary, reference.target));
    if mnemonic.starts_with("ldrd") {
        return slot.map_or_else(Vec::new, |slot| vec![slot, slot + 4]);
    }
    // Otherwise only the p-code says how wide the load is. AArch64 spells
    // every width `ldr`; elsewhere a plain `ldr` reads the one word.
    let aarch64 = || {
        binary
            .load_spec()
            .is_some_and(|spec| spec.pair.language_id.as_str().starts_with("AARCH64:"))
    };
    if !vldr && !(mnemonic == "ldr" && slot.is_some() && aarch64()) {
        return Vec::new();
    }
    let Ok((_, ops, _, _)) = frontend.decode_instruction_and_lift_with_context_override(
        bytes,
        instruction.address,
        context,
    ) else {
        return Vec::new();
    };
    constant_reads(&ops)
        .into_iter()
        .flat_map(|(address, size)| (address..address.saturating_add(size)).step_by(4))
        .collect()
}

/// The `(address, size)` of each load in one instruction's p-code from an
/// address fixed at decode time, folding the address arithmetic.
fn constant_reads(ops: &[PcodeOp]) -> Vec<(u64, u64)> {
    let mut known: BTreeMap<(u64, u64), u64> = BTreeMap::new();
    let mut reads = Vec::new();
    for op in ops {
        let value = |varnode: &Varnode| {
            if varnode.is_constant {
                Some(varnode.offset)
            } else {
                known.get(&(varnode.space_id, varnode.offset)).copied()
            }
        };
        let input = |index: usize| op.inputs.get(index).and_then(value);
        let result = match op.opcode {
            PcodeOpcode::Copy => input(0),
            PcodeOpcode::IntAdd => input(0).zip(input(1)).map(|(a, b)| a.wrapping_add(b)),
            PcodeOpcode::IntSub => input(0).zip(input(1)).map(|(a, b)| a.wrapping_sub(b)),
            PcodeOpcode::IntAnd => input(0).zip(input(1)).map(|(a, b)| a & b),
            _ => None,
        };
        let address = (op.opcode == PcodeOpcode::Load).then(|| input(1)).flatten();
        let Some(output) = &op.output else {
            continue;
        };
        if let Some(address) = address {
            reads.push((address, u64::from(output.size)));
        }
        let key = (output.space_id, output.offset);
        match result {
            // Sums wrap at the output's width.
            Some(result) if output.size < 8 => {
                known.insert(key, result & ((1 << (8 * output.size)) - 1));
            }
            Some(result) => {
                known.insert(key, result);
            }
            None => {
                known.remove(&key);
            }
        }
    }
    reads
}

fn is_filler(mnemonic: &str) -> bool {
    FILLER_MNEMONICS
        .iter()
        .any(|name| mnemonic.eq_ignore_ascii_case(name))
}

/// How many following instructions a Thumb `it`, `itt`, `ite`, ... predicates.
fn it_block_length(mnemonic: &str) -> u8 {
    match mnemonic.as_bytes() {
        [i, t, rest @ ..]
            if i.eq_ignore_ascii_case(&b'i')
                && t.eq_ignore_ascii_case(&b't')
                && rest.len() <= 3
                && rest
                    .iter()
                    .all(|then| matches!(then.to_ascii_lowercase(), b't' | b'e')) =>
        {
            1 + rest.len() as u8
        }
        _ => 0,
    }
}

/// What candidate validation, the coverage walk and the extent walk read from
/// one decoded instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SweptInstruction {
    pub(super) length: u32,
    pub(super) mnemonic_rejected: bool,
    pub(super) flow_kind: DecodedFlowKind,
    /// Stops execution ([`TRAP_MNEMONICS`]), whatever its flow kind says.
    pub(super) trap: bool,
    /// Padding between code ([`FILLER_MNEMONICS`]).
    pub(super) filler: bool,
    /// For a Thumb IT instruction, how many following instructions it
    /// predicates; zero for every other instruction.
    pub(super) it_block: u8,
    pub(super) direct_target: Option<u64>,
    /// For a call, the first call-target or RIP-relative reference; for a
    /// conditional jump, the first branch-target or RIP-relative reference.
    reference_target: Option<u64>,
}

impl SweptInstruction {
    pub(super) fn from_decoded(inst: &DecodedInstruction) -> Option<Self> {
        let reference = |kind| {
            inst.references.iter().find_map(|reference| {
                (reference.kind == kind
                    || reference.kind == DecodedReferenceKind::RipRelativeAddress)
                    .then_some(reference.target)
            })
        };
        // An IT instruction transfers nowhere; its packed row relies on it.
        let it_block = if inst.flow_kind == DecodedFlowKind::None && inst.direct_target.is_none() {
            it_block_length(&inst.mnemonic)
        } else {
            0
        };
        Some(Self {
            length: u32::try_from(inst.length).ok()?,
            mnemonic_rejected: mnemonic_rejected(&inst.mnemonic),
            flow_kind: inst.flow_kind,
            trap: is_trap(&inst.mnemonic),
            filler: is_filler(&inst.mnemonic),
            it_block,
            direct_target: inst.direct_target,
            reference_target: match inst.flow_kind {
                DecodedFlowKind::Call => reference(DecodedReferenceKind::CallTarget),
                DecodedFlowKind::ConditionalJump => reference(DecodedReferenceKind::BranchTarget),
                _ => None,
            },
        })
    }

    /// A call's target: the direct one, else its first call-target or
    /// RIP-relative reference.
    pub(super) fn call_target(&self) -> Option<u64> {
        match self.flow_kind {
            DecodedFlowKind::Call => self.direct_target.or(self.reference_target),
            _ => None,
        }
    }

    /// The coverage walk's view, as [`CoverageInstruction::from_decoded`].
    pub(super) fn coverage(&self) -> Option<CoverageInstruction> {
        if self.mnemonic_rejected {
            return None;
        }
        let target = || self.direct_target.or(self.reference_target);
        let flow = match self.flow_kind {
            DecodedFlowKind::Return
            | DecodedFlowKind::Jump
            | DecodedFlowKind::Interrupt
            | DecodedFlowKind::Syscall => CoverageFlow::Stop,
            DecodedFlowKind::Call => target().map_or(CoverageFlow::Fallthrough, CoverageFlow::Call),
            DecodedFlowKind::ConditionalJump => {
                target().map_or(CoverageFlow::Fallthrough, CoverageFlow::ConditionalJump)
            }
            DecodedFlowKind::None => CoverageFlow::Fallthrough,
        };
        Some(CoverageInstruction {
            flow,
            length: u64::from(self.length),
        })
    }
}

/// Rows the cache keeps for a whole image, at most: about 5 bytes each, plus
/// 18 for a row with a branch or call target. The sweep spreads them over its
/// chunks by size, so which instructions are kept is a function of the image
/// alone. Eight million covers a 30 MB `.text`; past that the sweep keeps
/// each chunk's first instructions and the rest are decoded again.
pub(super) const MAX_SWEPT_ROWS: usize = 8 << 20;

/// Bytes a [`SweptRun`] spans at most: offsets inside it are `u16`.
pub(super) const MAX_RUN_BYTES: usize = 1 << 16;

const FLOW_MASK: u8 = 0b0111;
/// The flow code of an IT instruction, which has no flow of its own, so that a
/// row needs no extra byte: the [`TRAP`] and [`FILLER`] bits, which it cannot
/// have, hold its block length less one.
const IT_BLOCK: u8 = 0b0111;
const MNEMONIC_REJECTED: u8 = 1 << 3;
const HAS_DIRECT_TARGET: u8 = 1 << 4;
const HAS_REFERENCE_TARGET: u8 = 1 << 5;
const TRAP: u8 = 1 << 6;
const FILLER: u8 = 1 << 7;
const IT_LENGTH_SHIFT: u8 = 6;

fn flow_code(kind: DecodedFlowKind) -> u8 {
    match kind {
        DecodedFlowKind::None => 0,
        DecodedFlowKind::Jump => 1,
        DecodedFlowKind::ConditionalJump => 2,
        DecodedFlowKind::Call => 3,
        DecodedFlowKind::Return => 4,
        DecodedFlowKind::Interrupt => 5,
        DecodedFlowKind::Syscall => 6,
    }
}

fn flow_kind(code: u8) -> DecodedFlowKind {
    match code & FLOW_MASK {
        1 => DecodedFlowKind::Jump,
        2 => DecodedFlowKind::ConditionalJump,
        3 => DecodedFlowKind::Call,
        4 => DecodedFlowKind::Return,
        5 => DecodedFlowKind::Interrupt,
        6 => DecodedFlowKind::Syscall,
        _ => DecodedFlowKind::None,
    }
}

/// A [`SweptInstruction`] in three bytes: its length, how many bytes its
/// decode read, and its flags. Targets live beside it in [`SweptRun`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PackedRow {
    length: u8,
    prefix: u8,
    flags: u8,
}

/// The instructions one sweep chunk decoded, in address order.
///
/// A row is found by its offset from the chunk's first byte, so it can only be
/// served to a decode at the same virtual address reading the same bytes in
/// place: mapped section aliases cannot inherit instructions decoded at a
/// different PC or file offset.
#[derive(Debug)]
pub(super) struct SweptRun {
    address: u64,
    input: usize,
    starts: Vec<u16>,
    rows: Vec<PackedRow>,
    target_starts: Vec<u16>,
    targets: Vec<[u64; 2]>,
}

impl SweptRun {
    /// An empty run for the chunk `bytes`, mapped at `address`.
    pub(super) fn new(address: u64, bytes: &[u8]) -> Self {
        Self {
            address,
            input: bytes.as_ptr() as usize,
            starts: Vec::new(),
            rows: Vec::new(),
            target_starts: Vec::new(),
            targets: Vec::new(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    /// Record the instruction decoded at `address` from the bytes at `input`,
    /// whose decode read `prefix` bytes. Rows arrive in address order; one
    /// that does not fit the run (out of order, outside its span, read from
    /// other bytes, or too long to pack) is left out, and is decoded again
    /// when a later pass asks for it.
    pub(super) fn push(
        &mut self,
        address: u64,
        input: usize,
        prefix: usize,
        instruction: &SweptInstruction,
    ) {
        let Some(offset) = address
            .checked_sub(self.address)
            .and_then(|offset| u16::try_from(offset).ok())
        else {
            return;
        };
        if input != self.input.wrapping_add(usize::from(offset))
            || self.starts.last().is_some_and(|&last| last >= offset)
        {
            return;
        }
        let (Ok(length), Ok(prefix)) = (u8::try_from(instruction.length), u8::try_from(prefix))
        else {
            return;
        };
        let mut flags = match instruction.it_block {
            0 => {
                flow_code(instruction.flow_kind)
                    | if instruction.trap { TRAP } else { 0 }
                    | if instruction.filler { FILLER } else { 0 }
            }
            length => IT_BLOCK | ((length - 1) << IT_LENGTH_SHIFT),
        };
        if instruction.mnemonic_rejected {
            flags |= MNEMONIC_REJECTED;
        }
        if instruction.direct_target.is_some() {
            flags |= HAS_DIRECT_TARGET;
        }
        if instruction.reference_target.is_some() {
            flags |= HAS_REFERENCE_TARGET;
        }
        if flags & (HAS_DIRECT_TARGET | HAS_REFERENCE_TARGET) != 0 {
            self.target_starts.push(offset);
            self.targets.push([
                instruction.direct_target.unwrap_or(0),
                instruction.reference_target.unwrap_or(0),
            ]);
        }
        self.starts.push(offset);
        self.rows.push(PackedRow {
            length,
            prefix,
            flags,
        });
    }

    /// Give back the growth slack once the chunk is swept.
    pub(super) fn finish(&mut self) {
        self.starts.shrink_to_fit();
        self.rows.shrink_to_fit();
        self.target_starts.shrink_to_fit();
        self.targets.shrink_to_fit();
    }

    /// The row at `address`, when it was decoded from `window` (read in place)
    /// and read no further than `window` reaches.
    fn get(&self, address: u64, window: &[u8]) -> Option<SweptInstruction> {
        let offset = u16::try_from(address.checked_sub(self.address)?).ok()?;
        if window.as_ptr() as usize != self.input.wrapping_add(usize::from(offset)) {
            return None;
        }
        let index = self.starts.binary_search(&offset).ok()?;
        let row = self.rows[index];
        if usize::from(row.prefix) > window.len() {
            return None;
        }
        let [direct, reference] = if row.flags & (HAS_DIRECT_TARGET | HAS_REFERENCE_TARGET) != 0 {
            let target = self.target_starts.binary_search(&offset).ok()?;
            self.targets[target]
        } else {
            [0, 0]
        };
        let it_block = if row.flags & FLOW_MASK == IT_BLOCK {
            (row.flags >> IT_LENGTH_SHIFT) + 1
        } else {
            0
        };
        let marks = if it_block == 0 { row.flags } else { 0 };
        Some(SweptInstruction {
            length: u32::from(row.length),
            mnemonic_rejected: row.flags & MNEMONIC_REJECTED != 0,
            flow_kind: flow_kind(row.flags),
            trap: marks & TRAP != 0,
            filler: marks & FILLER != 0,
            it_block,
            direct_target: (row.flags & HAS_DIRECT_TARGET != 0).then_some(direct),
            reference_target: (row.flags & HAS_REFERENCE_TARGET != 0).then_some(reference),
        })
    }
}

/// Every decode function discovery makes goes through here.
///
/// It holds the instructions the linear sweep decoded, keyed on the virtual
/// address and the byte position, each with how many bytes its decode read,
/// and serves one only to a decode that starts in the context the sweep
/// decoded in. A decode it cannot serve goes to the frontend and is counted.
/// See [`DecodeCache::is_no_return_target`].
struct ThunkProbe {
    abi: super::targets::ThunkAbi,
    /// Whether each target asked about is a thunk into a no-return import.
    verdicts: Mutex<HashMap<u64, bool>>,
}

impl ThunkProbe {
    fn lock_verdicts(&self) -> std::sync::MutexGuard<'_, HashMap<u64, bool>> {
        // A verdict is a pure function of the target, so one a panicking
        // thread left behind is still right.
        self.verdicts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

pub(super) struct DecodeCache {
    context: Option<PackedContextOverride>,
    /// Sorted by address; each spans at most [`MAX_RUN_BYTES`].
    runs: Vec<SweptRun>,
    /// Addresses inside executable sections that a swept instruction reads
    /// as data through a PC-relative operand (`ldr r3, [pc, #0x754]`): the
    /// slots of a literal pool. Sorted and deduplicated.
    literal_slots: Vec<u64>,
    /// [`literal_words`] of the sweep's instructions, sorted and deduplicated.
    literal_words: Vec<u64>,
    /// Import thunks whose import does not return, sorted: a call to one ends
    /// its block although the thunk has no name of its own yet.
    no_return_thunks: Vec<u64>,
    /// Asks whether a call target the sweep never saw called is such a thunk.
    /// A Thumb function's `blx` into an ARM PLT stub is decoded only by a
    /// later walk, so the sweep's call targets miss the stub.
    thunk_probe: Option<ThunkProbe>,
    /// The conditional branches the sweep decoded, as
    /// `(destination, branch address)`, sorted.
    conditional_branches: Vec<(u64, u64)>,
    /// The direct unconditional jumps the sweep decoded, as
    /// `(end of the jump, destination)`, sorted.
    jumps: Vec<(u64, u64)>,
    /// Addresses asked about and found to be no import thunk.
    no_thunks: Mutex<FxHashSet<u64>>,
    decodes: AtomicUsize,
}

impl DecodeCache {
    /// The cache for a sweep in `context` that left `runs` and issued
    /// `sweep_decodes` decodes of its own.
    pub(super) fn new(
        context: Option<PackedContextOverride>,
        mut runs: Vec<SweptRun>,
        sweep_decodes: usize,
    ) -> Self {
        runs.retain(|run| !run.rows.is_empty());
        runs.sort_unstable_by_key(|run| (run.address, run.input));
        Self {
            context,
            runs,
            literal_slots: Vec::new(),
            literal_words: Vec::new(),
            no_return_thunks: Vec::new(),
            thunk_probe: None,
            conditional_branches: Vec::new(),
            jumps: Vec::new(),
            no_thunks: Mutex::new(FxHashSet::default()),
            decodes: AtomicUsize::new(sweep_decodes),
        }
    }

    /// What `lift` says of the import thunk at `address`. That there is none is
    /// kept: most of what is asked about is no thunk. Only for an image whose
    /// code runs in one mode.
    pub(super) fn thunk_slot(
        &self,
        address: u64,
        lift: impl FnOnce() -> Option<super::targets::ThunkSlot>,
    ) -> Option<super::targets::ThunkSlot> {
        let no_thunks = || {
            self.no_thunks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        };
        if no_thunks().contains(&address) {
            return None;
        }
        // Not under the lock: other threads ask meanwhile.
        let slot = lift();
        if slot.is_none() {
            no_thunks().insert(address);
        }
        slot
    }

    /// This cache, knowing the literal-pool slots the sweep's instructions
    /// read (any order, duplicates allowed).
    pub(super) fn with_literal_slots(mut self, mut slots: Vec<u64>) -> Self {
        slots.sort_unstable();
        slots.dedup();
        self.literal_slots = slots;
        self
    }

    /// This cache, also knowing the [`literal_words`] of the sweep's
    /// instructions (any order, duplicates allowed).
    pub(super) fn with_literal_words(mut self, mut words: Vec<u64>) -> Self {
        words.sort_unstable();
        words.dedup();
        self.literal_words = words;
        self
    }

    /// Whether `address` is a word of a literal pool: a slot, or a further
    /// word a swept load reads.
    pub(super) fn is_literal_word(&self, address: u64) -> bool {
        self.is_literal_slot(address) || self.literal_words.binary_search(&address).is_ok()
    }

    /// Whether a swept instruction reads `address` as PC-relative data.
    pub(super) fn is_literal_slot(&self, address: u64) -> bool {
        self.literal_slots.binary_search(&address).is_ok()
    }

    /// This cache, knowing which import thunks enter a no-return import.
    pub(super) fn with_no_return_thunks(mut self, mut thunks: Vec<u64>) -> Self {
        thunks.sort_unstable();
        thunks.dedup();
        self.no_return_thunks = thunks;
        self
    }

    /// Whether a call to `target` does not return: a named no-return function,
    /// or an import thunk into a no-return import.
    ///
    /// With a [`Self::with_thunk_probe`] convention, a target outside the
    /// precomputed thunks is lifted as a possible thunk on first ask, and the
    /// verdict is kept.
    pub(super) fn is_no_return_target(
        &self,
        binary: &fission_loader::LoadedBinary,
        frontend: &RuntimeSleighFrontend,
        target: u64,
    ) -> bool {
        if self.no_return_thunks.binary_search(&target).is_ok()
            || super::targets::is_target_no_return(binary, target)
        {
            return true;
        }
        let Some(probe) = &self.thunk_probe else {
            return false;
        };
        if let Some(&verdict) = probe.lock_verdicts().get(&target) {
            return verdict;
        }
        // Not under the lock: the lift below reads this cache.
        let verdict = super::targets::import_thunk_slot(binary, frontend, &probe.abi, target, self)
            .is_some_and(|(slot, _)| super::targets::is_target_no_return(binary, slot));
        probe.lock_verdicts().insert(target, verdict);
        verdict
    }

    /// Whether a call to `target` reaches a name `wanted` accepts: that of the
    /// function or import slot there or, when `target` may be a thunk, of the
    /// slot it jumps through.
    pub(super) fn call_reaches(
        &self,
        binary: &fission_loader::LoadedBinary,
        frontend: &RuntimeSleighFrontend,
        target: u64,
        may_be_thunk: bool,
        wanted: impl Fn(&str) -> bool,
    ) -> bool {
        let named = |address| {
            resolve_call_target_name_direct(binary, address).is_some_and(|(name, _)| wanted(&name))
        };
        named(target)
            || self
                .thunk_probe
                .as_ref()
                .filter(|_| may_be_thunk)
                .and_then(|probe| {
                    super::targets::import_thunk_slot(binary, frontend, &probe.abi, target, self)
                })
                .is_some_and(|(slot, _)| named(slot))
    }

    /// This cache, able to recognize a no-return import thunk under `abi` at
    /// any call target, not only the ones [`Self::with_no_return_thunks`]
    /// listed.
    pub(super) fn with_thunk_probe(mut self, abi: super::targets::ThunkAbi) -> Self {
        self.thunk_probe = Some(ThunkProbe {
            abi,
            verdicts: Mutex::new(HashMap::new()),
        });
        self
    }

    pub(super) fn no_return_thunk_count(&self) -> usize {
        self.no_return_thunks.len()
    }

    /// This cache, knowing the sweep's conditional branches as
    /// `(destination, branch address)` and its direct unconditional jumps as
    /// `(end of the jump, destination)` (any order, duplicates allowed).
    pub(super) fn with_branches(
        mut self,
        mut conditional: Vec<(u64, u64)>,
        mut jumps: Vec<(u64, u64)>,
    ) -> Self {
        conditional.sort_unstable();
        conditional.dedup();
        jumps.sort_unstable();
        jumps.dedup();
        self.conditional_branches = conditional;
        self.jumps = jumps;
        self
    }

    /// The addresses of the swept conditional branches to `target`.
    pub(super) fn conditional_branches_to(&self, target: u64) -> impl Iterator<Item = u64> + '_ {
        pairs_keyed(&self.conditional_branches, target)
    }

    /// The destinations of the swept unconditional jumps that end at `end`.
    pub(super) fn jumps_ending_at(&self, end: u64) -> impl Iterator<Item = u64> + '_ {
        pairs_keyed(&self.jumps, end)
    }

    pub(super) fn literal_slot_count(&self) -> usize {
        self.literal_slots.len()
    }

    /// A cache with no swept rows: every decode goes to the frontend.
    #[cfg(test)]
    pub(super) fn empty() -> Self {
        Self::new(None, Vec::new(), 0)
    }

    pub(super) fn len(&self) -> usize {
        self.runs.iter().map(SweptRun::len).sum()
    }

    /// Rows holding a target, and the bytes the rows take on the heap.
    pub(super) fn footprint(&self) -> (usize, usize) {
        let targets = self.runs.iter().map(|run| run.targets.len()).sum();
        let bytes = self.runs.capacity() * std::mem::size_of::<SweptRun>()
            + self
                .runs
                .iter()
                .map(|run| {
                    run.starts.capacity() * 2
                        + run.rows.capacity() * std::mem::size_of::<PackedRow>()
                        + run.target_starts.capacity() * 2
                        + run.targets.capacity() * 16
                })
                .sum::<usize>();
        (targets, bytes)
    }

    /// Decodes issued to the frontend so far, the sweep's included.
    pub(super) fn decode_count(&self) -> usize {
        self.decodes.load(Ordering::Relaxed)
    }

    /// The instruction the sweep decoded at `address` from these very bytes
    /// (`window`, the image from `address` on, read in place), when that
    /// decode started in `context` and read no further than `window` reaches.
    pub(super) fn get(
        &self,
        address: u64,
        window: &[u8],
        context: Option<PackedContextOverride>,
    ) -> Option<SweptInstruction> {
        if context != self.context {
            return None;
        }
        let end = self.runs.partition_point(|run| run.address <= address);
        self.runs[..end]
            .iter()
            .rev()
            .take_while(|run| address - run.address < MAX_RUN_BYTES as u64)
            .find_map(|run| run.get(address, window))
    }

    /// The instruction at `address`: the swept row when there is one, else a
    /// fresh decode of `window`. `None` when the bytes do not decode.
    pub(super) fn instruction(
        &self,
        frontend: &RuntimeSleighFrontend,
        address: u64,
        window: &[u8],
        context: Option<PackedContextOverride>,
    ) -> Option<SweptInstruction> {
        if let Some(swept) = self.get(address, window, context) {
            return Some(swept);
        }
        self.decode_single(frontend, window, address, context)
            .ok()
            .and_then(|inst| SweptInstruction::from_decoded(&inst))
    }

    /// [`RuntimeSleighFrontend::decode_single_no_pcode`], counted.
    pub(super) fn decode_single(
        &self,
        frontend: &RuntimeSleighFrontend,
        bytes: &[u8],
        address: u64,
        context: Option<PackedContextOverride>,
    ) -> anyhow::Result<DecodedInstruction> {
        self.decodes.fetch_add(1, Ordering::Relaxed);
        frontend.decode_single_no_pcode(bytes, address, context)
    }

    /// One instruction of [`RuntimeSleighFrontend::decode_window_no_pcode_in_context`],
    /// which also checks the context commits it queues; counted.
    pub(super) fn decode_one_checked(
        &self,
        frontend: &RuntimeSleighFrontend,
        bytes: &[u8],
        address: u64,
        context: Option<PackedContextOverride>,
    ) -> Option<DecodedInstruction> {
        self.decodes.fetch_add(1, Ordering::Relaxed);
        frontend
            .decode_window_no_pcode_in_context(bytes, address, 1, context)
            .ok()?
            .into_iter()
            .next()
    }

    /// One instruction's p-code and length, for a caller that must see what
    /// the instruction does rather than where it points; counted.
    pub(super) fn lift_one(
        &self,
        frontend: &RuntimeSleighFrontend,
        bytes: &[u8],
        address: u64,
        context: Option<PackedContextOverride>,
    ) -> Option<(Vec<fission_pcode_ir::PcodeOp>, u64)> {
        self.decodes.fetch_add(1, Ordering::Relaxed);
        let (_, ops, length, _) = frontend
            .decode_instruction_and_lift_with_context_override(bytes, address, context)
            .ok()?;
        Some((ops, length))
    }
}

/// The second elements of the pairs in sorted `pairs` whose first is `key`.
fn pairs_keyed(pairs: &[(u64, u64)], key: u64) -> impl Iterator<Item = u64> + '_ {
    let first = pairs.partition_point(|&(k, _)| k < key);
    pairs[first..]
        .iter()
        .take_while(move |&&(k, _)| k == key)
        .map(|&(_, value)| value)
}
