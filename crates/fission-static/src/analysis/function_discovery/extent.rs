//! The extent of a function, read from its control flow.
//!
//! [`walk_extent`] follows every path from an entry. An extent is *closed* when
//! each path ends in a return, a tail call, a call that does not return or a
//! trap. Anything else leaves it *open*, with no end at all: a published size
//! that is too short silently truncates the function, so a path the walk cannot
//! explain is never guessed at.
//!
//! [`compute_extents`] walks a whole image's functions and learns from the walks
//! which of them never return.

mod isa;

use std::collections::{BTreeMap, BTreeSet};

use fission_loader::LoadedBinary;
use fission_pcode_ir::{PcodeOp, PcodeOpcode};
use fission_sleigh::runtime::{
    DecodedFlowKind, DecodedReferenceKind, PackedContextOverride, RuntimeSleighFrontend,
};
use rayon::prelude::*;

use self::isa::Isa;
use super::coverage_decode::{
    COVERAGE_WINDOW_BYTES, DecodeCache, SweptInstruction, is_resumable_trap, literal_words,
};
use super::instruction_boundaries::merge_intervals;
use super::ranges::is_in_executable_ranges;
use super::targets::{is_memory_varnode, is_target_no_return, normalize_target};
use super::thumb::decode_context_for_address;

/// Most instructions one walk reads.
const INSTRUCTION_LIMIT: usize = 16_384;

/// The starts known so far, each list sorted. A walk never runs into a start
/// other than its own entry.
pub(super) struct Walls<'a> {
    /// Starts taken as given.
    pub firm: &'a [u64],
    /// Starts a scan inferred, which may be wrong: a path to one is open, and
    /// so is an extent that one of them would bound.
    pub inferred: &'a [u64],
}

/// Another function's start.
#[derive(Clone, Copy)]
enum Wall {
    Firm,
    Inferred,
}

impl Wall {
    /// Why an extent is open when its code runs into this start.
    fn run_into(self) -> OpenReason {
        match self {
            Self::Firm => OpenReason::FallsIntoStart,
            Self::Inferred => OpenReason::ReachesInferredStart,
        }
    }
}

impl Walls<'_> {
    /// The start at `address`, when it is not `entry`.
    fn at(&self, entry: u64, address: u64) -> Option<Wall> {
        if address == entry {
            None
        } else if self.firm.binary_search(&address).is_ok() {
            Some(Wall::Firm)
        } else {
            self.inferred
                .binary_search(&address)
                .is_ok()
                .then_some(Wall::Inferred)
        }
    }

    /// The first start past `address`.
    fn next_after(&self, address: u64) -> Option<u64> {
        [self.firm, self.inferred]
            .into_iter()
            .filter_map(|starts| first_after(starts, address))
            .min()
    }
}

/// The first of the sorted `starts` past `address`.
fn first_after(starts: &[u64], address: u64) -> Option<u64> {
    starts
        .get(starts.partition_point(|&start| start <= address))
        .copied()
}

/// Why an extent is open. With more than one reason, the first listed is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum OpenReason {
    DecodeFailure,
    UnresolvedDispatch,
    FallsIntoStart,
    ReachesInferredStart,
    FallsPastFiller,
    InstructionLimit,
    /// Code follows a trap that execution can resume from.
    TrapMayResume,
    /// A call's fall-through is a literal pool, so the call did not return.
    FallsIntoLiteralPool,
    /// Code the walk read lies past a gap nothing explains.
    CodePastGap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Extent {
    /// Every path is explained; the contiguous bytes from the entry end here.
    Closed {
        end: u64,
    },
    Open(OpenReason),
}

/// What one walk found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Walk {
    /// The ranges of the instructions read, sorted and merged.
    pub blocks: Vec<(u64, u64)>,
    /// Call and tail-call targets, sorted.
    pub calls: Vec<u64>,
    /// Whether some path returns, or may.
    pub may_return: bool,
    pub extent: Extent,
}

/// What every walk of one image reads.
pub(super) struct WalkContext<'a> {
    pub binary: &'a LoadedBinary,
    pub frontend: &'a RuntimeSleighFrontend,
    pub decodes: &'a DecodeCache,
    pub executable_ranges: &'a [(u64, u64)],
    pub walls: Walls<'a>,
}

/// Walk the function at `entry`. `no_return` holds the call targets known not
/// to return.
pub(super) fn walk_extent(cx: &WalkContext<'_>, entry: u64, no_return: &BTreeSet<u64>) -> Walk {
    let mut walker = Walker {
        cx,
        isa: Isa::of(cx.binary),
        entry,
        context: decode_context_for_address(cx.binary, cx.frontend, entry, None),
        first_wall: cx.walls.next_after(entry),
        first_firm: first_after(cx.walls.firm, entry),
        no_return,
        instructions: BTreeMap::new(),
        pending: vec![entry],
        after_padding: Vec::new(),
        after_trap: Vec::new(),
        after_call: Vec::new(),
        calls: BTreeSet::new(),
        literals: BTreeSet::new(),
        may_return: false,
        open: None,
    };
    while let Some(start) = walker.pending.pop() {
        walker.follow(start);
    }
    // Code past a call and padding is this function's only when another path
    // reads it too.
    if walker
        .after_padding
        .iter()
        .any(|address| !walker.instructions.contains_key(address))
    {
        walker.open(OpenReason::FallsPastFiller);
    }
    // A trap that can resume ends its path only where nothing can follow it.
    if walker
        .after_trap
        .iter()
        .any(|&address| !walker.nothing_follows(address))
    {
        walker.open(OpenReason::TrapMayResume);
    }
    // Code cannot fall into data: a call just before a literal pool did not
    // return.
    if walker
        .after_call
        .iter()
        .any(|&address| walker.reaches_literal(address))
    {
        walker.open(OpenReason::FallsIntoLiteralPool);
    }

    let blocks = merge_intervals(
        walker
            .instructions
            .iter()
            .map(|(&start, &end)| (start, end))
            .collect(),
    );
    let extent = match walker.open {
        Some(reason) => Extent::Open(reason),
        None => walker.bounded_extent(&blocks),
    };
    Walk {
        may_return: walker.may_return || matches!(extent, Extent::Open(_)),
        calls: walker.calls.into_iter().collect(),
        blocks,
        extent,
    }
}

/// Walk the functions at `entries`. One whose walk finds no way back does not
/// return, so whoever calls it is walked again, until nothing more is learnt.
///
/// A verdict stands: a later walk reads no more than the one that gave it, so a
/// return that one did not find is not there. The later extent may still be
/// open, when what it no longer reads was what explained a path.
pub(super) fn compute_extents(cx: &WalkContext<'_>, entries: &[u64]) -> BTreeMap<u64, Walk> {
    let mut walks = BTreeMap::new();
    let mut no_return = BTreeSet::new();
    // Who calls each target. A new key is a target not yet asked about.
    let mut callers: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let mut pending = entries.to_vec();
    while !pending.is_empty() {
        let round: Vec<(u64, Walk)> = pending
            .par_iter()
            .map(|&entry| (entry, walk_extent(cx, entry, &no_return)))
            .collect();
        let mut unasked = Vec::new();
        for (entry, walk) in &round {
            for &target in &walk.calls {
                callers
                    .entry(target)
                    .or_insert_with(|| {
                        unasked.push(target);
                        BTreeSet::new()
                    })
                    .insert(*entry);
            }
        }
        let mut learnt: Vec<u64> = unasked
            .into_par_iter()
            .filter(|&target| named_no_return(cx, target))
            .collect();
        learnt.extend(
            round
                .iter()
                .filter(|(_, walk)| !walk.may_return)
                .map(|&(entry, _)| entry),
        );
        learnt.retain(|&target| no_return.insert(target));
        walks.extend(round);
        let affected: BTreeSet<u64> = learnt
            .iter()
            .filter_map(|target| callers.get(target))
            .flatten()
            .copied()
            .collect();
        pending = affected.into_iter().collect();
    }
    walks
}

/// Whether what is known before any walk says `target` does not return: a
/// function or import slot so named, or a thunk into such an import.
fn named_no_return(cx: &WalkContext<'_>, target: u64) -> bool {
    if is_in_executable_ranges(target, cx.executable_ranges) {
        cx.decodes
            .is_no_return_target(cx.binary, cx.frontend, target)
    } else {
        // Outside executable code only what the loader declares an import is
        // named: naming another address reads what a data slot holds now, and
        // the program may write another pointer there.
        declares_import(cx.binary, target) && is_target_no_return(cx.binary, target)
    }
}

/// Whether the loader declares `address` an import: a slot it fills with an
/// imported address, or the stand-in it gives an external symbol of a
/// relocatable object.
fn declares_import(binary: &LoadedBinary, address: u64) -> bool {
    binary.iat_symbols.contains_key(&address)
        || binary
            .function_at_exact(address)
            .is_some_and(|function| function.is_import)
}

/// The state of one walk.
struct Walker<'a> {
    cx: &'a WalkContext<'a>,
    isa: Isa,
    entry: u64,
    /// The mode the function runs in.
    context: Option<PackedContextOverride>,
    /// The first other start past the entry.
    first_wall: Option<u64>,
    /// The first firm one, which alone bounds the function.
    first_firm: Option<u64>,
    no_return: &'a BTreeSet<u64>,
    /// Start to end of each instruction read.
    instructions: BTreeMap<u64, u64>,
    /// Branch destinations still to follow.
    pending: Vec<u64>,
    /// Where calls' fall-throughs arrive across alignment padding.
    after_padding: Vec<u64>,
    /// What follows each trap that can resume.
    after_trap: Vec<u64>,
    /// Where calls return to, on ISAs with literal pools.
    after_call: Vec<u64>,
    calls: BTreeSet<u64>,
    /// Literal-pool words read by instructions the sweep did not decode, such
    /// as a Thumb function's in an image it read as ARM.
    literals: BTreeSet<u64>,
    may_return: bool,
    open: Option<OpenReason>,
}

/// A decode the walk can use: a real mnemonic, no longer than its bytes.
fn usable(instruction: &SweptInstruction, window: &[u8]) -> bool {
    !instruction.mnemonic_rejected && (1..=window.len()).contains(&(instruction.length as usize))
}

impl<'a> Walker<'a> {
    fn open(&mut self, reason: OpenReason) {
        self.open = Some(self.open.map_or(reason, |kept| kept.min(reason)));
    }

    fn wall_at(&self, address: u64) -> Option<Wall> {
        self.cx.walls.at(self.entry, address)
    }

    /// The bytes to decode at `address`, when it is executable.
    fn window(&self, address: u64) -> Option<&'a [u8]> {
        is_in_executable_ranges(address, self.cx.executable_ranges)
            .then(|| self.cx.binary.view_bytes(address, COVERAGE_WINDOW_BYTES))
            .flatten()
    }

    fn decode(&self, address: u64) -> Option<SweptInstruction> {
        let bytes = self.window(address)?;
        self.cx
            .decodes
            .instruction(self.cx.frontend, address, bytes, self.context)
            .filter(|instruction| usable(instruction, bytes))
    }

    /// [`Self::decode`] for an instruction on a path, keeping the data it reads
    /// relative to the PC: the sweep recorded that for its own decodes only.
    fn read(&mut self, address: u64) -> Option<SweptInstruction> {
        let bytes = self.window(address)?;
        let instruction = match self.cx.decodes.get(address, bytes, self.context) {
            Some(swept) => swept,
            None => {
                let decoded = self
                    .cx
                    .decodes
                    .decode_single(self.cx.frontend, bytes, address, self.context)
                    .ok()?;
                let data = decoded
                    .references
                    .iter()
                    .filter(|reference| reference.kind == DecodedReferenceKind::RipRelativeAddress);
                self.literals.extend(
                    data.map(|reference| normalize_target(self.cx.binary, reference.target)),
                );
                self.literals.extend(literal_words(
                    self.cx.binary,
                    self.cx.frontend,
                    &decoded,
                    bytes,
                    self.context,
                ));
                SweptInstruction::from_decoded(&decoded)?
            }
        };
        usable(&instruction, bytes).then_some(instruction)
    }

    /// Whether `address` is a word of a literal pool. x86 has none, and what
    /// its PC-relative operands name may be code.
    fn is_literal(&self, address: u64) -> bool {
        self.isa.literal_pools
            && (self.cx.decodes.is_literal_word(address) || self.literals.contains(&address))
    }

    fn lift(&self, address: u64) -> Option<Vec<PcodeOp>> {
        let bytes = self.window(address)?;
        self.cx
            .decodes
            .lift_one(self.cx.frontend, bytes, address, self.context)
            .map(|(ops, _)| ops)
    }

    /// Where a direct branch op goes.
    fn destination(&self, op: &PcodeOp) -> Option<u64> {
        let target = op.inputs.first()?;
        is_memory_varnode(target).then(|| normalize_target(self.cx.binary, target.offset))
    }

    /// Read straight on from `start` until the path ends or joins code already
    /// read.
    fn follow(&mut self, start: u64) {
        let mut at = start;
        // Instructions still under an IT block.
        let mut it_left = 0u8;
        while !self.instructions.contains_key(&at) {
            if let Some(wall) = self.wall_at(at) {
                return self.open(wall.run_into());
            }
            if self.instructions.len() == INSTRUCTION_LIMIT {
                return self.open(OpenReason::InstructionLimit);
            }
            let Some(instruction) = self.read(at) else {
                return self.open(OpenReason::DecodeFailure);
            };
            let next = at.saturating_add(u64::from(instruction.length));
            self.instructions.insert(at, next);
            // A start inside this instruction: the two overlap, so one of them
            // is wrong.
            if let Some(wall) = self
                .cx
                .walls
                .next_after(at)
                .filter(|&start| start < next)
                .and_then(|start| self.wall_at(start))
            {
                return self.open(wall.run_into());
            }

            let in_it_block = it_left > 0;
            it_left = it_left.saturating_sub(1);
            if self.isa.predication && instruction.it_block > 0 {
                it_left = instruction.it_block;
            }
            let goes_on = match instruction.flow_kind {
                // Whatever flow the decoder gives a trap.
                _ if instruction.trap => {
                    let skipped = self.may_be_skipped(at, next, in_it_block);
                    if !skipped && self.can_resume(at) {
                        self.after_trap.push(next);
                    }
                    skipped
                }
                DecodedFlowKind::Return => {
                    self.may_return = true;
                    self.may_be_skipped(at, next, in_it_block)
                }
                DecodedFlowKind::Call => self.call(&instruction, at, next, in_it_block),
                DecodedFlowKind::Jump | DecodedFlowKind::ConditionalJump => {
                    self.jump(&instruction, at, next, in_it_block)
                }
                DecodedFlowKind::None | DecodedFlowKind::Interrupt | DecodedFlowKind::Syscall => {
                    true
                }
            };
            if !goes_on {
                return;
            }
            at = next;
        }
    }

    /// Whether execution can go on past the trap at `address`.
    fn can_resume(&self, address: u64) -> bool {
        self.window(address)
            .and_then(|bytes| {
                self.cx
                    .decodes
                    .decode_single(self.cx.frontend, bytes, address, self.context)
                    .ok()
            })
            .is_some_and(|decoded| is_resumable_trap(&decoded.mnemonic))
    }

    /// Whether a path stopping short of `from` leaves nothing unexplained.
    /// Past any padding there is a firm start, code the walk read, a literal,
    /// zero fill or no instruction at all, or, on x86, the padding ran up to a
    /// function boundary. A scan-inferred start explains nothing: it may be
    /// where the path resumes.
    fn nothing_follows(&self, from: u64) -> bool {
        let mut at = from;
        loop {
            if matches!(self.wall_at(at), Some(Wall::Firm))
                || self.instructions.contains_key(&at)
                || self.is_literal(at)
            {
                return true;
            }
            match self.padding_length(at, self.isa.nops) {
                Some(length) => at += length,
                None => break,
            }
        }
        (self.isa.boundary_ends_trap && at > from && at % self.isa.function_alignment == 0)
            // Zero all through: an instruction may begin with a zero byte.
            || self.decode(at).is_none_or(|instruction| {
                (at..at + u64::from(instruction.length)).all(|at| self.is_zero(at))
            })
    }

    /// Whether only padding and zero bytes lie between `from` and a literal.
    fn reaches_literal(&self, from: u64) -> bool {
        let mut at = from;
        while self.wall_at(at).is_none() {
            if self.is_literal(at) {
                return true;
            }
            if let Some(length) = self.padding_length(at, self.isa.nops) {
                at += length;
            } else if self.is_zero(at) {
                at += 1;
            } else {
                break;
            }
        }
        false
    }

    /// Whether an executable zero byte is at `address`.
    fn is_zero(&self, address: u64) -> bool {
        self.window(address).and_then(<[u8]>::first) == Some(&0)
    }

    /// Whether a condition may skip the instruction at `at`, so that the path
    /// also goes on to `next`.
    fn may_be_skipped(&mut self, at: u64, next: u64, in_it_block: bool) -> bool {
        if in_it_block {
            return true;
        }
        if !self.isa.conditional_flow {
            return false;
        }
        let Some(ops) = self.lift(at) else {
            self.open(OpenReason::DecodeFailure);
            return false;
        };
        ops.iter()
            .any(|op| op.opcode == PcodeOpcode::CBranch && self.destination(op) == Some(next))
    }

    /// Take a call. Returns whether the path goes on to `next`.
    fn call(
        &mut self,
        instruction: &SweptInstruction,
        at: u64,
        next: u64,
        in_it_block: bool,
    ) -> bool {
        let target = instruction
            .call_target()
            .map(|target| normalize_target(self.cx.binary, target));
        // A call to the next instruction only reads the program counter.
        if target == Some(next) {
            return true;
        }
        if let Some(target) = target {
            self.calls.insert(target);
            if self.no_return.contains(&target) && !self.may_be_skipped(at, next, in_it_block) {
                return false;
            }
        }
        if self.isa.literal_pools {
            self.after_call.push(next);
        }
        match self.past_padding(next) {
            Some(resume) => {
                self.after_padding.push(resume);
                false
            }
            None => true,
        }
    }

    /// The length of the instruction at `address` when it is padding: `nop`,
    /// `int3`, or one of the encodings in `forms`.
    fn padding_length(&self, address: u64, forms: &[&[u8]]) -> Option<u64> {
        let instruction = self.decode(address)?;
        let bytes = self.window(address)?.get(..instruction.length as usize)?;
        (instruction.filler || forms.contains(&bytes)).then_some(u64::from(instruction.length))
    }

    /// Where a call's fall-through arrives when only nops lie between and it is
    /// on a function boundary: the call may not have returned, and what follows
    /// may be the next function.
    fn past_padding(&self, from: u64) -> Option<u64> {
        let mut at = from;
        while self.wall_at(at).is_none() {
            // Running into `int3` ends the path; it is not passed over.
            if self.decode(at).is_some_and(|instruction| instruction.trap) {
                break;
            }
            let Some(length) = self.padding_length(at, self.isa.nops) else {
                break;
            };
            at += length;
        }
        (at > from && at % self.isa.function_alignment == 0 && self.wall_at(at).is_none())
            .then_some(at)
    }

    /// Take a jump. Returns whether the path goes on to `next`.
    fn jump(
        &mut self,
        instruction: &SweptInstruction,
        at: u64,
        next: u64,
        in_it_block: bool,
    ) -> bool {
        let conditional = instruction.flow_kind == DecodedFlowKind::ConditionalJump || in_it_block;
        // A jump through memory reports its slot as the decoded target
        // (`jmp [rip+x]`, `ldr pc, [pc]`), so the p-code says where a jump
        // goes -- except a conditional one that cannot load its destination.
        let targets = match instruction.direct_target {
            Some(target) if conditional && !self.isa.predication => {
                Some(vec![normalize_target(self.cx.binary, target)])
            }
            _ => {
                let Some(ops) = self.lift(at) else {
                    self.open(OpenReason::DecodeFailure);
                    return false;
                };
                (!ops.iter().any(|op| op.opcode == PcodeOpcode::BranchInd)).then(|| {
                    ops.iter()
                        .filter(|op| {
                            matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
                        })
                        .filter_map(|op| self.destination(op))
                        .collect()
                })
            }
        };
        // No target is no explanation either: the jump goes somewhere.
        let Some(targets) = targets.filter(|targets: &Vec<u64>| !targets.is_empty()) else {
            self.open(OpenReason::UnresolvedDispatch);
            return conditional;
        };
        let mut goes_on = conditional;
        for target in targets {
            // A branch to the next instruction skips the rest of this one
            // (`rep`), or is a get-PC call spelled as a jump.
            if target == next && (conditional || self.wall_at(next).is_none()) {
                goes_on = true;
            } else if target != at {
                self.edge(at, target, conditional);
            }
        }
        goes_on
    }

    /// A jump at `at` to `target`: within the function, a tail call, or
    /// unexplained.
    fn edge(&mut self, at: u64, target: u64, conditional: bool) {
        match self.wall_at(target) {
            Some(Wall::Inferred) => self.open(OpenReason::ReachesInferredStart),
            Some(Wall::Firm) => self.tail_call(target),
            // Were the start it passes wrong, this would stay in the function.
            None if self.passes_inferred_start(at, target) => {
                self.open(OpenReason::ReachesInferredStart);
            }
            // An unconditional jump back before the entry, or on past the next
            // firm start, leaves the function.
            None if !conditional
                && (target < self.entry || self.first_firm.is_some_and(|wall| target >= wall)) =>
            {
                if is_in_executable_ranges(target, self.cx.executable_ranges) {
                    self.tail_call(target);
                } else {
                    self.open(OpenReason::DecodeFailure);
                }
            }
            None => self.pending.push(target),
        }
    }

    /// Whether the first other start past `from` is inferred and at or short
    /// of `to`.
    fn passes_inferred_start(&self, from: u64, to: u64) -> bool {
        let walls = &self.cx.walls;
        let mut first = walls.next_after(from);
        if first == Some(self.entry) {
            first = walls.next_after(self.entry);
        }
        let passed = first
            .filter(|&start| start <= to)
            .and_then(|start| self.wall_at(start));
        matches!(passed, Some(Wall::Inferred))
    }

    fn tail_call(&mut self, target: u64) {
        self.calls.insert(target);
        self.may_return |= !self.no_return.contains(&target);
    }

    /// The extent of a walk that explained every path. Only a firm start bounds
    /// it: when the end, or code read short of that start, lies past an
    /// inferred one, it is open, since that one may be wrong. Nor is it closed
    /// with code still past the end: a gap nothing explains never shortens a
    /// function.
    fn bounded_extent(&self, blocks: &[(u64, u64)]) -> Extent {
        let bound = self.first_firm.unwrap_or(u64::MAX);
        let end = self.closed_end(blocks, bound);
        let reaches_past = |address: u64| {
            blocks
                .iter()
                .any(|&(start, block_end)| block_end > address && start < bound)
        };
        // The first start of either kind, when it is not the bound, is inferred.
        if self
            .first_wall
            .is_some_and(|wall| wall < bound && (end > wall || reaches_past(wall)))
        {
            Extent::Open(OpenReason::ReachesInferredStart)
        } else if reaches_past(end) {
            Extent::Open(OpenReason::CodePastGap)
        } else {
            Extent::Closed { end }
        }
    }

    /// Where the function ends: the block at the entry, each next one that
    /// only padding separates from it, then the literal pool, all short of
    /// `bound`.
    fn closed_end(&self, blocks: &[(u64, u64)], bound: u64) -> u64 {
        let entry_block = blocks.partition_point(|&(_, end)| end <= self.entry);
        let mut end = blocks[entry_block].1;
        for &(start, block_end) in &blocks[entry_block + 1..] {
            if start >= bound || !self.is_padding(end, start) {
                break;
            }
            end = block_end;
        }
        if self.isa.literal_pools {
            let mut slot = end.next_multiple_of(4);
            if self.is_padding(end, slot) {
                while self.is_literal(slot) && slot + 4 <= bound {
                    slot += 4;
                    end = slot;
                }
            }
        }
        end
    }

    /// Whether `[from, to)` holds only literal-pool words, padding instructions
    /// and zero bytes.
    fn is_padding(&self, from: u64, to: u64) -> bool {
        let mut at = from;
        while at < to {
            if at % 4 == 0 && at + 4 <= to && self.is_literal(at) {
                at += 4;
            } else if let Some(length) = self
                .padding_length(at, self.isa.nops)
                .or_else(|| self.padding_length(at, self.isa.gap_nops))
                .filter(|&length| at + length <= to)
            {
                at += length;
            } else if self.is_zero(at) {
                at += 1;
            } else {
                return false;
            }
        }
        true
    }
}
