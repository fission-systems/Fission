//! The extent of a function, read from its control flow.
//!
//! [`walk_extent`] follows every path from an entry. An extent is *closed* when
//! each path ends in a return, a tail call, a call that does not return or a
//! trap. Anything else leaves it *open*, with no end at all: a published size
//! that is too short silently truncates the function, so a path the walk cannot
//! explain is never guessed at. An indirect jump goes where its table says, or,
//! when no indexed load computes its target, leaves like a tail call.
//!
//! [`compute_extents`] walks the starts that may take a size, asking of the
//! functions they call only whether each returns; [`publish_extents`] writes the
//! proven ends as function sizes.

mod code;
mod isa;
mod nearby;
mod propagate;
mod running;
mod trailer;
mod unreadable;
mod verdicts;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use fission_loader::{FunctionInfo, LoadedBinary};
use fission_pcode_ir::{PcodeOp, PcodeOpcode};
use fission_sleigh::runtime::{
    DecodedFlowKind, DecodedReferenceKind, PackedContextOverride, RuntimeSleighFrontend,
};

use crate::analysis::jump_tables::FunctionDispatches;

use self::isa::Isa;
pub(super) use self::propagate::compute_extents;
#[cfg(test)]
pub(super) use self::{nearby::nearby_dispatches, unreadable::has_unreadable_dispatch};
use super::coverage_decode::{
    COVERAGE_WINDOW_BYTES, DecodeCache, SweptInstruction, is_resumable_trap, literal_words,
};
use super::instruction_boundaries::merge_intervals;
use super::ranges::is_in_executable_ranges;
use super::targets::{is_memory_varnode, normalize_target};
use super::thumb::decode_context_for_address;

/// Most instructions one walk reads.
const INSTRUCTION_LIMIT: usize = 16_384;

/// Most padding one walk reads past its calls, traps and indirect tail calls:
/// a page of one-byte steps. Many functions may lead to the same run of it.
const PADDING_LIMIT: usize = 4096;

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

/// Whether sizes read from walks are published for `binary`'s instruction set.
pub(super) fn publishes_sizes(binary: &LoadedBinary) -> bool {
    Isa::of(binary).publishes_sizes
}

/// The extents the file states.
pub(super) struct StatedExtents {
    /// By start, each with the furthest end of those starting at or before it.
    reach: Vec<(u64, u64)>,
}

impl StatedExtents {
    pub(super) fn of(functions: &[FunctionInfo]) -> Self {
        let mut reach: Vec<(u64, u64)> = functions
            .iter()
            .filter(|function| function.size > 0)
            .map(|function| {
                (
                    function.address,
                    function.address.saturating_add(function.size),
                )
            })
            .collect();
        reach.sort_unstable();
        let mut furthest = 0;
        for (_, end) in &mut reach {
            furthest = furthest.max(*end);
            *end = furthest;
        }
        Self { reach }
    }

    /// Whether a walk's end may become `function`'s size: the file states none,
    /// its start is more than a scan's guess, and no stated extent covers it.
    pub(super) fn may_take_size(&self, function: &FunctionInfo) -> bool {
        if function.size > 0 || function.is_import || function.is_scan_inferred() {
            return false;
        }
        let before = self
            .reach
            .partition_point(|&(start, _)| start <= function.address);
        before == 0 || self.reach[before - 1].1 <= function.address
    }
}

/// Give each function that [may take one](StatedExtents::may_take_size) the
/// size its walk proves. Returns how many of the walks closed and how many
/// stayed open.
///
/// A closed extent holds no other start, so no published size covers one.
pub(super) fn publish_extents(
    functions: &mut [FunctionInfo],
    walks: &BTreeMap<u64, Walk>,
    isa_verified: bool,
) -> (usize, usize) {
    let closed = walks
        .values()
        .filter(|walk| matches!(walk.extent, Extent::Closed { .. }))
        .count();
    let counts = (closed, walks.len() - closed);
    if !isa_verified {
        return counts;
    }
    let stated = StatedExtents::of(functions);
    for function in functions.iter_mut().filter(|f| stated.may_take_size(f)) {
        let Some(&Walk {
            extent: Extent::Closed { end },
            ..
        }) = walks.get(&function.address)
        else {
            continue;
        };
        function.size = end.saturating_sub(function.address);
    }
    counts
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
    /// Code right past the end is the function's own, though no path reads it.
    OwnCodePastEnd,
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
    /// The indirect jumps the walk could not explain, when they are all that
    /// leaves the extent open so far. When code a path read does, following a
    /// jump would only read more, so the function's dispatches cannot close it.
    pub awaited_jumps: Vec<u64>,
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
/// to return, and `dispatches` what the resolver says of the function's
/// indirect jumps: without it none of them is explained.
pub(super) fn walk_extent(
    cx: &WalkContext<'_>,
    entry: u64,
    no_return: &BTreeSet<u64>,
    dispatches: Option<&FunctionDispatches>,
) -> Walk {
    let mut walker = Walker::new(cx, entry, Callees::Known(no_return), dispatches);
    while let Some(start) = walker.pending.pop() {
        walker.follow(start);
    }
    let awaits_dispatches = walker.open.is_none();
    // Where another reason stands, dispatches nobody resolved are not one.
    if !walker.unexplained_jumps.is_empty() && (awaits_dispatches || dispatches.is_some()) {
        walker.open(OpenReason::UnresolvedDispatch);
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
    // So does an indirect jump taken for a tail call: it may be a jump within
    // the function whose target was not followed (a label kept in a global or
    // an object and read back).
    if walker
        .after_tail_call
        .iter()
        .any(|&address| !walker.nothing_follows(address))
    {
        walker.open(OpenReason::UnresolvedDispatch);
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
        // A table the reader cut short may have dropped the case that returns.
        may_return: walker.may_return || walker.followed_table || matches!(extent, Extent::Open(_)),
        calls: walker.calls.into_iter().collect(),
        awaited_jumps: if awaits_dispatches {
            walker.unexplained_jumps
        } else {
            Vec::new()
        },
        blocks,
        extent,
    }
}

/// Where a jump goes.
enum Destinations {
    /// Where its encoding or its p-code says, which may be nowhere.
    Known(Vec<u64>),
    Indirect,
    /// It does not lift.
    Unread,
}

/// What a walk knows of the functions it calls.
enum Callees<'a> {
    /// These do not return, and every other does.
    Known(&'a BTreeSet<u64>),
    /// Nothing yet: a path stops at each call whose return it needs, listed as
    /// the callee and where the call returns to. A tail call returns nowhere.
    Awaited(Vec<(u64, Option<u64>)>),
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
    callees: Callees<'a>,
    dispatches: Option<&'a FunctionDispatches>,
    /// The indirect jumps met that nothing explains.
    unexplained_jumps: Vec<u64>,
    /// Whether the targets of a resolved dispatch were followed.
    followed_table: bool,
    /// Start to end of each instruction read.
    instructions: BTreeMap<u64, u64>,
    /// Branch destinations still to follow.
    pending: Vec<u64>,
    /// Where calls' fall-throughs arrive across alignment padding.
    after_padding: Vec<u64>,
    /// What follows each trap that can resume.
    after_trap: Vec<u64>,
    /// What follows each indirect tail call that cannot be skipped.
    after_tail_call: Vec<u64>,
    /// Where calls return to, on ISAs with literal pools.
    after_call: Vec<u64>,
    calls: BTreeSet<u64>,
    /// Literal-pool words read by instructions the sweep did not decode, such
    /// as a Thumb function's in an image it read as ARM.
    literals: BTreeSet<u64>,
    /// How much more [padding](PADDING_LIMIT) is read.
    padding_left: Cell<usize>,
    may_return: bool,
    open: Option<OpenReason>,
}

/// A decode the walk can use: a real mnemonic, no longer than its bytes.
fn usable(instruction: &SweptInstruction, window: &[u8]) -> bool {
    !instruction.mnemonic_rejected && (1..=window.len()).contains(&(instruction.length as usize))
}

impl<'a> Walker<'a> {
    fn new(
        cx: &'a WalkContext<'a>,
        entry: u64,
        callees: Callees<'a>,
        dispatches: Option<&'a FunctionDispatches>,
    ) -> Self {
        Self {
            cx,
            isa: Isa::of(cx.binary),
            entry,
            context: decode_context_for_address(cx.binary, cx.frontend, entry, None),
            first_wall: cx.walls.next_after(entry),
            first_firm: first_after(cx.walls.firm, entry),
            callees,
            dispatches,
            unexplained_jumps: Vec::new(),
            followed_table: false,
            instructions: BTreeMap::new(),
            pending: vec![entry],
            after_padding: Vec::new(),
            after_trap: Vec::new(),
            after_tail_call: Vec::new(),
            after_call: Vec::new(),
            calls: BTreeSet::new(),
            literals: BTreeSet::new(),
            padding_left: Cell::new(PADDING_LIMIT),
            may_return: false,
            open: None,
        }
    }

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
    /// where the path resumes. Neither does padding past the limit.
    fn nothing_follows(&self, from: u64) -> bool {
        let mut at = from;
        loop {
            if matches!(self.wall_at(at), Some(Wall::Firm))
                || self.instructions.contains_key(&at)
                || self.is_literal(at)
            {
                return true;
            }
            let Some(length) = self.padding_length(at, self.isa.nops) else {
                break;
            };
            if !self.may_pass_padding() {
                return false;
            }
            at = at.saturating_add(length);
        }
        (self.isa.boundary_ends_trap && at > from && at % self.isa.function_alignment == 0)
            // Zero all through: an instruction may begin with a zero byte.
            || self.decode(at).is_none_or(|instruction| {
                (at..at.saturating_add(u64::from(instruction.length))).all(|at| self.is_zero(at))
            })
    }

    /// Whether only padding and zero bytes lie between `from` and a literal, or
    /// may, when there are more of them than the limit.
    fn reaches_literal(&self, from: u64) -> bool {
        let mut at = from;
        while self.wall_at(at).is_none() {
            if self.is_literal(at) {
                return true;
            }
            let length = match self.padding_length(at, self.isa.nops) {
                Some(length) => length,
                None if self.is_zero(at) => 1,
                None => break,
            };
            if !self.may_pass_padding() {
                return true;
            }
            at = at.saturating_add(length);
        }
        false
    }

    /// Take one step over padding. `false` when the walk has taken all it may.
    fn may_pass_padding(&self) -> bool {
        let left = self.padding_left.get();
        self.padding_left.set(left.saturating_sub(1));
        left > 0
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
            let may_not_return = match &self.callees {
                Callees::Known(no_return) => no_return.contains(&target),
                Callees::Awaited(_) => true,
            };
            if may_not_return && !self.may_be_skipped(at, next, in_it_block) {
                if let Callees::Awaited(awaited) = &mut self.callees {
                    awaited.push((target, Some(next)));
                }
                return false;
            }
        }
        if self.isa.literal_pools {
            self.after_call.push(next);
        }
        match self.past_padding(next) {
            Some(resume) => {
                match self.callees {
                    Callees::Known(_) => self.after_padding.push(resume),
                    // Either another path reads it or the extent is open, and
                    // then the function may return: no less than reading on
                    // here can show.
                    Callees::Awaited(_) => self.pending.push(resume),
                }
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
    /// may be the next function. The extent is open when that takes more padding
    /// than the limit.
    fn past_padding(&mut self, from: u64) -> Option<u64> {
        let mut at = from;
        while self.wall_at(at).is_none() {
            // Running into `int3` ends the path; it is not passed over.
            if self.decode(at).is_some_and(|instruction| instruction.trap) {
                break;
            }
            let Some(length) = self.padding_length(at, self.isa.nops) else {
                break;
            };
            if !self.may_pass_padding() {
                self.open(OpenReason::FallsPastFiller);
                return None;
            }
            at = at.saturating_add(length);
        }
        (at > from && at % self.isa.function_alignment == 0 && self.wall_at(at).is_none())
            .then_some(at)
    }

    /// Where the jump at `at` goes. A jump through memory reports its slot as
    /// the decoded target (`jmp [rip+x]`, `ldr pc, [pc]`), so the p-code says
    /// where a jump goes -- except a conditional one that cannot load its
    /// destination, and one the encoding says is direct.
    fn destinations(
        &self,
        instruction: &SweptInstruction,
        at: u64,
        conditional: bool,
    ) -> Destinations {
        let direct = (conditional && !self.isa.predication)
            || self
                .window(at)
                .and_then(<[u8]>::first)
                .is_some_and(|&byte| self.isa.direct_jumps.includes(byte));
        if let Some(target) = instruction.direct_target.filter(|_| direct) {
            return Destinations::Known(vec![normalize_target(self.cx.binary, target)]);
        }
        let Some(ops) = self.lift(at) else {
            return Destinations::Unread;
        };
        if ops.iter().any(|op| op.opcode == PcodeOpcode::BranchInd) {
            return Destinations::Indirect;
        }
        Destinations::Known(
            ops.iter()
                .filter(|op| matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch))
                .filter_map(|op| self.destination(op))
                .collect(),
        )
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
        let targets = match self.destinations(instruction, at, conditional) {
            Destinations::Known(targets) => targets,
            Destinations::Indirect => return self.indirect_jump(at, next, conditional),
            Destinations::Unread => {
                self.open(OpenReason::DecodeFailure);
                return false;
            }
        };
        // No target is no explanation either: the jump goes somewhere.
        if targets.is_empty() {
            self.open(OpenReason::UnresolvedDispatch);
            return conditional;
        }
        self.jump_to(&targets, at, next, conditional)
    }

    /// Take an indirect jump: to its table's targets, or out of the function
    /// when it is no table dispatch.
    fn indirect_jump(&mut self, at: u64, next: u64, conditional: bool) -> bool {
        let dispatches = self.dispatches;
        match dispatches.and_then(|known| known.targets.get(&at)) {
            Some(targets) => {
                let targets: Vec<u64> = targets
                    .iter()
                    .map(|&target| normalize_target(self.cx.binary, target))
                    .collect();
                self.followed_table = true;
                return self.jump_to(&targets, at, next, conditional);
            }
            // A virtual or callback tail call.
            None if dispatches.is_some_and(|known| known.is_tail_call(at)) => {
                self.may_return = true;
                if !conditional {
                    self.after_tail_call.push(next);
                }
            }
            None => self.unexplained_jumps.push(at),
        }
        conditional
    }

    /// Follow the jump at `at` to each of `targets`. Returns whether the path
    /// goes on to `next`.
    fn jump_to(&mut self, targets: &[u64], at: u64, next: u64, conditional: bool) -> bool {
        let mut goes_on = conditional;
        for &target in targets {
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
        match &mut self.callees {
            Callees::Known(no_return) => self.may_return |= !no_return.contains(&target),
            Callees::Awaited(awaited) => awaited.push((target, None)),
        }
    }

    /// The extent of a walk that explained every path. Only a firm start bounds
    /// it: when the end, or code read short of that start, lies past an
    /// inferred one, it is open, since that one may be wrong. Nor is it closed
    /// with code still past the end: a gap nothing explains never shortens a
    /// function, and neither does code of its own that no path read.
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
        } else if reaches_past(end) || self.may_have_dropped_a_case(end) {
            Extent::Open(OpenReason::CodePastGap)
        } else if self.own_code_follows(end) {
            Extent::Open(OpenReason::OwnCodePastEnd)
        } else {
            Extent::Closed { end }
        }
    }

    /// Whether a followed table may have led to only some of its cases: the
    /// reader stops at the first entry outside the function (a cold case
    /// ahead of it, say) and keeps those before. So only padding may lie
    /// between the end and the next firm start. A scan-inferred start there
    /// explains nothing, as it may be a dropped case.
    fn may_have_dropped_a_case(&self, end: u64) -> bool {
        if !self.followed_table {
            return false;
        }
        let limit = self.first_firm.or_else(|| {
            let section = self.cx.binary.executable_section_containing(self.entry)?;
            Some(section.virtual_address.saturating_add(section.virtual_size))
        });
        !limit.is_some_and(|limit| self.is_padding(end, limit))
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
