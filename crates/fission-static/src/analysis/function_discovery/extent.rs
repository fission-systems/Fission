//! The extent of a function, read from its control flow.
//!
//! [`walk_extent`] follows every path from an entry. An extent is *closed* when
//! each path ends in a return, a tail call, a call that does not return or a
//! trap. Anything else leaves it *open*, with no end at all: a published size
//! that is too short silently truncates the function, so a path the walk cannot
//! explain is never guessed at.

use std::collections::{BTreeMap, BTreeSet};

use fission_loader::LoadedBinary;
use fission_pcode_ir::{PcodeOp, PcodeOpcode};
use fission_sleigh::runtime::{
    DecodedFlowKind, DecodedReferenceKind, PackedContextOverride, RuntimeSleighFrontend,
};

use super::coverage_decode::{
    COVERAGE_WINDOW_BYTES, DecodeCache, SweptInstruction, is_resumable_trap, literal_words,
};
use super::instruction_boundaries::merge_intervals;
use super::ranges::is_in_executable_ranges;
use super::targets::{is_memory_varnode, normalize_target};
use super::thumb::decode_context_for_address;

/// Most instructions one walk reads.
const INSTRUCTION_LIMIT: usize = 16_384;

/// What gas pads 32-bit x86 with besides `nop`: `mov` and `lea` forms that
/// leave their register as it was. `x86gcc_patterns.xml` lists them as filler;
/// the two with a `cs` prefix are what newer gas emits.
const I386_NOPS: &[&[u8]] = &[
    &[0x89, 0xf6],
    &[0x8d, 0x76, 0x00],
    &[0x8d, 0x74, 0x26, 0x00],
    &[0x2e, 0x8d, 0x74, 0x26, 0x00],
    &[0x8d, 0xb6, 0x00, 0x00, 0x00, 0x00],
    &[0x8d, 0xbf, 0x00, 0x00, 0x00, 0x00],
    &[0x8d, 0xb4, 0x26, 0x00, 0x00, 0x00, 0x00],
    &[0x8d, 0xbc, 0x27, 0x00, 0x00, 0x00, 0x00],
    &[0x2e, 0x8d, 0xb4, 0x26, 0x00, 0x00, 0x00, 0x00],
];

/// What MSVC pads i386 loops with besides `nop`. A gap between blocks may hold
/// these, but a call's fall-through is not carried past them: `mov edi, edi`
/// also starts a hot-patchable function.
const MSVC_I386_NOPS: &[&[u8]] = &[
    &[0x8b, 0xff],
    &[0x8d, 0x49, 0x00],
    &[0x8d, 0x64, 0x24, 0x00],
    &[0x8d, 0x9b, 0x00, 0x00, 0x00, 0x00],
    &[0x8d, 0xa4, 0x24, 0x00, 0x00, 0x00, 0x00],
];

/// Little-endian ARM's padding where there is no `nop` instruction:
/// `mov r8, r8` in Thumb state, `mov r0, r0` in ARM state.
const ARM_NOPS: &[&[u8]] = &[&[0xc0, 0x46], &[0x00, 0x00, 0xa0, 0xe1]];

/// The starts known so far, each list sorted. A walk never runs into a start
/// other than its own entry.
pub(super) struct Walls<'a> {
    /// Starts taken as given.
    pub firm: &'a [u64],
    /// Starts a scan inferred, which may be wrong: any path to one is open.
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
            .filter_map(|starts| starts.get(starts.partition_point(|&start| start <= address)))
            .min()
            .copied()
    }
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

/// What the walk needs to know about an instruction set.
#[derive(Clone, Copy)]
struct Isa {
    /// The boundary a function after nop padding starts on.
    function_alignment: u64,
    /// ARM: IT blocks predicate the instructions after them, and a conditional
    /// jump may load its destination.
    predication: bool,
    /// Returns, traps and calls can be conditional (ARM's condition field,
    /// PowerPC's `beqlr`). x86 and AArch64 have no such form, so nothing is
    /// lifted to look for one.
    conditional_flow: bool,
    /// PC-relative literal pools follow functions.
    literal_pools: bool,
    /// Encodings that pad like a `nop` under another mnemonic.
    nops: &'static [&'static [u8]],
    /// More of them that only a gap between blocks is read past.
    gap_nops: &'static [&'static [u8]],
}

impl Isa {
    fn of(binary: &LoadedBinary) -> Self {
        let language = binary
            .load_spec()
            .map_or(binary.arch_spec.as_str(), |spec| {
                spec.pair.language_id.as_str()
            });
        let mut fields = language.split(':');
        let processor = fields.next().unwrap_or_default();
        let (endian, size) = (fields.next(), fields.next());
        let i386 = processor == "x86" && size == Some("32");
        Self {
            function_alignment: if processor == "x86" { 16 } else { 4 },
            predication: processor == "ARM",
            conditional_flow: !matches!(processor, "x86" | "AARCH64"),
            literal_pools: processor != "x86",
            nops: match (processor, endian) {
                _ if i386 => I386_NOPS,
                ("ARM", Some("LE")) => ARM_NOPS,
                _ => &[],
            },
            gap_nops: if i386 { MSVC_I386_NOPS } else { &[] },
        }
    }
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

/// The state of one walk.
struct Walker<'a> {
    cx: &'a WalkContext<'a>,
    isa: Isa,
    entry: u64,
    /// The mode the function runs in.
    context: Option<PackedContextOverride>,
    /// The first other start past the entry.
    first_wall: Option<u64>,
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

    /// Whether a path stopping short of `address` leaves nothing unexplained:
    /// another start, code the walk read, a literal, padding, zero fill or no
    /// instruction at all is there.
    fn nothing_follows(&self, address: u64) -> bool {
        self.instructions.contains_key(&address)
            || self.wall_at(address).is_some()
            || self.is_literal(address)
            || self.padding_length(address, self.isa.nops).is_some()
            // Zero all through: an instruction may begin with a zero byte.
            || self.decode(address).is_none_or(|instruction| {
                (address..address + u64::from(instruction.length)).all(|at| self.is_zero(at))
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
                self.edge(target, conditional);
            }
        }
        goes_on
    }

    /// A jump to `target`: within the function, a tail call, or unexplained.
    fn edge(&mut self, target: u64, conditional: bool) {
        match self.wall_at(target) {
            Some(Wall::Inferred) => self.open(OpenReason::ReachesInferredStart),
            Some(Wall::Firm) => self.tail_call(target),
            // An unconditional jump back before the entry, or on past the next
            // start, leaves the function.
            None if !conditional
                && (target < self.entry || self.first_wall.is_some_and(|wall| target >= wall)) =>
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

    fn tail_call(&mut self, target: u64) {
        self.calls.insert(target);
        self.may_return |= !self.no_return.contains(&target);
    }

    /// The extent of a walk that explained every path: closed, unless code it
    /// read is still past the end and before the next start. A gap nothing
    /// explains never shortens a function.
    fn bounded_extent(&self, blocks: &[(u64, u64)]) -> Extent {
        let end = self.closed_end(blocks);
        let wall = self.first_wall.unwrap_or(u64::MAX);
        if blocks
            .iter()
            .any(|&(start, block_end)| block_end > end && start < wall)
        {
            Extent::Open(OpenReason::CodePastGap)
        } else {
            Extent::Closed { end }
        }
    }

    /// Where the function ends: the block at the entry, each next one that
    /// only padding separates from it, then the literal pool, all short of the
    /// next start.
    fn closed_end(&self, blocks: &[(u64, u64)]) -> u64 {
        let wall = self.first_wall.unwrap_or(u64::MAX);
        let entry_block = blocks.partition_point(|&(_, end)| end <= self.entry);
        let mut end = blocks[entry_block].1;
        for &(start, block_end) in &blocks[entry_block + 1..] {
            if start >= wall || !self.is_padding(end, start) {
                break;
            }
            end = block_end;
        }
        if self.isa.literal_pools {
            let mut slot = end.next_multiple_of(4);
            if self.is_padding(end, slot) {
                while self.is_literal(slot) && slot + 4 <= wall {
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
