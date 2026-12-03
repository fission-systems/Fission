//! Checks for the live-range facts.
//!
//! * Liveness: the per-value covers (the existing computation, reused here)
//!   against a brute-force forward path search written in this file.
//! * Interference: interval tests against explicit sets of positions.
//! * Barrier crossings: against the availability analysis, which reaches the
//!   same answer by a different route, and against the concrete interpreter.
//! * Identity transfers: against the concrete interpreter, in both byte
//!   orders.
//! * The existing hull covers and guard crossings: shown to contain the exact
//!   ones, and how much more they contain is counted.

use super::super::ssa_test_support::*;
use super::*;
use fission_midend_core::ir::{SSA_ENTRY_PREDECESSOR, SsaDynamicGuardKind, SsaValueDefinition};
use std::collections::{BTreeMap, BTreeSet};

struct Analysed {
    f: PcodeFunction,
    ssa: NirScalarSsa,
    successors: Vec<Vec<usize>>,
    predecessors: Vec<Vec<usize>>,
    ranges: SsaLiveRanges,
}

fn try_analyse_in(f: PcodeFunction, byte_order: ByteOrder) -> Option<Analysed> {
    let built = build_ssa(&f);
    let ranges = compute_ssa_live_ranges(
        &f,
        &built.ssa,
        &built.successors,
        &built.predecessors,
        byte_order,
    )?;
    Some(Analysed {
        f,
        ssa: built.ssa,
        successors: built.successors,
        predecessors: built.predecessors,
        ranges,
    })
}

fn analyse_in(f: PcodeFunction, byte_order: ByteOrder) -> Analysed {
    try_analyse_in(f, byte_order).expect("fixture is supported")
}

fn analyse(f: PcodeFunction) -> Analysed {
    analyse_in(f, ByteOrder::Little)
}

impl Analysed {
    /// The single SSA value written by the op at `(block, op)`.
    fn out(&self, block: u32, op: u32) -> SsaValueId {
        let pieces = &self.ssa.operation_outputs[&SsaOpSite { block, op }];
        assert_eq!(pieces.len(), 1, "fixture output is one piece");
        pieces[0].value
    }

    fn class_of(&self, value: SsaValueId) -> SsaHighVariableId {
        self.ssa.value_high_variables[value.0 as usize]
    }

    fn block_end(&self, block: usize) -> u32 {
        self.f.blocks[block].ops.len() as u32 * 2 + 3
    }
}

type Point = (u32, u32);

fn points_of(cover: &[SsaCoverBlock]) -> BTreeSet<Point> {
    cover
        .iter()
        .flat_map(|interval| (interval.start..interval.end_exclusive).map(|p| (interval.block, p)))
        .collect()
}

// ------------------------------------------------------ brute-force liveness

/// Is `value` needed at or after `(block, position)`? A forward search for a
/// use that stops wherever the value would be defined afresh.
fn brute_live(a: &Analysed, value: SsaValueId, block: usize, position: u32) -> bool {
    let definition = a.ssa.values[value.0 as usize].definition;
    let reads = |block: usize, op: usize| {
        (0..a.f.blocks[block].ops[op].inputs.len()).any(|input| {
            a.ssa
                .operation_inputs
                .get(&SsaUseSite {
                    block: block as u32,
                    op: op as u32,
                    input: input as u32,
                })
                .is_some_and(|pieces| pieces.iter().any(|piece| piece.value == value))
        })
    };
    let used_by_successor_phi = |block: usize| {
        a.ssa.phis.values().flatten().any(|phi| {
            phi.operands
                .iter()
                .any(|operand| operand.predecessor as usize == block && operand.value == value)
        })
    };

    let mut visited = BTreeSet::new();
    let mut work = vec![(block, position)];
    while let Some((block, from)) = work.pop() {
        let ops = a.f.blocks[block].ops.len();
        let mut redefined = false;
        for op in 0..ops {
            if read_position(op as u32) >= from && reads(block, op) {
                return true;
            }
            // Past this operation the value is a new one.
            if definition
                == SsaValueDefinition::Operation(SsaOpSite {
                    block: block as u32,
                    op: op as u32,
                })
                && definition_position(op as u32) > from
            {
                redefined = true;
                break;
            }
        }
        if redefined {
            continue;
        }
        if used_by_successor_phi(block) && from <= ops as u32 * 2 + 2 {
            return true;
        }
        for &successor in &a.successors[block] {
            // Entering the block of its own phi makes it a new value.
            if definition
                == (SsaValueDefinition::Phi {
                    block: successor as u32,
                })
            {
                continue;
            }
            if visited.insert(successor) {
                work.push((successor, 0));
            }
        }
    }
    false
}

/// Blocks the entry can reach. Liveness is a statement about executions; a
/// block nothing reaches has none, and the SSA gives it no values.
fn reachable_blocks(a: &Analysed) -> BTreeSet<usize> {
    let mut reachable = BTreeSet::from([0usize]);
    let mut work = vec![0usize];
    while let Some(block) = work.pop() {
        for &successor in &a.successors[block] {
            if reachable.insert(successor) {
                work.push(successor);
            }
        }
    }
    reachable
}

/// Every position at which `value` is live, by brute force. A value nothing
/// reads still occupies the position of its definition, as in the covers.
fn brute_cover(a: &Analysed, value: SsaValueId) -> BTreeSet<Point> {
    let reachable = reachable_blocks(a);
    let entry_has_preds = a
        .predecessors
        .first()
        .is_some_and(|p| p.iter().any(|pred| reachable.contains(pred)));
    let (def_block, def_position) = match a.ssa.values[value.0 as usize].definition {
        SsaValueDefinition::Input => (
            if entry_has_preds {
                SSA_ENTRY_PREDECESSOR
            } else {
                0u32
            },
            0u32,
        ),
        SsaValueDefinition::Phi { block } => (block, 0),
        SsaValueDefinition::Operation(site) => (site.block, definition_position(site.op)),
    };
    let mut live = BTreeSet::new();
    for block in reachable {
        for position in 0..a.block_end(block) {
            // Before its own definition in the defining block it does not exist.
            if block as u32 == def_block && position < def_position {
                continue;
            }
            if brute_live(a, value, block, position) {
                live.insert((block as u32, position));
            }
        }
    }
    if live.is_empty() && def_block != SSA_ENTRY_PREDECESSOR {
        live.insert((def_block, def_position));
    }
    live
}

// --------------------------------------------------------- hand fixtures

const A: u64 = 0;
const B: u64 = 4;
const T1: u64 = 0x100;
const T2: u64 = 0x108;
const T3: u64 = 0x110;
const I: u64 = 0x20;

#[test]
fn a_value_is_live_from_its_definition_to_its_last_read() {
    let a = analyse(func(vec![vec![
        copy(uni(T1, 4), reg(A, 4)),          // op 0: defines t1 at position 2
        copy(uni(T2, 4), reg(B, 4)),          // op 1
        add(uni(T3, 4), uni(T1, 4), c(1, 4)), // op 2: reads t1 at position 5
        ret(),
    ]]));
    let t1 = a.out(0, 0);
    assert_eq!(
        a.ranges.value_cover(t1),
        &[SsaCoverBlock {
            block: 0,
            start: 2,
            end_exclusive: 6
        }]
    );
    // t3 begins where t1 ends, so an operation's result never interferes
    // with an operand it is the last reader of.
    assert!(!a.ranges.values_interfere(t1, a.out(0, 2)));
    assert!(a.ranges.values_interfere(t1, a.out(0, 1)));
}

#[test]
fn a_hole_inside_a_block_is_not_an_interference() {
    // b1 is the body of a loop over i:
    //   op 0  again = i < 10   last read of the phi of i
    //   op 1  t2 = 5           lives only until op 2: the hole
    //   op 2  i  = t2 + 1      the value that goes round the back edge
    //   op 3  t2 = 0           so the first t2 is not what the header's phi of t2 keeps alive
    let again = uni(0x180, 1);
    let a = analyse(func(vec![
        vec![copy(reg(I, 4), c(0, 4))],
        vec![
            set(
                again.clone(),
                PcodeOpcode::IntLess,
                vec![reg(I, 4), c(10, 4)],
            ),
            copy(uni(T2, 4), c(5, 4)),
            add(reg(I, 4), uni(T2, 4), c(1, 4)),
            copy(uni(T2, 4), c(0, 4)),
            cbranch(1, again),
        ],
        vec![ret()],
    ]));
    let phi = a.ssa.phis[&1]
        .iter()
        .find(|phi| phi.storage.offset == I)
        .expect("phi of i")
        .output;
    let next = a.out(1, 2);
    let hole = a.out(1, 1);
    let loop_class = a.class_of(phi);
    assert_eq!(
        a.class_of(next),
        loop_class,
        "the phi and its back-edge value are one variable"
    );
    let hole_class = a.class_of(hole);

    // The class of i is live at the top (the phi) and at the bottom (the new
    // value) of the block; t2 lives strictly between.
    assert!(
        hull_groups_interfere(&a.ssa, loop_class, hole_class),
        "the hull spans the hole"
    );
    // Holes are easy to lose: a copy of i read after the hole joins the class
    // of i and is live across it, and any temporary written in a loop is kept
    // alive to the end of the block by the header's phi for its storage.
    assert!(
        !a.ranges.groups_interfere(loop_class, hole_class),
        "nothing is live there"
    );
    assert!(
        a.ranges
            .exact_group_cover(loop_class)
            .iter()
            .filter(|c| c.block == 1)
            .count()
            >= 2
    );
}

#[test]
fn a_value_crosses_a_call_only_when_it_is_needed_afterwards() {
    let a = analyse(func(vec![vec![
        copy(uni(T1, 4), reg(A, 4)),             // op 0: read after the call
        copy(uni(T2, 4), reg(B, 4)),             // op 1: last read before the call
        add(uni(T3, 4), uni(T2, 4), c(1, 4)),    // op 2
        call(),                                  // op 3
        add(uni(0x118, 4), uni(T1, 4), c(1, 4)), // op 4
        ret(),
    ]]));
    let site = SsaOpSite { block: 0, op: 3 };
    assert_eq!(a.ranges.crossed_barriers(a.out(0, 0)), &[site]);
    assert!(a.ranges.crossed_barriers(a.out(0, 1)).is_empty());
    assert!(
        a.ranges.crossed_barriers(a.out(0, 2)).is_empty(),
        "dead before the call"
    );
    assert!(
        a.ranges.crossed_barriers(a.out(0, 4)).is_empty(),
        "defined after the call"
    );
}

#[test]
fn a_barrier_is_not_crossed_by_what_it_reads_or_writes() {
    // A user op that reads one value and writes another.
    let a = analyse(func(vec![vec![
        copy(uni(T1, 4), reg(A, 4)),
        set(
            uni(T2, 4),
            PcodeOpcode::CallOther,
            vec![c(7, 4), uni(T1, 4)],
        ),
        copy(uni(T3, 4), uni(T2, 4)),
        ret(),
    ]]));
    assert!(
        a.ranges.crossed_barriers(a.out(0, 0)).is_empty(),
        "its last read is the barrier itself"
    );
    assert!(
        a.ranges.crossed_barriers(a.out(0, 1)).is_empty(),
        "it is the barrier's own result"
    );
}

#[test]
fn a_call_inside_a_loop_is_crossed_by_what_the_loop_carries() {
    // i goes round the loop and the call sits between its update and the
    // back edge.
    let a = analyse(func(vec![
        vec![copy(reg(I, 4), c(0, 4))],
        vec![
            add(reg(I, 4), reg(I, 4), c(1, 4)),
            call(),
            cbranch(1, reg(8, 1)),
        ],
        vec![ret()],
    ]));
    assert_eq!(
        a.ranges.crossed_barriers(a.out(1, 0)),
        &[SsaOpSite { block: 1, op: 1 }]
    );
}

#[test]
fn entry_block_branch_target_receives_caller_phi_and_full_loop_covers() {
    // b0: t1 = i; i = i + 1; if (r8) goto b0
    // Entry block is a loop header: `i` gets a block-0 phi joining the caller's
    // input (along SSA_ENTRY_PREDECESSOR) with the back-edge add output, and
    // read-only input `r8`'s live cover wraps all the way around b0.
    let f = func(vec![
        vec![
            copy(uni(T1, 4), reg(I, 4)),
            add(reg(I, 4), reg(I, 4), c(1, 4)),
            cbranch(0, reg(8, 1)),
        ],
        vec![ret()],
    ]);
    let a = analyse_in(f, ByteOrder::Little);
    let phi = a
        .ssa
        .phis
        .get(&0)
        .and_then(|phis| phis.iter().find(|phi| phi.storage.offset == I))
        .expect("block 0 should receive phi for loop-carried register i");
    assert_eq!(
        phi.operands
            .iter()
            .map(|operand| operand.predecessor)
            .collect::<Vec<_>>(),
        vec![0, SSA_ENTRY_PREDECESSOR]
    );
    assert_eq!(
        a.ssa.operation_inputs[&SsaUseSite {
            block: 0,
            op: 0,
            input: 0
        }][0]
            .value,
        phi.output
    );
    let r8_input = a
        .ssa
        .inputs
        .iter()
        .find(|(storage, _)| storage.offset == 8)
        .map(|(_, id)| *id)
        .expect("r8 input");
    assert_eq!(
        points_of(a.ranges.value_cover(r8_input)),
        brute_cover(&a, r8_input)
    );
    assert_eq!(
        points_of(a.ranges.value_cover(phi.output)),
        brute_cover(&a, phi.output)
    );
}

#[test]
fn zero_extension_into_a_split_register_is_an_identity_of_the_low_piece() {
    // The issue's `rsi = zext(esi)`: the 4-byte read splits the 8-byte
    // register into two pieces, so the extension has one input piece and two
    // output pieces. The low one is a copy.
    let f = || {
        func(vec![vec![
            copy(uni(T1, 4), reg(A, 4)),
            set(reg(A, 8), PcodeOpcode::IntZExt, vec![reg(A, 4)]),
            ret(),
        ]])
    };
    let little = analyse_in(f(), ByteOrder::Little);
    let site = SsaOpSite { block: 0, op: 1 };
    let outputs = &little.ssa.operation_outputs[&site];
    assert_eq!(outputs.len(), 2, "the register is split");
    let low = outputs
        .iter()
        .find(|piece| piece.byte_offset == 0)
        .unwrap()
        .value;
    let transfers: Vec<_> = little
        .ranges
        .identity_transfers()
        .iter()
        .filter(|t| t.site == site)
        .collect();
    assert_eq!(transfers.len(), 1);
    assert_eq!(transfers[0].output, low);

    // On a big-endian machine the low-order bytes are the *high* offsets, and
    // the piece at offset 0 is the high half: it is not a copy of anything.
    let big = analyse_in(f(), ByteOrder::Big);
    assert!(
        big.ranges
            .identity_transfers()
            .iter()
            .all(|t| t.site != site || t.output != low)
    );
}

#[test]
fn truncation_and_copies_are_identities_of_the_pieces_they_keep() {
    use PcodeOpcode::*;
    let a = analyse(func(vec![vec![
        set(uni(T1, 2), SubPiece, vec![reg(A, 4), c(0, 4)]), // low half
        set(uni(T2, 2), SubPiece, vec![reg(A, 4), c(2, 4)]), // high half
        set(uni(T3, 4), IntSExt, vec![reg(B, 2)]),
        copy(uni(0x118, 2), reg(A, 2)),
        ret(),
    ]]));
    let at = |op: u32| {
        a.ranges
            .identity_transfers()
            .iter()
            .filter(|t| t.site == SsaOpSite { block: 0, op })
            .count()
    };
    // The 2-byte read at op 3 splits the 4-byte register in two; each
    // SUBPIECE is one of the halves, whole.
    assert_eq!(at(0), 1);
    assert_eq!(at(1), 1);
    // The sign extension keeps its input in the low two bytes, but its
    // output is a 4-byte temporary nothing splits: no piece lines up.
    assert_eq!(at(2), 0);
    assert_eq!(at(3), 1);
}

// ------------------------------------------------- oracle-backed checks

/// Raw bytes of an SSA value's storage, no byte-order interpretation.
fn storage_of(ssa: &NirScalarSsa, value: SsaValueId) -> (u64, u64, u32) {
    let s = ssa.values[value.0 as usize].storage;
    (s.space_id, s.offset, s.size)
}

fn modelled(ssa: &NirScalarSsa, value: SsaValueId) -> bool {
    let (space, offset, size) = storage_of(ssa, value);
    space != RAM || offset + u64::from(size) <= 64
}

/// What the interpreter is asked to confirm.
#[derive(Default, Clone)]
struct Claims {
    /// `(input, output)`: the output piece's bytes after the op equal the
    /// input piece's bytes before it.
    transfers: BTreeMap<(usize, usize), Vec<(SsaValueId, SsaValueId)>>,
    /// Values that must still hold what their definition wrote, per reading op.
    intact_at: BTreeMap<(usize, usize), Vec<SsaValueId>>,
    /// Values defined by each op, and by each block's phis, to record.
    defined_at: BTreeMap<(usize, usize), Vec<SsaValueId>>,
    phis_at: BTreeMap<usize, Vec<SsaValueId>>,
}

struct Checker<'a> {
    ssa: &'a NirScalarSsa,
    claims: &'a Claims,
    run: u64,
    sampled: Vec<Vec<u8>>,
    written: BTreeMap<SsaValueId, Vec<u8>>,
    checked: u64,
}

impl Checker<'_> {
    fn bytes(&self, m: &mut Machine, value: SsaValueId) -> Vec<u8> {
        let (space, offset, size) = storage_of(self.ssa, value);
        m.bytes(space, offset, size)
    }
}

impl Observer for Checker<'_> {
    fn enter_block(&mut self, m: &mut Machine, block: usize) -> Result<(), Violation> {
        for &value in self.claims.phis_at.get(&block).into_iter().flatten() {
            let bytes = self.bytes(m, value);
            self.written.insert(value, bytes);
        }
        Ok(())
    }

    fn before_op(&mut self, m: &mut Machine, block: usize, op: usize) -> Result<(), Violation> {
        for &value in self
            .claims
            .intact_at
            .get(&(block, op))
            .into_iter()
            .flatten()
        {
            let Some(written) = self.written.get(&value).cloned() else {
                continue; // its definition did not run in this execution
            };
            let now = self.bytes(m, value);
            self.checked += 1;
            if now != written {
                return Err(Violation(format!(
                    "run {}: block {block} op {op} reads {value:?}, which crosses no barrier, but its storage holds {now:02x?}, not the {written:02x?} its definition wrote",
                    self.run
                )));
            }
        }
        self.sampled = self
            .claims
            .transfers
            .get(&(block, op))
            .into_iter()
            .flatten()
            .map(|&(input, _)| self.bytes(m, input))
            .collect();
        Ok(())
    }

    fn after_op(&mut self, m: &mut Machine, block: usize, op: usize) -> Result<(), Violation> {
        let sampled = std::mem::take(&mut self.sampled);
        let transfers = self
            .claims
            .transfers
            .get(&(block, op))
            .into_iter()
            .flatten();
        for (&(input, output), before) in transfers.zip(&sampled) {
            let after = self.bytes(m, output);
            self.checked += 1;
            if *before != after {
                return Err(Violation(format!(
                    "run {}: block {block} op {op}: {output:?} should copy {input:?} ({before:02x?}) but holds {after:02x?}",
                    self.run
                )));
            }
        }
        for &value in self
            .claims
            .defined_at
            .get(&(block, op))
            .into_iter()
            .flatten()
        {
            let bytes = self.bytes(m, value);
            self.written.insert(value, bytes);
        }
        Ok(())
    }
}

/// The claims of `ranges`, as storage ranges for the interpreter.
fn claims_of(a: &Analysed) -> Claims {
    let mut claims = Claims::default();
    for transfer in a.ranges.identity_transfers() {
        if modelled(&a.ssa, transfer.input) && modelled(&a.ssa, transfer.output) {
            claims
                .transfers
                .entry((transfer.site.block as usize, transfer.site.op as usize))
                .or_default()
                .push((transfer.input, transfer.output));
        }
    }

    let availability =
        SsaAvailability::compute(&a.f, &a.ssa, &a.successors, &a.predecessors, usize::MAX)
            .expect("availability");
    // A value whose live range crosses no call must still be in its storage
    // at every read. That is a statement about registers and temporaries
    // written by operations that run unconditionally; a block with an
    // instruction-local branch makes neither its definitions nor the order of
    // its reads certain.
    let reliable = |value: SsaValueId| {
        let defined_in_plain_block = match a.ssa.values[value.0 as usize].definition {
            SsaValueDefinition::Input => false,
            SsaValueDefinition::Phi { block } => !availability.is_opaque(block as usize),
            SsaValueDefinition::Operation(site) => !availability.is_opaque(site.block as usize),
        };
        defined_in_plain_block
            && availability.tracks_value(value)
            && modelled(&a.ssa, value)
            && a.ranges.crossed_barriers(value).is_empty()
    };
    for (site, pieces) in &a.ssa.operation_outputs {
        claims
            .defined_at
            .entry((site.block as usize, site.op as usize))
            .or_default()
            .extend(
                pieces
                    .iter()
                    .map(|piece| piece.value)
                    .filter(|&v| modelled(&a.ssa, v)),
            );
    }
    for (block, phis) in &a.ssa.phis {
        claims.phis_at.entry(*block as usize).or_default().extend(
            phis.iter()
                .map(|phi| phi.output)
                .filter(|&v| modelled(&a.ssa, v)),
        );
    }
    for (site, pieces) in &a.ssa.operation_inputs {
        if availability.is_opaque(site.block as usize) {
            continue;
        }
        for piece in pieces {
            if reliable(piece.value) {
                claims
                    .intact_at
                    .entry((site.block as usize, site.op as usize))
                    .or_default()
                    .push(piece.value);
            }
        }
    }
    claims
}

/// Run the interpreter in the byte order the facts were computed for.
fn check_claims(a: &Analysed, claims: &Claims, big: bool, runs: u64) -> Result<u64, Violation> {
    let mut checked = 0;
    for run in 0..runs {
        let mut checker = Checker {
            ssa: &a.ssa,
            claims,
            run,
            sampled: Vec::new(),
            written: BTreeMap::new(),
            checked: 0,
        };
        execute(&a.f, run, big, &mut checker)?;
        checked += checker.checked;
    }
    Ok(checked)
}

const FUNCTIONS: u64 = 600;
const RUNS: u64 = 48;

#[test]
fn value_covers_are_exactly_the_brute_force_live_positions() {
    let (mut values, mut positions) = (0u64, 0u64);
    let mut declined = 0u64;
    for seed in 0..300 {
        let Some(a) = try_analyse_in(random_function(seed), ByteOrder::Little) else {
            declined += 1;
            continue;
        };
        let reachable = reachable_blocks(&a);
        for value in &a.ssa.values {
            let expected = brute_cover(&a, value.id);
            // The existing walk follows predecessors of an input's uses into
            // blocks nothing reaches; those positions mean nothing.
            let actual: BTreeSet<Point> = points_of(a.ranges.value_cover(value.id))
                .into_iter()
                .filter(|(block, _)| reachable.contains(&(*block as usize)))
                .collect();
            assert_eq!(
                actual,
                expected,
                "seed {seed} value {:?} ({:?})\n{}",
                value.id,
                value.definition,
                describe(&a.f)
            );
            values += 1;
            positions += expected.len() as u64;
        }
    }
    eprintln!(
        "liveness: 300 functions ({declined} declined), {values} SSA values, {positions} live positions equal to brute force"
    );
}

#[test]
fn exact_interference_is_a_shared_position_and_the_hull_only_adds_to_it() {
    let (mut pairs, mut exact, mut hull_only, mut same_storage_hull_only) =
        (0u64, 0u64, 0u64, 0u64);
    for seed in 0..FUNCTIONS {
        let Some(a) = try_analyse_in(random_function(seed), ByteOrder::Little) else {
            continue;
        };
        let classes = a.ssa.high_variables.len();
        let points: Vec<BTreeSet<Point>> = a
            .ssa
            .high_variables
            .iter()
            .map(|class| {
                class
                    .members
                    .iter()
                    .flat_map(|&member| points_of(a.ranges.value_cover(member)))
                    .collect()
            })
            .collect();
        for left in 0..classes {
            // The stored group cover is the same set of positions, merged.
            assert_eq!(
                points_of(a.ranges.exact_group_cover(SsaHighVariableId(left as u32))),
                points[left],
                "seed {seed} class {left}"
            );
            for right in left + 1..classes {
                let (l, r) = (
                    SsaHighVariableId(left as u32),
                    SsaHighVariableId(right as u32),
                );
                let shares_a_position = !points[left].is_disjoint(&points[right]);
                assert_eq!(
                    a.ranges.groups_interfere(l, r),
                    shares_a_position,
                    "seed {seed} classes {left} {right}"
                );
                let hull = hull_groups_interfere(&a.ssa, l, r);
                assert!(
                    hull || !shares_a_position,
                    "seed {seed}: the hull must not miss an interference"
                );
                pairs += 1;
                exact += u64::from(shares_a_position);
                if hull && !shares_a_position {
                    hull_only += 1;
                    let (lf, rf) = (
                        &a.ssa.high_variables[left].storage_family,
                        &a.ssa.high_variables[right].storage_family,
                    );
                    same_storage_hull_only += u64::from(lf.iter().any(|s| rf.contains(s)));
                }
            }
        }
    }
    eprintln!(
        "interference over {FUNCTIONS} functions: {pairs} class pairs; {exact} really interfere; the hull reports {hull_only} more ({same_storage_hull_only} of them between classes sharing a storage)"
    );
}

#[test]
fn barrier_crossings_agree_with_availability_and_with_execution() {
    let (mut functions_compared, mut values_compared, mut crossing_values) = (0u64, 0u64, 0u64);
    let mut checked = 0u64;
    for seed in 0..FUNCTIONS {
        let Some(a) = try_analyse_in(random_function(seed), ByteOrder::Little) else {
            continue;
        };
        let claims = claims_of(&a);
        match check_claims(&a, &claims, false, RUNS) {
            Ok(n) => checked += n,
            Err(Violation(msg)) => panic!("seed {seed}: {msg}\n{}", describe(&a.f)),
        }

        // A second route to the same answer: availability says, per read,
        // whether the storage still holds the value. Without instruction-
        // local branches the only thing that can end that is a barrier.
        let availability =
            SsaAvailability::compute(&a.f, &a.ssa, &a.successors, &a.predecessors, usize::MAX)
                .unwrap();
        if (0..a.f.blocks.len()).any(|block| availability.is_opaque(block)) {
            continue;
        }
        functions_compared += 1;
        let mut lost: BTreeSet<SsaValueId> = BTreeSet::new();
        for (block, pcode_block) in a.f.blocks.iter().enumerate() {
            for op in 0..pcode_block.ops.len() {
                let site = SsaOpSite {
                    block: block as u32,
                    op: op as u32,
                };
                let held: BTreeSet<SsaValueId> = availability
                    .holders_before(&a.f, &a.ssa, site)
                    .into_iter()
                    .collect();
                for input in 0..pcode_block.ops[op].inputs.len() {
                    let use_site = SsaUseSite {
                        block: site.block,
                        op: site.op,
                        input: input as u32,
                    };
                    for piece in a.ssa.operation_inputs.get(&use_site).into_iter().flatten() {
                        if !held.contains(&piece.value) {
                            lost.insert(piece.value);
                        }
                    }
                }
            }
        }
        for phis in a.ssa.phis.values() {
            for phi in phis {
                for operand in &phi.operands {
                    if operand.predecessor != SSA_ENTRY_PREDECESSOR
                        && !availability.held_at_exit(operand.predecessor as usize, operand.value)
                    {
                        lost.insert(operand.value);
                    }
                }
            }
        }
        for value in &a.ssa.values {
            if !availability.tracks_value(value.id) {
                continue;
            }
            let crosses = !a.ranges.crossed_barriers(value.id).is_empty();
            assert_eq!(
                crosses,
                lost.contains(&value.id),
                "seed {seed} {:?}: crossings {:?}\n{}",
                value.id,
                a.ranges.crossed_barriers(value.id),
                describe(&a.f)
            );
            values_compared += 1;
            crossing_values += u64::from(crosses);
        }
    }
    eprintln!(
        "barriers: {functions_compared} functions without instruction-local branches, {values_compared} values, {crossing_values} cross a barrier, identical to availability; interpreter confirmed {checked} reads and transfers"
    );
    assert!(crossing_values > 200 && checked > 10_000);
}

#[test]
fn identity_transfers_hold_in_both_byte_orders() {
    let mut report = Vec::new();
    for (name, order, big) in [
        ("little", ByteOrder::Little, false),
        ("big", ByteOrder::Big, true),
    ] {
        let (mut transfers, mut beyond_existing, mut coalescable, mut checked) =
            (0u64, 0u64, 0u64, 0u64);
        for seed in 0..FUNCTIONS {
            let Some(a) = try_analyse_in(random_function(seed), order) else {
                continue;
            };
            let claims = Claims {
                intact_at: BTreeMap::new(),
                ..claims_of(&a)
            };
            match check_claims(&a, &claims, big, RUNS) {
                Ok(n) => checked += n,
                Err(Violation(msg)) => {
                    panic!("seed {seed} ({name}-endian): {msg}\n{}", describe(&a.f))
                }
            }
            for transfer in a.ranges.identity_transfers() {
                transfers += 1;
                let op = &a.f.blocks[transfer.site.block as usize].ops[transfer.site.op as usize];
                let outputs = a.ssa.operation_outputs[&transfer.site].len();
                let inputs = a.ssa.operation_inputs[&SsaUseSite {
                    block: transfer.site.block,
                    op: transfer.site.op,
                    input: 0,
                }]
                    .len();
                // What `build_out_of_ssa_facts` considers today: COPY or CAST
                // with the same number of pieces on both sides.
                let existing_rule =
                    matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::Cast) && outputs == inputs;
                if !existing_rule {
                    beyond_existing += 1;
                    coalescable +=
                        u64::from(!a.ranges.values_interfere(transfer.input, transfer.output));
                }
            }
        }
        report.push(format!(
            "{name}-endian: {transfers} identity transfers, {beyond_existing} outside the existing COPY/CAST equal-piece rule, {coalescable} of those with non-interfering ends; interpreter confirmed {checked}"
        ));
        assert!(
            beyond_existing > 50 && checked > 1000,
            "{name}: {transfers} {beyond_existing} {checked}"
        );
    }
    for line in report {
        eprintln!("transfers, {line}");
    }
}

#[test]
fn existing_guard_crossings_contain_the_exact_ones() {
    let (mut exact, mut existing_only, mut call_guards) = (0u64, 0u64, 0u64);
    for seed in 0..FUNCTIONS {
        let Some(a) = try_analyse_in(random_function(seed), ByteOrder::Little) else {
            continue;
        };
        let is_call_guard = |site: &SsaOpSite| {
            a.ssa
                .dynamic_guards
                .get(site)
                .is_some_and(|guard| guard.kind == SsaDynamicGuardKind::Call)
        };
        call_guards += a
            .ssa
            .dynamic_guards
            .keys()
            .filter(|site| is_call_guard(site))
            .count() as u64;
        for class in &a.ssa.high_variables {
            let existing: BTreeSet<SsaOpSite> = class
                .crossing_guards
                .iter()
                .copied()
                .filter(|site| is_call_guard(site))
                .collect();
            let mine: BTreeSet<SsaOpSite> = class
                .members
                .iter()
                .flat_map(|&member| a.ranges.crossed_barriers(member).iter().copied())
                .filter(|site| is_call_guard(site))
                .collect();
            assert!(
                mine.is_subset(&existing),
                "seed {seed} class {:?}: exact crossings {mine:?} not all in the existing {existing:?}\n{}",
                class.id,
                describe(&a.f)
            );
            exact += mine.len() as u64;
            existing_only += (existing.len() - mine.len()) as u64;
        }
    }
    eprintln!(
        "guard crossings over {FUNCTIONS} functions ({call_guards} call guards): {exact} (class, call) crossings are exact; the existing facts report {existing_only} more"
    );
    assert!(
        call_guards > 100,
        "the generator must produce calls the SSA guards"
    );
}

// ------------------------------------------------------ negative controls

fn controlled() -> Analysed {
    analyse(func(vec![vec![
        copy(uni(T1, 4), reg(A, 4)),
        call(),
        copy(uni(T2, 4), uni(T1, 4)),
        set(reg(B, 8), PcodeOpcode::IntZExt, vec![reg(B, 4)]),
        copy(uni(T3, 4), reg(B, 4)),
        ret(),
    ]]))
}

#[test]
fn checker_accepts_the_correct_facts() {
    let a = controlled();
    assert!(!a.ranges.identity_transfers().is_empty());
    assert!(check_claims(&a, &claims_of(&a), false, 32).unwrap() > 0);
}

#[test]
fn checker_rejects_a_value_wrongly_said_to_cross_nothing() {
    let mut a = controlled();
    let t1 = a.out(0, 0);
    assert!(!a.ranges.crossed_barriers(t1).is_empty());
    a.ranges.crossings[t1.0 as usize].clear();
    assert!(check_claims(&a, &claims_of(&a), false, 32).is_err());
}

#[test]
fn checker_rejects_a_fabricated_identity_transfer() {
    let mut a = controlled();
    let t1 = a.out(0, 0);
    // After the copy at op 4, t3 holds b, not t1.
    a.ranges.transfers.push(IdentityTransfer {
        site: SsaOpSite { block: 0, op: 4 },
        output: a.out(0, 4),
        input: t1,
    });
    assert!(check_claims(&a, &claims_of(&a), false, 32).is_err());
}

#[test]
fn brute_force_liveness_rejects_a_stretched_cover() {
    let mut a = controlled();
    let t2 = a.out(0, 2);
    a.ranges.value_covers[t2.0 as usize][0].end_exclusive += 2;
    assert_ne!(points_of(a.ranges.value_cover(t2)), brute_cover(&a, t2));
}
