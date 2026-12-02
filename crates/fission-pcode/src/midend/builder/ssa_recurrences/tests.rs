//! Checks for loop recurrences and back-edge counts.
//!
//! Two oracles. The solver is compared with brute force (step the sequence
//! until it leaves or has visited every state) for **every** input at 4 bits
//! and a stride of inputs at 6 bits. The loop facts are compared with the
//! concrete interpreter in `ssa_test_support`: it counts back-edge traversals
//! per loop entry and reads each recurrence's storage on every arrival at the
//! header.

use super::super::ssa_test_support::*;
use super::super::ssa_value_facts::{ValueFactsConfig, compute_ssa_value_facts};
use super::*;

// ------------------------------------------------------------ the solver

/// Brute force: the sequence has at most `2^bits` distinct states, so after
/// that many arrivals without leaving it never leaves.
fn brute(start: u64, step: u64, test: &ExitTest, bits: u32) -> Solved {
    let m = mask(bits);
    let mut value = start & m;
    for k in 0..=m + 1 {
        if !test.stays(value, bits) {
            return Solved::Leaves(k);
        }
        value = (value + (step & m)) & m;
    }
    Solved::Never
}

const COMPARES: [Compare; 6] = [
    Compare::Ult,
    Compare::Ule,
    Compare::Slt,
    Compare::Sle,
    Compare::Eq,
    Compare::Ne,
];

fn all_tests(
    bits: u32,
    offsets: &[u64],
    bounds: impl Iterator<Item = u64> + Clone,
) -> Vec<ExitTest> {
    let mut tests = Vec::new();
    for compare in COMPARES {
        for recurrence_on_left in [true, false] {
            for stay_when_true in [true, false] {
                for &offset in offsets {
                    for bound in bounds.clone() {
                        tests.push(ExitTest {
                            compare,
                            recurrence_on_left,
                            bound,
                            offset: offset & mask(bits),
                            stay_when_true,
                        });
                    }
                }
            }
        }
    }
    tests
}

#[test]
fn solver_matches_brute_force_for_every_input_at_4_bits() {
    let bits = 4u32;
    let tests = all_tests(bits, &[0, 1, 3, 15], 0..16);
    let (mut cases, mut closed) = (0u64, 0u64);
    for test in &tests {
        for start in 0..16u64 {
            for step in 0..16u64 {
                let expected = brute(start, step, test, bits);
                assert_eq!(
                    solve_backedge_count(start, step, test, bits, 64),
                    expected,
                    "start {start} step {step} {test:?}"
                );
                // With no budget only the closed forms and the first probe
                // can answer: whatever they say must be right.
                let unbudgeted = solve_backedge_count(start, step, test, bits, 0);
                if unbudgeted != Solved::Unknown {
                    assert_eq!(
                        unbudgeted, expected,
                        "closed form: start {start} step {step} {test:?}"
                    );
                }
                if closed_form(start, step, test, bits).is_some() {
                    closed += 1;
                }
                cases += 1;
            }
        }
    }
    eprintln!("solver at 4 bits: {cases} cases, {closed} answered by a closed form");
}

#[test]
fn solver_matches_brute_force_on_a_stride_at_6_bits() {
    let bits = 6u32;
    let tests = all_tests(bits, &[0, 1, 63], (0..64).step_by(7));
    let mut cases = 0u64;
    for test in &tests {
        for start in (0..64u64).step_by(5) {
            for step in 0..64u64 {
                let expected = brute(start, step, test, bits);
                assert_eq!(
                    solve_backedge_count(start, step, test, bits, 256),
                    expected,
                    "start {start} step {step} {test:?}"
                );
                if let Some(answer) = closed_form(start, step, test, bits) {
                    assert_eq!(
                        answer, expected,
                        "closed form: start {start} step {step} {test:?}"
                    );
                }
                cases += 1;
            }
        }
    }
    eprintln!("solver at 6 bits: {cases} cases");
}

#[test]
fn solver_answers_wide_loops_without_stepping() {
    // 32- and 64-bit counts far beyond any budget, by closed form alone.
    let count_up = ExitTest {
        compare: Compare::Ult,
        recurrence_on_left: true,
        bound: 3_000_000_000,
        offset: 0,
        stay_when_true: true,
    };
    assert_eq!(
        solve_backedge_count(0, 3, &count_up, 32, 0),
        Solved::Leaves(1_000_000_000)
    );
    let until_equal = ExitTest {
        compare: Compare::Ne,
        recurrence_on_left: true,
        bound: 0,
        offset: 0,
        stay_when_true: true,
    };
    // Counting down by one from n reaches 0 after n steps.
    assert_eq!(
        solve_backedge_count(1 << 40, u64::MAX, &until_equal, 64, 0),
        Solved::Leaves(1 << 40)
    );
    // Stepping by 2 from an odd start never reaches 0.
    assert_eq!(
        solve_backedge_count(1, 2, &until_equal, 64, 0),
        Solved::Never
    );
    // Stepping by 3 wraps round to hit 0 eventually: 3k = -1 (mod 2^8), k = 85.
    assert_eq!(
        solve_backedge_count(1, 3, &until_equal, 8, 0),
        Solved::Leaves(85)
    );
    // A count-up whose last step would wrap has no closed form and, with no
    // budget to step, stays unknown rather than guessing.
    let near_top = ExitTest {
        bound: u64::MAX - 1,
        ..count_up
    };
    assert_eq!(
        solve_backedge_count(0, 4, &near_top, 64, 0),
        Solved::Unknown
    );
}

// --------------------------------------------------------- loop analysis

struct Analysed {
    f: PcodeFunction,
    ssa: NirScalarSsa,
    result: LoopRecurrences,
}

fn analyse_with(f: PcodeFunction, config: &RecurrenceConfig) -> Analysed {
    let built = build_ssa(&f);
    let facts = compute_ssa_value_facts(
        &f,
        &built.ssa,
        &built.successors,
        &built.predecessors,
        &ValueFactsConfig::default(),
    );
    let result = compute_loop_recurrences(
        &f,
        &built.ssa,
        &built.successors,
        &built.predecessors,
        &built.idom,
        &facts,
        config,
    );
    Analysed {
        f,
        ssa: built.ssa,
        result,
    }
}

fn analyse(f: PcodeFunction) -> Analysed {
    analyse_with(f, &RecurrenceConfig::default())
}

impl Analysed {
    fn only_loop(&self) -> &LoopFacts {
        let loops = self.result.loops();
        assert_eq!(loops.len(), 1, "fixture has one supported loop");
        &loops[0]
    }

    /// The recurrence of the header phi living in `storage`.
    fn recurrence_in(&self, facts: &LoopFacts, storage: &Varnode) -> Option<Recurrence> {
        facts.recurrences.iter().copied().find(|recurrence| {
            let s = self.ssa.values[recurrence.value.0 as usize].storage;
            (s.space_id, s.offset, s.size) == (storage.space_id, storage.offset, storage.size)
        })
    }
}

/// Per-loop bookkeeping while the interpreter runs.
struct LoopState {
    facts: LoopFacts,
    storages: Vec<Varnode>,
    inside: bool,
    trips: u64,
    entry_values: Vec<u64>,
}

struct LoopChecker {
    loops: Vec<LoopState>,
    previous: Option<usize>,
    run: u64,
    /// (loop entries that later left the loop, back-edge traversals checked)
    exits_seen: u64,
    arrivals_seen: u64,
}

impl LoopChecker {
    fn new(a: &Analysed, loops: &[LoopFacts], run: u64) -> Self {
        let loops = loops
            .iter()
            .map(|facts| LoopState {
                storages: facts
                    .recurrences
                    .iter()
                    .map(|recurrence| {
                        let s = a.ssa.values[recurrence.value.0 as usize].storage;
                        Varnode {
                            space_id: s.space_id,
                            offset: s.offset,
                            size: s.size,
                            is_constant: false,
                            constant_val: 0,
                        }
                    })
                    .collect(),
                facts: facts.clone(),
                inside: false,
                trips: 0,
                entry_values: Vec::new(),
            })
            .collect();
        Self {
            loops,
            previous: None,
            run,
            exits_seen: 0,
            arrivals_seen: 0,
        }
    }
}

impl Observer for LoopChecker {
    fn enter_block(&mut self, m: &mut Machine, block: usize) -> Result<(), Violation> {
        let run = self.run;
        let previous = self.previous.replace(block);
        for state in &mut self.loops {
            let header = state.facts.header as usize;
            let latch = state.facts.latch as usize;
            if block == header {
                let back_edge = state.inside && previous == Some(latch);
                if back_edge {
                    state.trips += 1;
                    self.arrivals_seen += 1;
                    match state.facts.trip {
                        TripFact::Exact(limit) | TripFact::AtMost(limit) if state.trips > limit => {
                            return Err(Violation(format!(
                                "run {run}: loop at block {header}: back edge taken {} times, fact is {:?}",
                                state.trips, state.facts.trip
                            )));
                        }
                        _ => {}
                    }
                } else {
                    state.inside = true;
                    state.trips = 0;
                    state.entry_values = state
                        .storages
                        .iter()
                        .map(|storage| m.read(storage))
                        .collect();
                }
                for (index, recurrence) in state.facts.recurrences.iter().enumerate() {
                    let actual = m.read(&state.storages[index]);
                    let expected = state.entry_values[index]
                        .wrapping_add(state.trips.wrapping_mul(recurrence.step))
                        & mask(recurrence.bits);
                    if actual != expected {
                        return Err(Violation(format!(
                            "run {run}: loop at block {header}: arrival {} holds {actual:#x}, recurrence {recurrence:?} from entry {:#x} gives {expected:#x}",
                            state.trips, state.entry_values[index]
                        )));
                    }
                    if !back_edge {
                        if let Some(start) = recurrence.start {
                            if actual != start {
                                return Err(Violation(format!(
                                    "run {run}: loop at block {header}: entered with {actual:#x}, start is {start:#x}"
                                )));
                            }
                        }
                    }
                }
            } else if state.inside && !state.facts.body.contains(&(block as u32)) {
                state.inside = false;
                self.exits_seen += 1;
                let wrong = match state.facts.trip {
                    TripFact::Exact(count) => state.trips != count,
                    TripFact::Endless => true,
                    TripFact::AtMost(_) | TripFact::Unknown => false,
                };
                if wrong {
                    return Err(Violation(format!(
                        "run {run}: loop at block {header}: left after {} back-edge traversals, fact is {:?}",
                        state.trips, state.facts.trip
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Run `f` and check `loops` against it. Returns (exits, arrivals) observed.
fn check_loops(a: &Analysed, loops: &[LoopFacts], runs: u64) -> Result<(u64, u64), Violation> {
    let (mut exits, mut arrivals) = (0, 0);
    for run in 0..runs {
        for big in [false, true] {
            let mut checker = LoopChecker::new(a, loops, run);
            execute_bounded(&a.f, run, big, 6000, &mut checker)?;
            exits += checker.exits_seen;
            arrivals += checker.arrivals_seen;
        }
    }
    Ok((exits, arrivals))
}

fn check(a: &Analysed, runs: u64) -> Result<(u64, u64), Violation> {
    check_loops(a, a.result.loops(), runs)
}

// --------------------------------------------------------- hand fixtures

const I: u64 = 0x20;
const N: u64 = 0x28;
const COND: u64 = 0x180;

fn iv(size: u32) -> Varnode {
    reg(I, size)
}

fn cond() -> Varnode {
    uni(COND, 1)
}

fn cmp(opcode: PcodeOpcode, a: Varnode, b: Varnode) -> PcodeOp {
    set(cond(), opcode, vec![a, b])
}

/// `i = start; do { i += step } while (i CMP bound);`
fn do_while(size: u32, start: i64, step: i64, opcode: PcodeOpcode, bound: i64) -> PcodeFunction {
    func(vec![
        vec![copy(iv(size), c(start, size))],
        vec![
            add(iv(size), iv(size), c(step, size)),
            cmp(opcode, iv(size), c(bound, size)),
            cbranch(1, cond()),
        ],
        vec![ret()],
    ])
}

#[test]
fn a_counted_do_while_loop() {
    // i = 0; do { i += 1 } while (i < 10): the body runs 10 times, the back
    // edge is taken 9 times.
    let a = analyse(do_while(4, 0, 1, PcodeOpcode::IntLess, 10));
    let facts = a.only_loop();
    assert_eq!((facts.header, facts.latch), (1, 1));
    let recurrence = a.recurrence_in(facts, &iv(4)).expect("i is a recurrence");
    assert_eq!(
        (recurrence.step, recurrence.start, recurrence.bits),
        (1, Some(0), 32)
    );
    assert_eq!(facts.trip, TripFact::Exact(9));
    let (exits, arrivals) = check(&a, 8).unwrap();
    assert!(
        exits > 0 && arrivals > 0,
        "the oracle must see the loop run and end"
    );
}

#[test]
fn a_counted_while_loop_tested_at_the_header() {
    // b1: if (i < 10) goto b3 else fall to b2 (exit);  b3: i += 1; goto b1
    let a = analyse(func(vec![
        vec![copy(iv(4), c(0, 4))],
        vec![
            cmp(PcodeOpcode::IntLess, iv(4), c(10, 4)),
            cbranch(3, cond()),
        ],
        vec![ret()],
        vec![add(iv(4), iv(4), c(1, 4)), branch(1)],
    ]));
    let facts = a.only_loop();
    assert_eq!((facts.header, facts.latch), (1, 3));
    assert_eq!(facts.trip, TripFact::Exact(10));
    assert!(check(&a, 8).unwrap().0 > 0);
}

#[test]
fn a_loop_that_stays_when_the_branch_is_not_taken() {
    // b1 (latch): i += 1; if (10 <= i) goto b3 (exit); falls into b2 (header)
    let a = analyse(func(vec![
        vec![copy(iv(4), c(0, 4)), branch(2)],
        vec![
            add(iv(4), iv(4), c(1, 4)),
            cmp(PcodeOpcode::IntLessEqual, c(10, 4), iv(4)),
            cbranch(3, cond()),
        ],
        vec![branch(1)],
        vec![ret()],
    ]));
    let facts = a.only_loop();
    assert_eq!((facts.header, facts.latch), (2, 1));
    // i reaches 10 on the tenth pass through the latch, which leaves: the
    // nine before it fell through into the header.
    assert_eq!(facts.trip, TripFact::Exact(9));
    assert!(check(&a, 8).unwrap().0 > 0);
}

#[test]
fn a_decreasing_loop_and_a_signed_one() {
    // i = 10; do { i -= 1 } while (i != 0)
    let down = analyse(func(vec![
        vec![copy(iv(4), c(10, 4))],
        vec![
            set(iv(4), PcodeOpcode::IntSub, vec![iv(4), c(1, 4)]),
            cmp(PcodeOpcode::IntNotEqual, iv(4), c(0, 4)),
            cbranch(1, cond()),
        ],
        vec![ret()],
    ]));
    let facts = down.only_loop();
    assert_eq!(down.recurrence_in(facts, &iv(4)).unwrap().step, 0xffff_ffff);
    assert_eq!(facts.trip, TripFact::Exact(9));
    assert!(check(&down, 8).unwrap().0 > 0);

    // i = -3; do { i += 2 } while (i <s 4): -1, 1, 3, 5 -> 3 back edges.
    let signed = analyse(do_while(1, -3, 2, PcodeOpcode::IntSLess, 4));
    assert_eq!(signed.only_loop().trip, TripFact::Exact(3));
    assert!(check(&signed, 8).unwrap().0 > 0);
}

#[test]
fn machine_wraparound_is_followed_not_assumed_away() {
    // 1-byte i = 250; do { i += 3 } while (i != 1): 253, 0, 3, ... wraps and
    // only reaches 1 after going round. The count is whatever the machine does.
    let a = analyse(do_while(1, 250, 3, PcodeOpcode::IntNotEqual, 1));
    let facts = a.only_loop();
    let TripFact::Exact(count) = facts.trip else {
        panic!("expected an exact count, got {:?}", facts.trip);
    };
    assert!(count > 3, "it does not stop at the first pass");
    assert!(check(&a, 4).unwrap().0 > 0);

    // i = 0; do { i += 2 } while (i != 1): never odd, never leaves.
    let endless = analyse(do_while(1, 0, 2, PcodeOpcode::IntNotEqual, 1));
    assert_eq!(endless.only_loop().trip, TripFact::Endless);
    let (exits, arrivals) = check(&endless, 4).unwrap();
    assert!(exits == 0 && arrivals > 100);
}

#[test]
fn an_unknown_start_gives_a_recurrence_but_no_count() {
    // i comes from the caller.
    let a = analyse(func(vec![
        vec![copy(uni(0x100, 4), c(0, 4))],
        vec![
            add(iv(4), iv(4), c(4, 4)),
            cmp(PcodeOpcode::IntLess, iv(4), c(100, 4)),
            cbranch(1, cond()),
        ],
        vec![ret()],
    ]));
    let facts = a.only_loop();
    let recurrence = a.recurrence_in(facts, &iv(4)).unwrap();
    assert_eq!((recurrence.step, recurrence.start), (4, None));
    assert_eq!(facts.trip, TripFact::Unknown);
    check(&a, 32).unwrap();
}

#[test]
fn a_bound_held_in_a_register_counts_until_a_call_clobbers_it() {
    let body = |with_call: bool| {
        let mut ops = vec![add(iv(4), iv(4), c(1, 4))];
        if with_call {
            ops.push(call());
        }
        ops.push(cmp(PcodeOpcode::IntLess, iv(4), reg(N, 4)));
        ops.push(cbranch(1, cond()));
        func(vec![
            vec![copy(iv(4), c(0, 4)), copy(reg(N, 4), c(7, 4))],
            ops,
            vec![ret()],
        ])
    };
    let clean = analyse(body(false));
    assert_eq!(clean.only_loop().trip, TripFact::Exact(6));
    assert!(check(&clean, 8).unwrap().0 > 0);

    // The call may rewrite both i and n: no recurrence, no count.
    let clobbered = analyse(body(true));
    let facts = clobbered.only_loop();
    assert!(clobbered.recurrence_in(facts, &iv(4)).is_none());
    assert_eq!(facts.trip, TripFact::Unknown);
    check(&clobbered, 32).unwrap();
}

#[test]
fn a_start_that_does_not_survive_to_the_loop_is_unknown() {
    // i = 0, then a call before the loop: the definition is the constant 0,
    // but that is not what arrives at the header.
    let a = analyse(func(vec![
        vec![copy(iv(4), c(0, 4)), call()],
        vec![
            add(iv(4), iv(4), c(1, 4)),
            cmp(PcodeOpcode::IntLess, iv(4), c(10, 4)),
            cbranch(1, cond()),
        ],
        vec![ret()],
    ]));
    let facts = a.only_loop();
    let recurrence = a.recurrence_in(facts, &iv(4)).unwrap();
    assert_eq!((recurrence.step, recurrence.start), (1, None));
    assert_eq!(facts.trip, TripFact::Unknown);
    check(&a, 32).unwrap();
}

#[test]
fn a_test_that_some_trips_skip_gives_no_count() {
    // b1: i += 1; if (r8) goto b3      (skips the test)
    // b2: if (5 <= i) goto b4 (exit)   (the only way out, but not on every trip)
    // b3: goto b1
    let a = analyse(func(vec![
        vec![copy(iv(4), c(0, 4))],
        vec![add(iv(4), iv(4), c(1, 4)), cbranch(3, reg(8, 1))],
        vec![
            cmp(PcodeOpcode::IntLessEqual, c(5, 4), iv(4)),
            cbranch(4, cond()),
        ],
        vec![branch(1)],
        vec![ret()],
    ]));
    let facts = a.only_loop();
    assert_eq!((facts.header, facts.latch), (1, 3));
    assert!(a.recurrence_in(facts, &iv(4)).is_some());
    assert_eq!(facts.trip, TripFact::Unknown);
    check(&a, 64).unwrap();
}

#[test]
fn a_test_inside_an_inner_loop_still_counts_the_outer_loop() {
    // b1: i += 1                        outer header
    // b2: if (5 <= i) goto b5 (exit)    inner header; i does not change in here
    // b3: if (fresh load <s 0) goto b2  inner latch; spins a random number of times
    // b4: goto b1                       outer latch
    let again = uni(0x188, 1);
    let a = analyse(func(vec![
        vec![copy(iv(4), c(0, 4))],
        vec![add(iv(4), iv(4), c(1, 4))],
        vec![
            cmp(PcodeOpcode::IntLessEqual, c(5, 4), iv(4)),
            cbranch(5, cond()),
        ],
        vec![
            set(
                reg(8, 1),
                PcodeOpcode::Load,
                vec![c(RAM as i64, 4), reg(0, 4)],
            ),
            set(
                again.clone(),
                PcodeOpcode::IntSLess,
                vec![reg(8, 1), c(0, 1)],
            ),
            cbranch(2, again),
        ],
        vec![branch(1)],
        vec![ret()],
    ]));
    let outer = a
        .result
        .loops()
        .iter()
        .find(|facts| facts.header == 1)
        .expect("outer loop");
    assert_eq!(outer.trip, TripFact::Exact(4));
    assert!(check(&a, 64).unwrap().0 > 0);
}

#[test]
fn a_conditional_update_is_not_a_recurrence() {
    // b1: if (r8) goto b3;  b2: i += 1;  b3: if (i < 10) goto b1
    let a = analyse(func(vec![
        vec![copy(iv(4), c(0, 4))],
        vec![cbranch(3, reg(8, 1))],
        vec![add(iv(4), iv(4), c(1, 4))],
        vec![
            cmp(PcodeOpcode::IntLess, iv(4), c(10, 4)),
            cbranch(1, cond()),
        ],
        vec![ret()],
    ]));
    let facts = a.only_loop();
    assert!(a.recurrence_in(facts, &iv(4)).is_none());
    assert_eq!(facts.trip, TripFact::Unknown);
    check(&a, 32).unwrap();
}

#[test]
fn a_second_way_out_turns_the_count_into_an_upper_bound() {
    // b1: if (r8) goto b3 (break);  b2: i += 1; if (i < 10) goto b1;  b3: ret
    let a = analyse(func(vec![
        vec![copy(iv(4), c(0, 4))],
        vec![cbranch(3, reg(8, 1))],
        vec![
            add(iv(4), iv(4), c(1, 4)),
            cmp(PcodeOpcode::IntLess, iv(4), c(10, 4)),
            cbranch(1, cond()),
        ],
        vec![ret()],
    ]));
    let facts = a.only_loop();
    assert_eq!(facts.trip, TripFact::AtMost(9));
    assert!(check(&a, 64).unwrap().0 > 0);
}

#[test]
fn nested_loops_each_get_their_own_facts() {
    // outer i: 0..3, inner j: 0..5, both do-while.
    let j = reg(0x30, 4);
    let a = analyse(func(vec![
        vec![copy(iv(4), c(0, 4))],
        vec![copy(j.clone(), c(0, 4))],
        vec![
            add(j.clone(), j.clone(), c(1, 4)),
            cmp(PcodeOpcode::IntLess, j.clone(), c(5, 4)),
            cbranch(2, cond()),
        ],
        vec![
            add(iv(4), iv(4), c(1, 4)),
            cmp(PcodeOpcode::IntLess, iv(4), c(3, 4)),
            cbranch(1, cond()),
        ],
        vec![ret()],
    ]));
    let loops = a.result.loops();
    assert_eq!(loops.len(), 2);
    let inner = loops.iter().find(|facts| facts.header == 2).unwrap();
    let outer = loops.iter().find(|facts| facts.header == 1).unwrap();
    assert_eq!(inner.trip, TripFact::Exact(4));
    assert_eq!(outer.trip, TripFact::Exact(2));
    assert!(a.recurrence_in(outer, &iv(4)).is_some());
    assert!(check(&a, 4).unwrap().0 > 0);
}

#[test]
fn a_loop_headed_by_the_entry_block_gets_no_facts() {
    // The caller's value of i arrives on an edge the CFG does not have.
    let a = analyse(func(vec![
        vec![
            add(iv(4), iv(4), c(1, 4)),
            cmp(PcodeOpcode::IntLess, iv(4), c(10, 4)),
            cbranch(0, cond()),
        ],
        vec![ret()],
    ]));
    assert!(a.result.loops().is_empty());
}

#[test]
fn a_compare_before_the_update_uses_the_value_it_actually_reads() {
    // i = 0; do { t = i < 9; i += 1 } while (t): the test sees the value
    // *before* the increment, so one more trip than `i + 1 < 9` would give.
    let a = analyse(func(vec![
        vec![copy(iv(4), c(0, 4))],
        vec![
            cmp(PcodeOpcode::IntLess, iv(4), c(9, 4)),
            add(iv(4), iv(4), c(1, 4)),
            cbranch(1, cond()),
        ],
        vec![ret()],
    ]));
    assert_eq!(a.only_loop().trip, TripFact::Exact(9));
    assert!(check(&a, 4).unwrap().0 > 0);
}

#[test]
fn budget_exhaustion_leaves_the_count_unknown() {
    // Counting up by 3 towards 255 in one byte could step past the top, so
    // the no-wrap closed form declines; with no budget to step the sequence
    // the count must be unknown, not a guess.
    let f = || do_while(1, 0, 3, PcodeOpcode::IntLess, 255);
    let stepped = analyse(f());
    assert_eq!(stepped.only_loop().trip, TripFact::Exact(84));
    let starved = analyse_with(
        f(),
        &RecurrenceConfig {
            simulation_budget: 0,
            ..RecurrenceConfig::default()
        },
    );
    assert_eq!(starved.only_loop().trip, TripFact::Unknown);
    check(&stepped, 4).unwrap();
}

// ------------------------------------------------- random differential run

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
}

/// A loop around one induction variable, with the knobs that matter turned
/// at random: shape, width, start (constant or caller's), step, compare,
/// operand order, bound in a register, a call or a skip in the body, a break.
fn random_loop(seed: u64) -> PcodeFunction {
    use PcodeOpcode::*;
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let size = rng.pick(&[1u32, 1, 2, 4]);
    let i = iv(size);
    let small = [
        0i64, 1, 2, 3, 5, 8, 10, 13, 100, 200, 250, 255, -1, -2, -3, 127, -128,
    ];
    let start = rng.pick(&small);
    let step = rng.pick(&[1i64, 1, 1, 2, 3, 4, -1, -1, -2, 0, 7, 16]);
    let bound = rng.pick(&small);
    let compare = rng.pick(&[
        IntLess,
        IntLess,
        IntLessEqual,
        IntSLess,
        IntSLessEqual,
        IntNotEqual,
        IntNotEqual,
        IntEqual,
    ]);

    let mut entry = Vec::new();
    if rng.below(5) != 0 {
        entry.push(copy(i.clone(), c(start, size)));
    }
    let bound_operand = if rng.below(3) == 0 {
        entry.push(copy(reg(N, size), c(bound, size)));
        reg(N, size)
    } else {
        c(bound, size)
    };
    let update = || {
        if step < 0 && rng_free_choice(seed) {
            set(i.clone(), IntSub, vec![i.clone(), c(-step, size)])
        } else {
            add(i.clone(), i.clone(), c(step, size))
        }
    };
    let test = |rng: &mut Rng| {
        if rng.below(3) == 0 {
            cmp(compare, bound_operand.clone(), i.clone())
        } else {
            cmp(compare, i.clone(), bound_operand.clone())
        }
    };
    // Things that may sit in the body and must not be ignored.
    let noise = |rng: &mut Rng| -> Vec<PcodeOp> {
        match rng.below(12) {
            0 => vec![call()],
            1 => vec![
                skip_if(reg(8, 1), 1),
                add(i.clone(), i.clone(), c(1, size)),
                copy(uni(0x1f0, 1), c(0, 1)),
            ],
            2 => vec![copy(uni(0x1e0, size), i.clone())],
            3 => vec![op(Store, None, vec![reg(0, 4), i.clone()])],
            4 => vec![add(uni(0x1e8, size), i.clone(), c(5, size))],
            _ => vec![],
        }
    };

    match rng.below(4) {
        // do-while: update, test, branch back
        0 => {
            let mut body = noise(&mut rng);
            if rng.below(2) == 0 {
                body.push(update());
                body.extend(noise(&mut rng));
                body.push(test(&mut rng));
            } else {
                body.push(test(&mut rng));
                body.extend(noise(&mut rng));
                body.push(update());
            }
            body.push(cbranch(1, cond()));
            func(vec![entry, body, vec![ret()]])
        }
        // while: test at the header, update in the latch
        1 => {
            let header = vec![test(&mut rng), cbranch(3, cond())];
            let mut latch = noise(&mut rng);
            latch.push(update());
            latch.extend(noise(&mut rng));
            latch.push(branch(1));
            func(vec![entry, header, vec![ret()], latch])
        }
        // latch falls through into the header: stay when not taken
        2 => {
            entry.push(branch(2));
            let mut latch = vec![update()];
            latch.extend(noise(&mut rng));
            latch.push(test(&mut rng));
            latch.push(cbranch(3, cond()));
            func(vec![entry, latch, vec![branch(1)], vec![ret()]])
        }
        // do-while with a break before the update
        _ => {
            let mut head = noise(&mut rng);
            head.push(cbranch(3, reg(9, 1)));
            let mut latch = vec![update()];
            latch.extend(noise(&mut rng));
            latch.push(test(&mut rng));
            latch.push(cbranch(1, cond()));
            func(vec![entry, head, latch, vec![ret()]])
        }
    }
}

/// A coin that depends only on the seed, for choices made inside closures.
fn rng_free_choice(seed: u64) -> bool {
    (seed.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 40) & 1 == 0
}

fn describe(f: &PcodeFunction) -> String {
    let show = |v: &Varnode| {
        if v.is_constant {
            format!("#{:#x}:{}", v.constant_val, v.size)
        } else {
            format!("s{}@{:#x}:{}", v.space_id, v.offset, v.size)
        }
    };
    let mut s = String::new();
    for (i, b) in f.blocks.iter().enumerate() {
        s.push_str(&format!("block {i}:\n"));
        for (k, o) in b.ops.iter().enumerate() {
            let out = o.output.as_ref().map(&show).unwrap_or_default();
            let ins: Vec<String> = o.inputs.iter().map(&show).collect();
            s.push_str(&format!(
                "  {k}: {out} = {:?} {}\n",
                o.opcode,
                ins.join(", ")
            ));
        }
    }
    s
}

const LOOPS: u64 = 3000;
const RUNS: u64 = 6;

#[test]
fn random_loops_agree_with_the_reference_interpreter() {
    let mut trips: std::collections::BTreeMap<&str, u64> = Default::default();
    let (mut loops, mut recurrences, mut with_start) = (0u64, 0u64, 0u64);
    let (mut exits, mut arrivals) = (0u64, 0u64);
    for seed in 0..LOOPS {
        let a = analyse(random_loop(seed));
        assert_eq!(a.result.outcome, NumberingOutcome::Converged, "seed {seed}");
        match check(&a, RUNS) {
            Ok((e, n)) => {
                exits += e;
                arrivals += n;
            }
            Err(Violation(msg)) => panic!("seed {seed}: {msg}\n{}", describe(&a.f)),
        }
        for facts in a.result.loops() {
            loops += 1;
            recurrences += facts.recurrences.len() as u64;
            with_start += facts
                .recurrences
                .iter()
                .filter(|r| r.start.is_some())
                .count() as u64;
            *trips
                .entry(match facts.trip {
                    TripFact::Exact(_) => "exact",
                    TripFact::AtMost(_) => "at most",
                    TripFact::Endless => "endless",
                    TripFact::Unknown => "unknown",
                })
                .or_default() += 1;
        }
    }
    eprintln!(
        "differential: {LOOPS} generated loops x {RUNS} runs x 2 byte orders; supported loops {loops}, recurrences {recurrences} (constant start {with_start}), trip facts {trips:?}; oracle saw {exits} loop exits and {arrivals} back-edge arrivals"
    );
    for kind in ["exact", "at most", "endless", "unknown"] {
        assert!(
            trips.get(kind).copied().unwrap_or(0) > 20,
            "generator must produce `{kind}` loops"
        );
    }
    assert!(exits > 1000 && arrivals > 10_000);
}

// ------------------------------------------------------ negative controls

fn controlled() -> Analysed {
    analyse(do_while(4, 0, 1, PcodeOpcode::IntLess, 10))
}

fn tampered(a: &Analysed, change: impl FnOnce(&mut LoopFacts)) -> Vec<LoopFacts> {
    let mut loops = a.result.loops().to_vec();
    change(&mut loops[0]);
    loops
}

#[test]
fn checker_accepts_the_correct_facts() {
    let a = controlled();
    check(&a, 4).unwrap();
}

#[test]
fn checker_rejects_a_wrong_step() {
    let a = controlled();
    let loops = tampered(&a, |facts| facts.recurrences[0].step = 2);
    assert!(check_loops(&a, &loops, 4).is_err());
}

#[test]
fn checker_rejects_a_wrong_start() {
    let a = controlled();
    let loops = tampered(&a, |facts| facts.recurrences[0].start = Some(1));
    assert!(check_loops(&a, &loops, 4).is_err());
}

#[test]
fn checker_rejects_counts_that_are_off_by_one_either_way() {
    let a = controlled();
    for wrong in [8, 10] {
        let loops = tampered(&a, |facts| facts.trip = TripFact::Exact(wrong));
        assert!(check_loops(&a, &loops, 4).is_err(), "Exact({wrong})");
    }
    let too_low = tampered(&a, |facts| facts.trip = TripFact::AtMost(8));
    assert!(check_loops(&a, &too_low, 4).is_err());
    let endless = tampered(&a, |facts| facts.trip = TripFact::Endless);
    assert!(check_loops(&a, &endless, 4).is_err());
    // A loose upper bound is still true.
    let loose = tampered(&a, |facts| facts.trip = TripFact::AtMost(50));
    check_loops(&a, &loose, 4).unwrap();
}
