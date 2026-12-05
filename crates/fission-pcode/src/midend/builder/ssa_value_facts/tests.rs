//! Checks for the SSA value facts driver.
//!
//! The oracle is the concrete interpreter in `ssa_test_support`. After every
//! operation it executes, the number now in each output piece's storage must
//! be in that piece's fact; on every block entry the same holds for each phi.
//! The fact is consulted through `ValueFacts::contains`, whose agreement with
//! an independent concretization is checked exhaustively at small widths in
//! `fission-midend-prehir`.

use super::super::ssa_test_support::*;
use super::*;
use fission_pcode_ir::pcode::optimizer::DefUseTracker;
use std::collections::BTreeMap;

struct Analysed {
    f: PcodeFunction,
    ssa: NirScalarSsa,
    facts: SsaValueFacts,
}

fn analyse_with(f: PcodeFunction, config: &ValueFactsConfig) -> Analysed {
    let built = build_ssa(&f);
    let facts = compute_ssa_value_facts(
        &f,
        &built.ssa,
        &built.successors,
        &built.predecessors,
        config,
    );
    Analysed {
        f,
        ssa: built.ssa,
        facts,
    }
}

fn analyse(f: PcodeFunction) -> Analysed {
    analyse_with(f, &ValueFactsConfig::default())
}

fn analyse_in(f: PcodeFunction, domains: Domains) -> Analysed {
    analyse_with(
        f,
        &ValueFactsConfig {
            domains,
            ..ValueFactsConfig::default()
        },
    )
}

impl Analysed {
    /// The fact of the single SSA value written by the op at `(block, op)`.
    fn out(&self, block: u32, op: u32) -> ValueFacts {
        let pieces = &self.ssa.operation_outputs[&SsaOpSite { block, op }];
        assert_eq!(pieces.len(), 1, "fixture output is one piece");
        self.facts.facts_of(pieces[0].value).expect("fact")
    }
}

/// A claim that the number in a storage is in a fact.
#[derive(Clone)]
struct Member {
    storage: Varnode,
    fact: ValueFacts,
    what: String,
}

/// Every claim the facts make, resolved to storages up front.
#[derive(Default, Clone)]
struct Claims {
    /// Must hold right after the op at the site.
    after: BTreeMap<(usize, usize), Vec<Member>>,
    /// Must hold right before the op at the site.
    before: BTreeMap<(usize, usize), Vec<Member>>,
    /// Must hold on every entry to the block.
    entry: BTreeMap<usize, Vec<Member>>,
}

fn storage_varnode(ssa: &NirScalarSsa, value: SsaValueId) -> Varnode {
    let s = ssa.values[value.0 as usize].storage;
    Varnode {
        space_id: s.space_id,
        offset: s.offset,
        size: s.size,
        is_constant: false,
        constant_val: 0,
    }
}

/// Does the interpreter model this storage? Branch targets are RAM-space
/// varnodes at code addresses; the SSA versions them like any other storage,
/// but nothing ever writes or reads them as data.
fn modelled(ssa: &NirScalarSsa, value: SsaValueId) -> bool {
    let s = ssa.values[value.0 as usize].storage;
    s.space_id != RAM || s.offset + u64::from(s.size) <= 64
}

fn claims_of(a: &Analysed) -> Claims {
    let mut claims = Claims::default();
    for (site, pieces) in &a.ssa.operation_outputs {
        for piece in pieces {
            if !modelled(&a.ssa, piece.value) {
                continue;
            }
            if let Some(fact) = a.facts.facts_of(piece.value) {
                claims
                    .after
                    .entry((site.block as usize, site.op as usize))
                    .or_default()
                    .push(Member {
                        storage: storage_varnode(&a.ssa, piece.value),
                        fact,
                        what: format!("output {:?}", piece.value),
                    });
            }
        }
    }
    for (block, phis) in &a.ssa.phis {
        for phi in phis {
            if !modelled(&a.ssa, phi.output) {
                continue;
            }
            if let Some(fact) = a.facts.facts_of(phi.output) {
                claims
                    .entry
                    .entry(*block as usize)
                    .or_default()
                    .push(Member {
                        storage: storage_varnode(&a.ssa, phi.output),
                        fact,
                        what: format!("phi {:?}", phi.output),
                    });
            }
        }
    }
    // What a consumer would actually rely on: wherever availability says a
    // value is still in its storage, the storage's contents are in its fact.
    if a.facts.outcome == NumberingOutcome::Converged {
        let built = build_ssa(&a.f);
        let availability = SsaAvailability::compute(
            &a.f,
            &a.ssa,
            &built.successors,
            &built.predecessors,
            usize::MAX,
        )
        .expect("availability converged for the facts");
        for (b, block) in a.f.blocks.iter().enumerate() {
            for k in 0..block.ops.len() {
                let site = SsaOpSite {
                    block: b as u32,
                    op: k as u32,
                };
                for value in availability.holders_before(&a.f, &a.ssa, site) {
                    if !modelled(&a.ssa, value) {
                        continue;
                    }
                    if let Some(fact) = a.facts.facts_of(value) {
                        if !fact.is_top() {
                            claims.before.entry((b, k)).or_default().push(Member {
                                storage: storage_varnode(&a.ssa, value),
                                fact,
                                what: format!("held value {value:?}"),
                            });
                        }
                    }
                }
            }
        }
    }
    claims
}

struct Checker<'a> {
    claims: &'a Claims,
    run: u64,
}

impl Checker<'_> {
    fn check(
        &self,
        m: &mut Machine,
        members: Option<&Vec<Member>>,
        at: &str,
    ) -> Result<(), Violation> {
        for member in members.into_iter().flatten() {
            let actual = m.read(&member.storage);
            if !member.fact.contains(actual) {
                return Err(Violation(format!(
                    "run {}: {at}: {} holds {actual:#x}, not in {:?}",
                    self.run, member.what, member.fact
                )));
            }
        }
        Ok(())
    }
}

impl Observer for Checker<'_> {
    fn enter_block(&mut self, m: &mut Machine, block: usize) -> Result<(), Violation> {
        self.check(
            m,
            self.claims.entry.get(&block),
            &format!("entering block {block}"),
        )
    }

    fn before_op(&mut self, m: &mut Machine, block: usize, op: usize) -> Result<(), Violation> {
        self.check(
            m,
            self.claims.before.get(&(block, op)),
            &format!("before block {block} op {op}"),
        )
    }

    fn after_op(&mut self, m: &mut Machine, block: usize, op: usize) -> Result<(), Violation> {
        self.check(
            m,
            self.claims.after.get(&(block, op)),
            &format!("after block {block} op {op}"),
        )
    }
}

fn check_claims(f: &PcodeFunction, claims: &Claims, runs: u64) -> Result<(), Violation> {
    for run in 0..runs {
        for big in [false, true] {
            execute(f, run, big, &mut Checker { claims, run })?;
        }
    }
    Ok(())
}

fn check(a: &Analysed, runs: u64) -> Result<(), Violation> {
    check_claims(&a.f, &claims_of(a), runs)
}

// --------------------------------------------------------- hand fixtures

const A: u64 = 0;
const B: u64 = 4;
const T1: u64 = 0x100;
const T2: u64 = 0x108;
const T3: u64 = 0x110;

#[test]
fn constants_fold_through_supported_operations() {
    let a = analyse(func(vec![vec![
        copy(uni(T1, 4), c(6, 4)),
        set(uni(T2, 4), PcodeOpcode::IntMult, vec![uni(T1, 4), c(7, 4)]),
        set(uni(T3, 4), PcodeOpcode::IntSub, vec![uni(T2, 4), c(43, 4)]),
        set(
            uni(0x118, 1),
            PcodeOpcode::IntLess,
            vec![uni(T3, 4), c(5, 4)],
        ),
        ret(),
    ]]));
    assert_eq!(a.facts.outcome, NumberingOutcome::Converged);
    assert_eq!(a.out(0, 1).as_constant(), Some(42));
    assert_eq!(
        a.out(0, 2).as_constant(),
        Some(0xffff_ffff),
        "wraps, as the machine does"
    );
    assert_eq!(a.out(0, 3).as_constant(), Some(0));
    check(&a, 8).unwrap();
}

#[test]
fn a_masked_input_is_bounded_and_a_bounded_compare_is_decided() {
    // t1 = a & 0xf  ->  [0, 15];  t2 = t1 < 16  ->  1;  t3 = t1 + 1  ->  [1, 16]
    let a = analyse(func(vec![vec![
        set(uni(T1, 4), PcodeOpcode::IntAnd, vec![reg(A, 4), c(0xf, 4)]),
        set(uni(T2, 1), PcodeOpcode::IntLess, vec![uni(T1, 4), c(16, 4)]),
        add(uni(T3, 4), uni(T1, 4), c(1, 4)),
        ret(),
    ]]));
    let masked = a.out(0, 0);
    assert!(masked.contains(0) && masked.contains(15) && !masked.contains(16));
    assert_eq!(a.out(0, 1).as_constant(), Some(1));
    let bumped = a.out(0, 2);
    assert!(
        !bumped.contains(0) && bumped.contains(1) && bumped.contains(16) && !bumped.contains(17)
    );
    check(&a, 64).unwrap();
}

#[test]
fn an_unknown_input_stays_unknown() {
    let a = analyse(func(vec![vec![
        add(uni(T1, 4), reg(A, 4), reg(B, 4)),
        set(uni(T2, 1), PcodeOpcode::IntEqual, vec![reg(A, 4), c(0, 4)]),
        ret(),
    ]]));
    assert!(a.out(0, 0).is_top());
    assert_eq!(a.out(0, 1).as_constant(), None, "a live-in is not zero");
    assert!(a.out(0, 1).contains(0) && a.out(0, 1).contains(1) && !a.out(0, 1).contains(2));
    check(&a, 64).unwrap();
}

#[test]
fn only_the_product_decides_what_needs_both_domains() {
    // t1 = a | 0xf0     bits 1111xxxx, so [0xf0, 0xff] once bits bound the interval
    // t2 = t1 - 0xef    [1, 16]; known bits alone only get 000?xxxx, at most 31
    // t3 = t2 < 17      1, but only with the interval that came from the bits
    let build = || {
        func(vec![vec![
            set(uni(T1, 1), PcodeOpcode::IntOr, vec![reg(A, 1), c(0xf0, 1)]),
            set(
                uni(T2, 1),
                PcodeOpcode::IntSub,
                vec![uni(T1, 1), c(0xef, 1)],
            ),
            set(uni(T3, 1), PcodeOpcode::IntLess, vec![uni(T2, 1), c(17, 1)]),
            ret(),
        ]])
    };
    let product = analyse_in(build(), Domains::Product);
    let interval = analyse_in(build(), Domains::IntervalOnly);
    let bits = analyse_in(build(), Domains::KnownBitsOnly);
    assert_eq!(product.out(0, 2).as_constant(), Some(1));
    assert_eq!(interval.out(0, 2).as_constant(), None);
    assert_eq!(bits.out(0, 2).as_constant(), None);
    for a in [&product, &interval, &bits] {
        check(a, 64).unwrap();
    }
}

#[test]
fn a_join_keeps_what_both_arms_agree_on() {
    // b1: t1 = 0x10   b2: t1 = 0x13   b3: reads t1  ->  [0x10, 0x13], bits 000100xx
    let a = analyse(func(vec![
        vec![cbranch(2, reg(8, 1))],
        vec![copy(uni(T1, 1), c(0x10, 1)), branch(3)],
        vec![copy(uni(T1, 1), c(0x13, 1))],
        vec![copy(uni(T2, 1), uni(T1, 1)), ret()],
    ]));
    let joined = a.out(3, 0);
    assert!(joined.contains(0x10) && joined.contains(0x13));
    assert!(!joined.contains(0x0f) && !joined.contains(0x14));
    assert_eq!(
        joined.known().zeros() & 0xec,
        0xec,
        "the shared high bits survive"
    );
    check(&a, 64).unwrap();
}

#[test]
fn a_loop_counter_is_widened_and_the_run_terminates() {
    // b0: i = 0      b1: i = i + 1; if (r8) goto b1      b2: ret
    let a = analyse(func(vec![
        vec![copy(reg(A, 4), c(0, 4))],
        vec![add(reg(A, 4), reg(A, 4), c(1, 4)), cbranch(1, reg(8, 1))],
        vec![ret()],
    ]));
    assert_eq!(a.facts.outcome, NumberingOutcome::Converged);
    assert!(a.facts.stats.widenings > 0);
    assert!(a.out(1, 0).contains(1) && a.out(1, 0).contains(0x1234_5678));
    check(&a, 64).unwrap();
}

#[test]
fn a_loop_that_only_sets_low_bits_keeps_the_high_bits_known() {
    // The interval is widened away, the known bits are not: i |= 1 in a loop
    // never touches bits 1.. of an i that started at 0.
    let a = analyse(func(vec![
        vec![copy(reg(A, 4), c(0, 4))],
        vec![
            set(reg(A, 4), PcodeOpcode::IntOr, vec![reg(A, 4), c(1, 4)]),
            cbranch(1, reg(8, 1)),
        ],
        vec![ret()],
    ]));
    let i = a.out(1, 0);
    assert!(i.contains(1) && !i.contains(2) && !i.contains(3));
    check(&a, 64).unwrap();
}

#[test]
fn a_value_read_after_a_call_is_unknown() {
    let a = analyse(func(vec![vec![
        copy(reg(A, 4), c(5, 4)),
        call(),
        copy(uni(T1, 4), reg(A, 4)),
        ret(),
    ]]));
    assert_eq!(
        a.out(0, 0).as_constant(),
        Some(5),
        "the definition itself is 5"
    );
    assert!(
        a.out(0, 2).is_top(),
        "but the register may not hold it any more"
    );
    check(&a, 64).unwrap();
}

#[test]
fn a_conditionally_skipped_definition_is_unknown() {
    let a = analyse(func(vec![
        vec![
            copy(uni(T1, 4), c(1, 4)),
            skip_if(reg(8, 1), 1),
            copy(uni(T1, 4), c(2, 4)),
            copy(uni(T3, 4), c(0, 4)),
        ],
        vec![copy(uni(T2, 4), uni(T1, 4)), ret()],
    ]));
    assert!(a.out(1, 0).is_top(), "neither 1 nor 2 can be assumed");
    // Documented conservatism: nothing written in such a block gets a fact,
    // not even the definition that runs unconditionally before the skip.
    assert!(a.out(0, 0).is_top() && a.out(0, 2).is_top());
    check(&a, 64).unwrap();
}

#[test]
fn a_phi_operand_that_did_not_survive_its_predecessor_is_unknown() {
    // Both arms set t1 = 5, but one of them calls afterwards: on that edge
    // the temporary arrives holding whatever the callee left.
    let a = analyse(func(vec![
        vec![cbranch(2, reg(8, 1))],
        vec![copy(uni(T1, 4), c(5, 4)), call(), branch(3)],
        vec![copy(uni(T1, 4), c(5, 4))],
        vec![copy(uni(T2, 4), uni(T1, 4)), ret()],
    ]));
    assert!(a.out(3, 0).is_top());
    check(&a, 64).unwrap();
}

#[test]
fn byte_slicing_extension_and_boolean_operations_on_constants() {
    use PcodeOpcode::*;
    let a = analyse(func(vec![vec![
        set(uni(0x100, 2), SubPiece, vec![c(0x1122_3344, 4), c(1, 4)]),
        set(uni(0x108, 2), Piece, vec![c(0x12, 1), c(0x34, 1)]),
        set(uni(0x110, 1), BoolNegate, vec![c(1, 1)]),
        set(uni(0x118, 1), BoolNegate, vec![c(0, 1)]),
        set(uni(0x120, 1), PopCount, vec![c(0xf0f0, 2)]),
        set(uni(0x128, 2), IntZExt, vec![c(0x80, 1)]),
        set(uni(0x130, 2), IntSExt, vec![c(0x80, 1)]),
        set(uni(0x138, 1), IntSRight, vec![c(0x80, 1), c(3, 1)]),
        set(uni(0x140, 1), IntRight, vec![c(0x80, 1), c(3, 1)]),
        set(uni(0x148, 1), IntLeft, vec![c(0x81, 1), c(1, 1)]),
        set(uni(0x150, 1), IntNegate, vec![c(0x0f, 1)]),
        set(uni(0x158, 1), Int2Comp, vec![c(1, 1)]),
        set(uni(0x160, 1), IntXor, vec![c(0xff, 1), c(0x0f, 1)]),
        ret(),
    ]]));
    let expected = [
        0x2233, 0x1234, 0, 1, 8, 0x0080, 0xff80, 0xf0, 0x10, 0x02, 0xf0, 0xff, 0xf0,
    ];
    for (op, value) in expected.into_iter().enumerate() {
        assert_eq!(a.out(0, op as u32).as_constant(), Some(value), "op {op}");
    }
    check(&a, 4).unwrap();
}

#[test]
fn a_phi_in_the_entry_block_also_receives_the_callers_value() {
    // One or two back edges into block 0 make the SSA place a phi there that
    // also receives the caller's input along SSA_ENTRY_PREDECESSOR. On the
    // first entry t1 holds whatever the caller left, not 5.
    let one_edge = analyse(func(vec![
        vec![
            copy(uni(T2, 4), uni(T1, 4)),
            copy(uni(T1, 4), c(5, 4)),
            cbranch(0, reg(8, 1)),
        ],
        vec![ret()],
    ]));
    assert!(
        one_edge.ssa.phis.contains_key(&0),
        "single back-edge must put a phi in block 0"
    );
    assert!(one_edge.out(0, 0).is_top());
    check(&one_edge, 64).unwrap();

    let two_edges = analyse(func(vec![
        vec![
            copy(uni(T2, 4), uni(T1, 4)),
            copy(uni(T1, 4), c(5, 4)),
            cbranch(0, reg(8, 1)),
        ],
        vec![cbranch(0, reg(9, 1))],
        vec![ret()],
    ]));
    assert!(
        two_edges.ssa.phis.contains_key(&0),
        "fixture must put a phi in block 0"
    );
    assert!(two_edges.out(0, 0).is_top());
    check(&two_edges, 64).unwrap();
}

#[test]
fn pieces_and_wide_values_are_left_unknown() {
    // The 1-byte read splits `a`; the 4-byte result written over it is then
    // two pieces, which this driver does not track.
    let a = analyse(func(vec![vec![
        copy(reg(A, 4), c(0x1122_3344, 4)),
        copy(uni(T1, 1), reg(A, 1)),
        ret(),
    ]]));
    let pieces = &a.ssa.operation_outputs[&SsaOpSite { block: 0, op: 0 }];
    assert!(pieces.len() > 1);
    for piece in pieces {
        assert!(a.facts.facts_of(piece.value).unwrap().is_top());
    }
    check(&a, 8).unwrap();
}

#[test]
fn budget_exhaustion_and_unsupported_input_publish_nothing() {
    let looped = || {
        func(vec![
            vec![copy(reg(A, 4), c(0, 4))],
            vec![add(reg(A, 4), reg(A, 4), c(1, 4)), cbranch(1, reg(8, 1))],
            vec![ret()],
        ])
    };
    let starved = analyse_with(
        looped(),
        &ValueFactsConfig {
            max_passes: 1,
            ..ValueFactsConfig::default()
        },
    );
    assert_eq!(starved.facts.outcome, NumberingOutcome::BudgetExhausted);
    assert!(claims_of(&starved).after.is_empty());

    let blind = analyse(func(vec![vec![copy(ram(0x10, 4), c(1, 4)), ret()]]));
    assert!(matches!(
        blind.facts.outcome,
        NumberingOutcome::Unsupported(_)
    ));
    assert!(claims_of(&blind).after.is_empty());
}

// ------------------------------------------------- random differential run

const FUNCTIONS: u64 = 600;
const RUNS: u64 = 48;

/// Everything a mode knows about the values of one function, for comparing
/// modes: (values with a fact that is not top, values pinned to a constant).
fn knowledge(a: &Analysed) -> (usize, usize) {
    let mut informative = 0;
    let mut constants = 0;
    for value in &a.ssa.values {
        if let Some(fact) = a.facts.facts_of(value.id) {
            if !fact.is_top() && !fact.is_bottom() {
                informative += 1;
                constants += usize::from(fact.as_constant().is_some());
            }
        }
    }
    (informative, constants)
}

#[test]
fn random_functions_agree_with_the_reference_interpreter_in_every_mode() {
    let modes = [
        Domains::Product,
        Domains::IntervalOnly,
        Domains::KnownBitsOnly,
    ];
    let mut totals = [(0usize, 0usize); 3];
    let (mut values, mut passes, mut widenings) = (0usize, 0usize, 0usize);
    // Values where the product is strictly smaller than both single-domain
    // answers intersected, and where it is not even contained in them.
    let (mut tighter, mut looser) = (0usize, 0usize);
    for seed in 0..FUNCTIONS {
        let runs: Vec<Analysed> = modes
            .iter()
            .map(|&domains| analyse_in(random_function(seed), domains))
            .collect();
        for (mode, a) in runs.iter().enumerate() {
            assert_eq!(a.facts.outcome, NumberingOutcome::Converged, "seed {seed}");
            if let Err(Violation(msg)) = check(a, RUNS) {
                panic!("seed {seed} {:?}: {msg}\n{}", modes[mode], describe(&a.f));
            }
            let (informative, constants) = knowledge(a);
            totals[mode].0 += informative;
            totals[mode].1 += constants;
        }
        let product = &runs[0];
        values += product.ssa.values.len();
        passes += product.facts.stats.passes;
        widenings += product.facts.stats.widenings;
        for value in &product.ssa.values {
            let (Some(p), Some(i), Some(k)) = (
                product.facts.facts_of(value.id),
                runs[1].facts.facts_of(value.id),
                runs[2].facts.facts_of(value.id),
            ) else {
                continue;
            };
            if p.is_bottom() || i.is_bottom() || k.is_bottom() {
                continue;
            }
            // "Both single domains at once" as one element, compared by the
            // size bound both sides can compute.
            let separate = ValueFacts::from_parts(*i.range(), *k.known());
            if p.count_bound() < separate.count_bound() {
                tighter += 1;
            } else if p.count_bound() > separate.count_bound() {
                looser += 1;
            }
        }
    }
    eprintln!(
        "differential: {FUNCTIONS} functions x {RUNS} runs x 2 byte orders x 3 modes; {values} SSA values; product run: {passes} passes, {widenings} widenings"
    );
    for (mode, (informative, constants)) in modes.iter().zip(totals) {
        eprintln!(
            "  {mode:?}: values with a non-trivial fact {informative}, of which constant {constants}"
        );
    }
    eprintln!(
        "  product strictly tighter than the two single-domain runs combined: {tighter} values; looser: {looser}"
    );
    assert!(
        totals[0].0 > 500,
        "the generator must produce informative facts"
    );
}

// ------------------------------------------------------ negative controls

fn controlled() -> Analysed {
    analyse(func(vec![
        vec![
            set(uni(T1, 4), PcodeOpcode::IntAnd, vec![reg(A, 4), c(0xf, 4)]),
            cbranch(2, reg(8, 1)),
        ],
        vec![copy(uni(T2, 4), c(1, 4)), branch(3)],
        vec![copy(uni(T2, 4), c(2, 4))],
        vec![copy(uni(T3, 4), uni(T2, 4)), ret()],
    ]))
}

fn value_at(a: &Analysed, block: u32, op: u32) -> SsaValueId {
    a.ssa.operation_outputs[&SsaOpSite { block, op }][0].value
}

#[test]
fn checker_accepts_the_correct_facts() {
    let a = controlled();
    assert!(
        !claims_of(&a).entry.is_empty(),
        "the join has a phi to check"
    );
    check(&a, 64).unwrap();
}

#[test]
fn checker_rejects_an_interval_that_is_too_small() {
    let mut a = controlled();
    let masked = value_at(&a, 0, 0);
    a.facts.facts[masked.0 as usize] = Some(ValueFacts::from_parts(
        fission_midend_prehir::vsa::circle_range::CircleRange::interval(0, 8, 32),
        *ValueFacts::top(32).known(),
    ));
    assert!(check(&a, 64).is_err());
}

#[test]
fn checker_rejects_a_wrong_known_bit() {
    let mut a = controlled();
    let masked = value_at(&a, 0, 0);
    a.facts.facts[masked.0 as usize] = Some(ValueFacts::from_parts(
        *ValueFacts::top(32).range(),
        fission_midend_prehir::vsa::known_bits::KnownBits::from_masks(1, 0, 32),
    ));
    assert!(check(&a, 64).is_err());
}

#[test]
fn checker_rejects_a_phi_that_took_only_one_arm() {
    let mut a = controlled();
    let phi = a.ssa.phis[&3]
        .iter()
        .find(|phi| phi.storage.offset == T2)
        .unwrap()
        .output;
    a.facts.facts[phi.0 as usize] = Some(ValueFacts::constant(1, 32));
    assert!(check(&a, 64).is_err());
}

#[test]
fn checker_rejects_a_reachable_definition_marked_never_produced() {
    let mut a = controlled();
    let copied = value_at(&a, 3, 0);
    a.facts.facts[copied.0 as usize] = Some(ValueFacts::bottom(32));
    assert!(check(&a, 64).is_err());
}

// ----------------------------------------------- comparison with existing

/// Compare with the existing known-zero-bits facts at this IR level: the
/// non-zero mask of `DefUseTracker` in `fission-pcode-ir`.
///
/// A mask other than "any bit" on an operation's output claims the value it
/// writes has no bit outside the mask. That is the same shape as a known-zero
/// claim, so it is held to the same oracle.
#[test]
fn compared_with_the_existing_non_zero_mask() {
    let (mut both, mut mine_only, mut existing_only, mut neither) =
        (0usize, 0usize, 0usize, 0usize);
    let (mut mine_knows_more, mut existing_knows_more) = (0usize, 0usize);
    let mut contradicted = Vec::new();
    let mut mask_only_examples = Vec::new();
    let mut mask_reads = 0usize;
    for seed in 0..FUNCTIONS {
        let a = analyse(random_function(seed));
        let mut tracker = DefUseTracker::new();
        tracker.build(&a.f);
        for (site, pieces) in &a.ssa.operation_outputs {
            let op = &a.f.blocks[site.block as usize].ops[site.op as usize];
            let out = op.output.as_ref().unwrap();
            let [piece] = pieces.as_slice() else { continue };
            let Some(fact) = a.facts.facts_of(piece.value) else {
                continue;
            };
            if out.size != a.ssa.values[piece.value.0 as usize].storage.size || fact.is_bottom() {
                continue;
            }
            let width_mask = if out.size >= 8 {
                u64::MAX
            } else {
                (1u64 << (8 * out.size)) - 1
            };
            let existing_zeros = !tracker.get_nz_mask(out) & width_mask;
            let mine_zeros = fact.known().zeros();
            match (mine_zeros != 0, existing_zeros != 0) {
                (true, true) => both += 1,
                (true, false) => mine_only += 1,
                (false, true) => existing_only += 1,
                (false, false) => neither += 1,
            }
            if existing_zeros & !mine_zeros != 0 {
                mask_only_examples.push(format!(
                    "seed {seed} block {} op {}: {:?} mask zeros {existing_zeros:#x}, in a block with an instruction-local branch: {}",
                    site.block,
                    site.op,
                    op.opcode,
                    a.f.blocks[site.block as usize].ops.iter().enumerate().any(|(k, o)| {
                        fission_pcode_ir::block_cfg::is_instruction_local_branch(
                            &a.f.blocks[site.block as usize],
                            k,
                            o,
                        )
                    })
                ));
            }
            mine_knows_more += usize::from(mine_zeros & !existing_zeros != 0);
            existing_knows_more += usize::from(existing_zeros & !mine_zeros != 0);

            if existing_zeros != 0 {
                // The mask is one value per varnode: it speaks for the value
                // written here and for every read of the varnode.
                let member = || Member {
                    storage: out.clone(),
                    fact: ValueFacts::from_parts(
                        *ValueFacts::top(8 * out.size).range(),
                        fission_midend_prehir::vsa::known_bits::KnownBits::from_masks(
                            existing_zeros,
                            0,
                            8 * out.size,
                        ),
                    ),
                    what: format!("non-zero mask {:#x}", tracker.get_nz_mask(out)),
                };
                let mut claim = Claims::default();
                claim
                    .after
                    .insert((site.block as usize, site.op as usize), vec![member()]);
                for (b, block) in a.f.blocks.iter().enumerate() {
                    for (k, reader) in block.ops.iter().enumerate() {
                        if reader.inputs.contains(out) {
                            claim.before.entry((b, k)).or_default().push(member());
                            mask_reads += 1;
                        }
                    }
                }
                if let Err(Violation(msg)) = check_claims(&a.f, &claim, RUNS) {
                    contradicted.push(format!("seed {seed}: {msg}\n{}", describe(&a.f)));
                }
            }
        }
    }
    eprintln!(
        "vs non-zero mask over {FUNCTIONS} functions, per single-piece operation output: known-zero bits found by both {both}, by these facts only {mine_only}, by the mask only {existing_only}, by neither {neither}"
    );
    eprintln!(
        "  outputs where these facts know a zero bit the mask does not: {mine_knows_more}; the reverse: {existing_knows_more}"
    );
    eprintln!(
        "  non-zero masks contradicted by the oracle (at the definition and at {mask_reads} reads): {}",
        contradicted.len()
    );
    if let Some(first) = contradicted.first() {
        eprintln!("first contradicted mask:\n{first}");
    }
    for example in &mask_only_examples {
        eprintln!("  mask knows more: {example}");
    }
}
