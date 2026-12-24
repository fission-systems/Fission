//! Checks for SSA value numbering.
//!
//! The oracle is the concrete p-code interpreter in `ssa_test_support`. It
//! knows nothing about SSA, dominance or classes: it executes the function
//! over byte arrays and is asked one kind of question, "do these two storages contain the
//! same bytes right now?". Every published fact reduces to that question:
//!
//! * before each executed operation, every group from `equal_groups_before`
//!   must hold identical bytes;
//! * for each [`Redundancy`], the leader's bytes just before the operation must
//!   equal the bytes the operation then writes.
//!
//! Calls scramble all registers, temporaries and RAM; stores scramble RAM;
//! instruction-local branches are executed, not skipped over. Negative
//! controls tamper with correct facts and require the checker to notice.

use super::*;
use crate::ssa_test_support::*;
use fission_pcode_ir::Varnode;
use fission_pcode_ir::pcode::optimizer::CommonSubexpressionEliminator;

struct Analysed {
    f: PcodeFunction,
    ssa: NirScalarSsa,
    facts: SsaValueNumbering,
}

fn analyse_with(f: PcodeFunction, config: &ValueNumberingConfig) -> Analysed {
    let built = build_ssa(&f);
    let facts = number_ssa_values(
        &f,
        &built.ssa,
        &built.successors,
        &built.predecessors,
        &built.idom,
        config,
    );
    Analysed {
        f,
        ssa: built.ssa,
        facts,
    }
}

fn analyse(f: PcodeFunction) -> Analysed {
    analyse_with(f, &ValueNumberingConfig::default())
}

impl Analysed {
    fn site(block: u32, op: u32) -> SsaOpSite {
        SsaOpSite { block, op }
    }

    /// The single SSA value written by the op at `(block, op)`.
    fn out(&self, block: u32, op: u32) -> SsaValueId {
        let pieces = &self.ssa.operation_outputs[&Self::site(block, op)];
        assert_eq!(pieces.len(), 1, "fixture output is one piece");
        pieces[0].value
    }

    fn class(&self, block: u32, op: u32) -> ValueClassId {
        self.facts
            .class_of(self.out(block, op))
            .expect("numbered value")
    }

    fn redundant_at(&self, block: u32, op: u32) -> Option<SsaValueId> {
        self.facts
            .redundancies()
            .iter()
            .find(|r| r.site == Self::site(block, op))
            .map(|r| r.leader)
    }
}

/// A claim that two byte ranges are equal at a site.
#[derive(Clone)]
struct Equal {
    a: (u64, u64, u32),
    b: (u64, u64, u32),
    what: String,
}

/// Everything the oracle checks, resolved to raw storage ranges up front so
/// the interpreter loop never consults the analysis.
#[derive(Default, Clone)]
struct Claims {
    /// Must hold immediately before the op at the site.
    before: BTreeMap<(u32, u32), Vec<Equal>>,
    /// `a` sampled before the op must equal `b` sampled after it.
    across: BTreeMap<(u32, u32), Vec<Equal>>,
}

fn storage_range(ssa: &NirScalarSsa, value: SsaValueId) -> (u64, u64, u32) {
    let s = ssa.values[value.0 as usize].storage;
    (s.space_id, s.offset, s.size)
}

fn claims_of(a: &Analysed) -> Claims {
    let mut claims = Claims::default();
    for (b, block) in a.f.blocks.iter().enumerate() {
        for k in 0..block.ops.len() {
            let site = SsaOpSite {
                block: b as u32,
                op: k as u32,
            };
            for group in a.facts.equal_groups_before(&a.f, &a.ssa, site) {
                for pair in group.windows(2) {
                    claims
                        .before
                        .entry((b as u32, k as u32))
                        .or_default()
                        .push(Equal {
                            a: storage_range(&a.ssa, pair[0]),
                            b: storage_range(&a.ssa, pair[1]),
                            what: format!(
                                "held values {:?} and {:?} share a class",
                                pair[0], pair[1]
                            ),
                        });
                }
            }
        }
    }
    for r in a.facts.redundancies() {
        claims
            .across
            .entry((r.site.block, r.site.op))
            .or_default()
            .push(Equal {
                a: storage_range(&a.ssa, r.leader),
                b: storage_range(&a.ssa, r.value),
                what: format!("redundancy {:?} == leader {:?}", r.value, r.leader),
            });
    }
    for r in a.facts.operation_redundancies() {
        let range = |site: SsaOpSite| {
            let out = a.f.blocks[site.block as usize].ops[site.op as usize]
                .output
                .as_ref()
                .unwrap();
            (out.space_id, out.offset, out.size)
        };
        claims
            .across
            .entry((r.site.block, r.site.op))
            .or_default()
            .push(Equal {
                a: range(r.leader),
                b: range(r.site),
                what: format!("operation recomputes the output of {:?}", r.leader),
            });
    }
    claims
}

/// Checks `claims` at every operation the interpreter reaches.
struct ClaimChecker<'a> {
    claims: &'a Claims,
    run: u64,
    /// The `across` claims' left-hand bytes, sampled before the operation.
    sampled: Vec<Vec<u8>>,
}

impl Observer for ClaimChecker<'_> {
    fn before_op(&mut self, m: &mut Machine, block: usize, k: usize) -> Result<(), Violation> {
        let run = self.run;
        let key = (block as u32, k as u32);
        for eq in self.claims.before.get(&key).into_iter().flatten() {
            let (x, y) = (
                m.bytes(eq.a.0, eq.a.1, eq.a.2),
                m.bytes(eq.b.0, eq.b.1, eq.b.2),
            );
            if x != y {
                return Err(Violation(format!(
                    "run {run}: before block {block} op {k}: {} but {x:02x?} != {y:02x?}",
                    eq.what
                )));
            }
        }
        self.sampled = self
            .claims
            .across
            .get(&key)
            .into_iter()
            .flatten()
            .map(|eq| m.bytes(eq.a.0, eq.a.1, eq.a.2))
            .collect();
        Ok(())
    }

    fn after_op(&mut self, m: &mut Machine, block: usize, k: usize) -> Result<(), Violation> {
        let run = self.run;
        let key = (block as u32, k as u32);
        let claims = self.claims.across.get(&key).into_iter().flatten();
        for (eq, before) in claims.zip(&self.sampled) {
            let after = m.bytes(eq.b.0, eq.b.1, eq.b.2);
            if *before != after {
                return Err(Violation(format!(
                    "run {run}: block {block} op {k}: {} but leader held {before:02x?}, op wrote {after:02x?}",
                    eq.what
                )));
            }
        }
        Ok(())
    }
}

fn check_run(f: &PcodeFunction, claims: &Claims, run: u64, big: bool) -> Result<(), Violation> {
    let mut checker = ClaimChecker {
        claims,
        run,
        sampled: Vec::new(),
    };
    execute(f, run, big, &mut checker)
}

fn check(a: &Analysed, runs: u64) -> Result<(), Violation> {
    check_claims(&a.f, &claims_of(a), runs)
}

fn check_claims(f: &PcodeFunction, claims: &Claims, runs: u64) -> Result<(), Violation> {
    for run in 0..runs {
        check_run(f, claims, run, false)?;
        check_run(f, claims, run, true)?;
    }
    Ok(())
}

// --------------------------------------------------------- hand fixtures

const A: u64 = 0;
const B: u64 = 4;
const T1: u64 = 0x100;
const T2: u64 = 0x108;
const T3: u64 = 0x110;

#[test]
fn commutative_operands_share_a_class_and_the_second_is_redundant() {
    let a = analyse(func(vec![vec![
        add(uni(T1, 4), reg(A, 4), reg(B, 4)),
        add(uni(T2, 4), reg(B, 4), reg(A, 4)),
        ret(),
    ]]));
    assert_eq!(a.facts.outcome, NumberingOutcome::Converged);
    assert_eq!(a.class(0, 0), a.class(0, 1));
    assert_eq!(a.redundant_at(0, 1), Some(a.out(0, 0)));
    assert_eq!(a.redundant_at(0, 0), None);
    check(&a, 64).unwrap();
}

#[test]
fn non_commutative_operands_and_widths_are_not_conflated() {
    let a = analyse(func(vec![vec![
        set(uni(T1, 4), PcodeOpcode::IntSub, vec![reg(A, 4), reg(B, 4)]),
        set(uni(T2, 4), PcodeOpcode::IntSub, vec![reg(B, 4), reg(A, 4)]),
        set(uni(T3, 1), PcodeOpcode::IntLess, vec![reg(A, 4), reg(B, 4)]),
        set(
            uni(0x118, 1),
            PcodeOpcode::IntSLess,
            vec![reg(A, 4), reg(B, 4)],
        ),
        set(uni(0x120, 2), PcodeOpcode::IntZExt, vec![reg(A, 1)]),
        set(uni(0x128, 4), PcodeOpcode::IntZExt, vec![reg(A, 1)]),
        ret(),
    ]]));
    assert_ne!(a.class(0, 0), a.class(0, 1), "a-b vs b-a");
    assert_ne!(a.class(0, 2), a.class(0, 3), "unsigned vs signed compare");
    assert_ne!(
        a.class(0, 4),
        a.class(0, 5),
        "zero-extension to different widths"
    );
    assert!(a.facts.redundancies().is_empty());
    check(&a, 64).unwrap();
}

#[test]
fn redefining_an_operand_ends_the_equivalence() {
    let a = analyse(func(vec![vec![
        add(uni(T1, 4), reg(A, 4), reg(B, 4)),
        add(reg(A, 4), reg(A, 4), c(1, 4)),
        add(uni(T2, 4), reg(A, 4), reg(B, 4)),
        ret(),
    ]]));
    assert_ne!(a.class(0, 0), a.class(0, 2));
    assert_eq!(a.redundant_at(0, 2), None);
    check(&a, 64).unwrap();
}

#[test]
fn a_dominating_computation_is_available_in_a_later_block() {
    // b0: t1 = a+b; if (r8) goto b2      b1: t2 = a+b      b2: t3 = a+b
    let a = analyse(func(vec![
        vec![add(uni(T1, 4), reg(A, 4), reg(B, 4)), cbranch(2, reg(8, 1))],
        vec![add(uni(T2, 4), reg(A, 4), reg(B, 4))],
        vec![add(uni(T3, 4), reg(A, 4), reg(B, 4)), ret()],
    ]));
    assert_eq!(a.redundant_at(1, 0), Some(a.out(0, 0)));
    assert_eq!(a.redundant_at(2, 0), Some(a.out(0, 0)));
    check(&a, 64).unwrap();
}

#[test]
fn a_computation_in_a_sibling_arm_is_congruent_but_not_available() {
    // b0: if (r8) goto b2   b1: t1 = a+b; goto b3   b2: t2 = a+b   b3: t3 = a+b
    let a = analyse(func(vec![
        vec![cbranch(2, reg(8, 1))],
        vec![add(uni(T1, 4), reg(A, 4), reg(B, 4)), branch(3)],
        vec![add(uni(T2, 4), reg(A, 4), reg(B, 4))],
        vec![add(uni(T3, 4), reg(A, 4), reg(B, 4)), ret()],
    ]));
    assert_eq!(a.class(1, 0), a.class(2, 0), "same computation");
    assert_eq!(a.class(1, 0), a.class(3, 0));
    assert_eq!(a.redundant_at(2, 0), None, "b1 does not dominate b2");
    assert_eq!(
        a.redundant_at(3, 0),
        None,
        "neither arm's temporary is held on both paths into the join"
    );
    check(&a, 64).unwrap();
}

#[test]
fn both_arms_writing_one_storage_make_the_join_value_available() {
    // Both arms compute a+b into the same temporary: the phi at the join is
    // that value, so recomputing it there is redundant.
    let a = analyse(func(vec![
        vec![cbranch(2, reg(8, 1))],
        vec![add(uni(T1, 4), reg(A, 4), reg(B, 4)), branch(3)],
        vec![add(uni(T1, 4), reg(B, 4), reg(A, 4))],
        vec![add(uni(T3, 4), reg(A, 4), reg(B, 4)), ret()],
    ]));
    let leader = a.redundant_at(3, 0).expect("join value is available");
    assert!(matches!(
        a.ssa.values[leader.0 as usize].definition,
        SsaValueDefinition::Phi { block: 3 }
    ));
    check(&a, 64).unwrap();
}

#[test]
fn phis_are_keyed_by_which_predecessor_brings_which_value() {
    // The arms assign the same two values to T1 and T2, but crossed:
    //   b1: T1 = a; T2 = b        b2: T1 = b; T2 = a
    // The two phis at the join see the same *set* of classes and must still
    // differ. T3 is assigned like T1 on both arms and must equal it.
    let a = analyse(func(vec![
        vec![cbranch(2, reg(8, 1))],
        vec![
            copy(uni(T1, 4), reg(A, 4)),
            copy(uni(T2, 4), reg(B, 4)),
            copy(uni(T3, 4), reg(A, 4)),
            branch(3),
        ],
        vec![
            copy(uni(T1, 4), reg(B, 4)),
            copy(uni(T2, 4), reg(A, 4)),
            copy(uni(T3, 4), reg(B, 4)),
        ],
        vec![
            copy(uni(0x118, 4), uni(T1, 4)),
            copy(uni(0x120, 4), uni(T2, 4)),
            copy(uni(0x128, 4), uni(T3, 4)),
            ret(),
        ],
    ]));
    assert_ne!(a.class(3, 0), a.class(3, 1), "crossed phis");
    assert_eq!(
        a.class(3, 0),
        a.class(3, 2),
        "phis fed alike per predecessor"
    );
    check(&a, 64).unwrap();
}

#[test]
fn a_call_is_a_barrier() {
    let a = analyse(func(vec![vec![
        add(uni(T1, 4), reg(A, 4), reg(B, 4)),
        call(),
        add(uni(T2, 4), reg(A, 4), reg(B, 4)),
        add(uni(T3, 4), reg(A, 4), reg(B, 4)),
        ret(),
    ]]));
    assert_ne!(
        a.class(0, 0),
        a.class(0, 2),
        "operands may have been clobbered"
    );
    assert_eq!(a.redundant_at(0, 2), None);
    assert_eq!(
        a.class(0, 2),
        a.class(0, 3),
        "numbering resumes after the call"
    );
    assert_eq!(a.redundant_at(0, 3), Some(a.out(0, 2)));
    check(&a, 64).unwrap();
}

#[test]
fn values_written_after_a_call_are_numbered_again() {
    let a = analyse(func(vec![vec![
        call(),
        copy(reg(A, 4), reg(8, 4)),
        add(uni(T1, 4), reg(A, 4), c(1, 4)),
        add(uni(T2, 4), reg(A, 4), c(1, 4)),
        ret(),
    ]]));
    assert_eq!(a.redundant_at(0, 3), Some(a.out(0, 2)));
    check(&a, 64).unwrap();
}

#[test]
fn loads_are_never_numbered_equal() {
    let load = |out| set(out, PcodeOpcode::Load, vec![c(RAM as i64, 4), reg(A, 4)]);
    let a = analyse(func(vec![vec![load(uni(T1, 4)), load(uni(T2, 4)), ret()]]));
    assert_ne!(a.class(0, 0), a.class(0, 1));
    assert!(a.facts.redundancies().is_empty());
    check(&a, 64).unwrap();
}

#[test]
fn a_directly_named_ram_cell_is_not_trusted_across_a_store() {
    // Space 3 is RAM under this numbering even though the SSA builder gives it
    // versions like a temporary.
    let a = analyse(func(vec![vec![
        add(uni(T1, 4), ram(0x10, 4), c(1, 4)),
        op(PcodeOpcode::Store, None, vec![reg(A, 4), c(7, 4)]),
        add(uni(T2, 4), ram(0x10, 4), c(1, 4)),
        ret(),
    ]]));
    assert_ne!(a.class(0, 0), a.class(0, 2));
    check(&a, 64).unwrap();
}

#[test]
fn a_whole_register_read_back_after_a_whole_write_is_the_same_value() {
    // The 1-byte read of `a` splits its storage into pieces; the 4-byte write
    // and 4-byte read then go through slices and must reassemble.
    let a = analyse(func(vec![vec![
        add(reg(A, 4), reg(B, 4), c(3, 4)),
        copy(uni(T1, 4), reg(A, 4)),
        add(uni(T2, 4), reg(B, 4), c(3, 4)),
        copy(uni(T3, 1), reg(A, 1)),
        ret(),
    ]]));
    assert!(
        a.ssa.operation_outputs[&Analysed::site(0, 0)].len() > 1,
        "register is split"
    );
    assert_eq!(a.class(0, 1), a.class(0, 2));
    assert_eq!(a.redundant_at(0, 2), Some(a.out(0, 1)));
    check(&a, 64).unwrap();
}

#[test]
fn a_partial_write_changes_only_the_piece_it_touches() {
    let a = analyse(func(vec![vec![
        copy(uni(T1, 1), reg(A + 1, 1)),
        copy(reg(A, 1), c(0x55, 1)),
        copy(uni(T2, 1), reg(A + 1, 1)),
        copy(uni(T3, 2), reg(A, 2)),
        ret(),
    ]]));
    assert_eq!(
        a.class(0, 0),
        a.class(0, 2),
        "the untouched byte is unchanged"
    );
    check(&a, 64).unwrap();
}

#[test]
fn an_instruction_local_skip_makes_the_block_opaque() {
    // t1 = a+b is skipped when r8 != 0, so t2 = a+b must not point at it.
    let a = analyse(func(vec![vec![
        skip_if(reg(8, 1), 1),
        add(uni(T1, 4), reg(A, 4), reg(B, 4)),
        add(uni(T2, 4), reg(A, 4), reg(B, 4)),
        ret(),
    ]]));
    assert_ne!(a.class(0, 1), a.class(0, 2));
    assert!(a.facts.redundancies().is_empty());
    check(&a, 64).unwrap();
}

#[test]
fn a_barrier_inside_an_instruction_local_loop_ends_everything_in_the_block() {
    // b0 leaves two equal held values. b1 loops inside one instruction around
    // a call: on the second trip the operations *before* the call (in listing
    // order) run after it, so nothing may be treated as held anywhere in b1.
    let back = op(PcodeOpcode::CBranch, None, vec![c(-2, 4), reg(8, 1)]);
    let a = analyse(func(vec![
        vec![
            add(uni(T1, 4), reg(A, 4), reg(B, 4)),
            add(uni(T2, 4), reg(A, 4), reg(B, 4)),
        ],
        vec![copy(uni(T3, 4), c(0, 4)), call(), back, ret()],
    ]));
    assert!(a.facts.model.opaque_with_barrier[1]);
    assert!(
        a.facts
            .equal_groups_before(&a.f, &a.ssa, Analysed::site(1, 0))
            .is_empty()
    );
    assert!(
        a.facts
            .clean_holders_before(&a.f, &a.ssa, Analysed::site(1, 0))
            .is_empty()
    );
    check(&a, 64).unwrap();
}

#[test]
fn a_loop_carried_value_is_fresh_but_the_body_still_numbers() {
    // b0: a = 0     b1: t1 = a+1; t2 = a+1; a = t1; if (r8) goto b1     b2: ret
    let a = analyse(func(vec![
        vec![copy(reg(A, 4), c(0, 4))],
        vec![
            add(uni(T1, 4), reg(A, 4), c(1, 4)),
            add(uni(T2, 4), reg(A, 4), c(1, 4)),
            copy(reg(A, 4), uni(T1, 4)),
            cbranch(1, reg(8, 1)),
        ],
        vec![ret()],
    ]));
    assert_eq!(a.redundant_at(1, 1), Some(a.out(1, 0)));
    check(&a, 64).unwrap();
}

#[test]
fn equal_constants_are_congruent() {
    let a = analyse(func(vec![vec![
        copy(reg(A, 4), c(5, 4)),
        copy(reg(B, 4), c(5, 4)),
        copy(reg(8, 4), c(6, 4)),
        copy(reg(12, 2), c(5, 2)),
        ret(),
    ]]));
    assert_eq!(a.class(0, 0), a.class(0, 1));
    assert_ne!(a.class(0, 0), a.class(0, 2));
    assert_ne!(a.class(0, 0), a.class(0, 3), "same number, different width");
    check(&a, 8).unwrap();
}

#[test]
fn division_is_numbered_as_equality_only() {
    let div = |out| set(out, PcodeOpcode::IntDiv, vec![reg(A, 4), reg(B, 4)]);
    let a = analyse(func(vec![vec![div(uni(T1, 4)), div(uni(T2, 4)), ret()]]));
    assert_eq!(a.class(0, 0), a.class(0, 1));
    check(&a, 64).unwrap();
}

#[test]
fn budget_exhaustion_and_unsupported_input_publish_nothing() {
    let f = || {
        func(vec![vec![
            add(uni(T1, 4), reg(A, 4), reg(B, 4)),
            add(uni(T2, 4), reg(A, 4), reg(B, 4)),
            ret(),
        ]])
    };
    let starved = analyse_with(
        f(),
        &ValueNumberingConfig {
            max_block_visits: 0,
            ..Default::default()
        },
    );
    assert_eq!(starved.facts.outcome, NumberingOutcome::BudgetExhausted);
    assert!(starved.facts.redundancies().is_empty());
    assert_eq!(starved.facts.class_of(starved.out(0, 0)), None);
    assert!(
        starved
            .facts
            .equal_groups_before(&starved.f, &starved.ssa, Analysed::site(0, 2))
            .is_empty()
    );

    // Only RAM-space varnodes: no evidence of which numbering is in use.
    let blind = analyse(func(vec![vec![copy(ram(0x10, 4), c(1, 4)), ret()]]));
    assert!(matches!(
        blind.facts.outcome,
        NumberingOutcome::Unsupported(_)
    ));
    assert!(blind.facts.redundancies().is_empty());
}

const FUNCTIONS: u64 = 600;
const RUNS: u64 = 96;

#[test]
fn random_functions_agree_with_the_reference_interpreter() {
    let (mut redundancies, mut groups, mut opaque_blocks, mut shared) =
        (0usize, 0usize, 0usize, 0usize);
    for seed in 0..FUNCTIONS {
        let a = analyse(random_function(seed));
        assert_eq!(a.facts.outcome, NumberingOutcome::Converged, "seed {seed}");
        let claims = claims_of(&a);
        if let Err(Violation(msg)) = check_claims(&a.f, &claims, RUNS) {
            panic!("seed {seed}: {msg}\n{}", describe(&a.f));
        }
        redundancies += a.facts.redundancies().len();
        groups += claims.before.values().map(Vec::len).sum::<usize>();
        opaque_blocks += a.facts.model.opaque.iter().filter(|&&o| o).count();
        shared += a.facts.stats.shared_classes;
    }
    eprintln!(
        "differential: {FUNCTIONS} functions x {RUNS} runs x 2 byte orders; redundancies {redundancies}, pairwise equalities checked per run {groups}, shared classes {shared}, opaque blocks {opaque_blocks}"
    );
    assert!(
        redundancies > 100,
        "the generator must produce redundancies"
    );
    assert!(
        opaque_blocks > 20,
        "the generator must produce instruction-local skips"
    );
}

// ------------------------------------------------------ negative controls

/// Facts that are non-trivial in each dimension the checker verifies.
fn controlled() -> Analysed {
    analyse(func(vec![vec![
        add(uni(T1, 4), reg(A, 4), reg(B, 4)),
        add(uni(T2, 4), reg(B, 4), reg(A, 4)),
        set(uni(T3, 4), PcodeOpcode::IntSub, vec![reg(A, 4), reg(B, 4)]),
        ret(),
    ]]))
}

#[test]
fn checker_accepts_the_correct_facts() {
    let a = controlled();
    assert_eq!(a.facts.redundancies().len(), 1);
    assert!(!claims_of(&a).before.is_empty());
    check(&a, 32).unwrap();
}

#[test]
fn checker_rejects_two_different_values_merged_into_one_class() {
    let mut a = controlled();
    let sum = a.class(0, 0);
    let difference = a.out(0, 2);
    a.facts.class_of[difference.0 as usize] = Some(sum);
    assert!(check(&a, 32).is_err());
}

#[test]
fn checker_rejects_a_fabricated_redundancy() {
    let mut a = controlled();
    let leader = a.out(0, 0);
    let value = a.out(0, 2);
    a.facts.redundancies.push(Redundancy {
        site: Analysed::site(0, 2),
        value,
        leader,
    });
    assert!(check(&a, 32).is_err());
}

#[test]
fn checker_rejects_availability_claimed_across_a_call() {
    // Correct facts say nothing is held after the call. Pretend the values
    // survived it, the mistake an analysis without effect guards makes.
    let mut a = analyse(func(vec![
        vec![
            add(uni(T1, 4), reg(A, 4), reg(B, 4)),
            add(uni(T2, 4), reg(A, 4), reg(B, 4)),
            call(),
        ],
        vec![copy(uni(T3, 4), c(0, 4)), ret()],
    ]));
    check(&a, 32).unwrap();
    let (t1, t2) = (a.out(0, 0), a.out(0, 1));
    let model = a.facts.model.clone();
    let held = a.facts.held_in[1].as_mut().unwrap();
    held[model.value_storage[t1.0 as usize] as usize] = t1.0;
    held[model.value_storage[t2.0 as usize] as usize] = t2.0;
    assert!(check(&a, 32).is_err());
}

// ----------------------------------------------- comparison with existing

/// Sites the existing block-local CSE rewrites into `COPY holder`.
fn cse_rewrites(f: &PcodeFunction) -> Vec<((u32, u32), Varnode)> {
    let mut optimized = f.clone();
    CommonSubexpressionEliminator::new().eliminate(&mut optimized);
    let mut rewrites = Vec::new();
    for (b, (before, after)) in f.blocks.iter().zip(&optimized.blocks).enumerate() {
        for (k, (old, new)) in before.ops.iter().zip(&after.ops).enumerate() {
            if old != new {
                assert_eq!(new.opcode, PcodeOpcode::Copy);
                rewrites.push(((b as u32, k as u32), new.inputs[0].clone()));
            }
        }
    }
    rewrites
}

/// Compare with `CommonSubexpressionEliminator`, the existing redundancy
/// finder at this IR level (block-local, keyed on varnode identity).
///
/// Each CSE rewrite `out = COPY holder` is a claim of the same shape as a
/// [`Redundancy`], so it is held to the same oracle on the original function.
#[test]
fn compared_with_the_existing_block_local_cse() {
    let (mut both, mut mine_only, mut cse_only, mut cross_block) = (0usize, 0usize, 0usize, 0usize);
    let mut cse_contradicted = Vec::new();
    let (mut cse_only_opaque, mut cse_only_ram, mut contradicted_in_opaque) =
        (0usize, 0usize, 0usize);
    let mut cse_only_other: Vec<String> = Vec::new();
    let mut cse_only_unreachable = 0usize;
    for seed in 0..FUNCTIONS {
        let a = analyse(random_function(seed));
        let rewrites = cse_rewrites(&a.f);

        let mut cse_claims = Claims::default();
        for ((b, k), holder) in &rewrites {
            let out = a.f.blocks[*b as usize].ops[*k as usize]
                .output
                .as_ref()
                .unwrap();
            cse_claims.across.entry((*b, *k)).or_default().push(Equal {
                a: (holder.space_id, holder.offset, holder.size),
                b: (out.space_id, out.offset, out.size),
                what: format!(
                    "CSE rewrote the op into COPY of s{}@{:#x}",
                    holder.space_id, holder.offset
                ),
            });
        }
        // One claim at a time, so each contradicted rewrite is attributed.
        for (site, claim) in &cse_claims.across {
            let single = Claims {
                across: BTreeMap::from([(*site, claim.clone())]),
                ..Default::default()
            };
            if let Err(Violation(msg)) = check_claims(&a.f, &single, RUNS) {
                if a.facts.model.opaque[site.0 as usize] {
                    contradicted_in_opaque += 1;
                }
                cse_contradicted.push(format!("seed {seed}: {msg}\n{}", describe(&a.f)));
            }
        }

        // Operation-level findings; `true` when the leader is in another
        // block. Plus operations all of whose pieces have a value-level leader
        // that no operation-level fact covers (a phi at a join, an input).
        let mut mine: BTreeMap<(u32, u32), bool> = a
            .facts
            .operation_redundancies()
            .iter()
            .map(|r| ((r.site.block, r.site.op), r.leader.block != r.site.block))
            .collect();
        let mut by_pieces: BTreeMap<(u32, u32), usize> = BTreeMap::new();
        for r in a.facts.redundancies() {
            *by_pieces.entry((r.site.block, r.site.op)).or_default() += 1;
        }
        for (site, pieces) in by_pieces {
            let op_site = SsaOpSite {
                block: site.0,
                op: site.1,
            };
            let is_copy =
                a.f.blocks[site.0 as usize].ops[site.1 as usize].opcode == PcodeOpcode::Copy;
            if !is_copy && a.ssa.operation_outputs[&op_site].len() == pieces {
                mine.entry(site).or_insert(true);
            }
        }

        for (site, holder) in &rewrites {
            if mine.contains_key(site) {
                both += 1;
            } else {
                cse_only += 1;
                let o = &a.f.blocks[site.0 as usize].ops[site.1 as usize];
                if a.facts.held_in[site.0 as usize].is_none() {
                    cse_only_unreachable += 1;
                } else if a.facts.model.opaque[site.0 as usize] {
                    cse_only_opaque += 1;
                } else if holder.space_id == RAM
                    || o.inputs.iter().any(|i| !i.is_constant && i.space_id == RAM)
                {
                    cse_only_ram += 1;
                } else {
                    let only_block = PcodeFunction {
                        blocks: vec![a.f.blocks[site.0 as usize].clone()],
                    };
                    cse_only_other.push(format!(
                        "seed {seed} block {} op {} (holder s{}@{:#x}:{})\n{}",
                        site.0,
                        site.1,
                        holder.space_id,
                        holder.offset,
                        holder.size,
                        describe(&only_block)
                    ));
                }
            }
        }
        for (site, cross) in &mine {
            if !rewrites.iter().any(|(s, _)| s == site) {
                mine_only += 1;
                cross_block += usize::from(*cross);
            }
        }
    }
    eprintln!(
        "vs block-local CSE over {FUNCTIONS} functions: found by both {both}, by value numbering only {mine_only} (of which leader outside the block or a phi: {cross_block}), by CSE only {cse_only} (in a block the entry cannot reach {cse_only_unreachable}, in an opaque block {cse_only_opaque}, reading or held in a RAM cell {cse_only_ram}, other {})",
        cse_only_other.len()
    );
    eprintln!(
        "CSE rewrites contradicted by the oracle: {} (in an opaque block: {contradicted_in_opaque})",
        cse_contradicted.len()
    );
    for other in cse_only_other.iter().take(5) {
        eprintln!("CSE-only, unexplained:\n{other}");
    }
    if let Some(first) = cse_contradicted.first() {
        eprintln!("first contradicted CSE rewrite:\n{first}");
    }
    // Every finding CSE has and this analysis lacks must fall under a
    // documented exclusion, and the generator must exercise both directions.
    assert!(cse_only_other.is_empty(), "unexplained CSE-only finding");
    assert!(both > 100 && cross_block > 20);
    // Where CSE disagrees with the oracle it is always inside a block with an
    // instruction-local branch, which this analysis refuses to number. Holds
    // trivially (0 == 0) once CSE stops rewriting in such blocks.
    assert_eq!(cse_contradicted.len(), contradicted_in_opaque);
}

/// A `ValueUserOp`'s name and inputs do not determine its value
/// (`UseropClass::Value`: an SVE `.b` and `.d` add lift alike), so it is
/// never numbered.
#[test]
fn value_user_operations_are_not_numbered() {
    assert!(!is_numbered_opcode(PcodeOpcode::ValueUserOp));
}
