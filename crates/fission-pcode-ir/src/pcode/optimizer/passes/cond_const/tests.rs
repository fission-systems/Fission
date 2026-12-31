//! Checks for the conditional constant analysis.
//!
//! The oracle is a separate reference interpreter written in this file. It
//! shares no evaluation code with the analysis (`eval_pure` is only unit-tested
//! against it, never used by it): arithmetic is done in `u128`/`i128` with
//! explicit modular reduction and shifts by repeated single-bit steps, the
//! analysis uses native wrapping operations. Every claim the analysis makes is
//! checked against concrete executions:
//!
//! * a block entered by any run must be marked executable;
//! * every constant byte in an entry environment must match the run's byte;
//! * a branch marked `AlwaysTaken`/`NeverTaken` must resolve that way.
//!
//! Negative controls tamper with correct facts and require the checker to
//! notice, so a checker that accepts everything cannot pass.

use super::*;
use crate::pcode::PcodeBasicBlock;
use crate::{PcodeOptimizer, PcodeOptimizerConfig};

const REG: u64 = RUST_SLEIGH_REGISTER_SPACE_ID;
const UNI: u64 = RUST_SLEIGH_UNIQUE_SPACE_ID;
const RAM: u64 = 3;
const BLOCK_STRIDE: u64 = 0x100;
const BLOCK_BASE: u64 = 0x1000;

// ---------------------------------------------------------------- builders

fn reg(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: REG,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn uni(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: UNI,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn c(value: i64, size: u32) -> Varnode {
    Varnode::constant(value, size)
}

fn block_addr(block: usize) -> u64 {
    BLOCK_BASE + BLOCK_STRIDE * block as u64
}

fn target(block: usize) -> Varnode {
    Varnode {
        space_id: RAM,
        offset: block_addr(block),
        size: 8,
        is_constant: false,
        constant_val: 0,
    }
}

fn op(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address: 0,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn set(out: Varnode, opcode: PcodeOpcode, inputs: Vec<Varnode>) -> PcodeOp {
    op(opcode, Some(out), inputs)
}

fn copy(out: Varnode, value: Varnode) -> PcodeOp {
    set(out, PcodeOpcode::Copy, vec![value])
}

fn branch(block: usize) -> PcodeOp {
    op(PcodeOpcode::Branch, None, vec![target(block)])
}

fn cbranch(block: usize, cond: Varnode) -> PcodeOp {
    op(PcodeOpcode::CBranch, None, vec![target(block), cond])
}

fn ret() -> PcodeOp {
    op(PcodeOpcode::Return, None, vec![])
}

fn func(blocks: Vec<Vec<PcodeOp>>) -> PcodeFunction {
    let blocks = blocks
        .into_iter()
        .enumerate()
        .map(|(i, mut ops)| {
            for (k, o) in ops.iter_mut().enumerate() {
                o.seq_num = k as u32;
                o.address = block_addr(i) + k as u64;
            }
            PcodeBasicBlock {
                index: i as u32,
                start_address: block_addr(i),
                successors: vec![],
                ops,
            }
        })
        .collect();
    let f = PcodeFunction { blocks };
    f.validate().expect("fixture must be valid p-code");
    f
}

fn analyze(f: &PcodeFunction) -> ConditionalConstFacts {
    ConditionalConstantAnalysis::default().analyze(f)
}

fn entry(facts: &ConditionalConstFacts, block: usize, vn: &Varnode) -> Option<u64> {
    facts.constant_at_entry(block, vn, ByteOrder::Little)
}

// ------------------------------------------------------- reference oracle

fn rmod(size: u32) -> u128 {
    1u128 << (8 * size)
}

fn rsigned(value: u64, size: u32) -> i128 {
    let v = u128::from(value) % rmod(size);
    if v >= rmod(size) / 2 {
        v as i128 - rmod(size) as i128
    } else {
        v as i128
    }
}

fn rwrap(value: i128, size: u32) -> u64 {
    value.rem_euclid(rmod(size) as i128) as u64
}

/// Reference semantics, `None` for faults and for ops outside the supported set.
fn ref_eval(opcode: PcodeOpcode, ins: &[(u64, u32)], out: u32) -> Option<u64> {
    use PcodeOpcode::*;
    let u = |i: usize| i128::from(ins[i].0);
    let s = |i: usize| rsigned(ins[i].0, ins[i].1);
    match opcode {
        Copy => Some(ins[0].0),
        IntZExt => Some(ins[0].0),
        IntSExt => Some(rwrap(s(0), out)),
        IntAdd => Some(rwrap(u(0) + u(1), out)),
        IntSub => Some(rwrap(u(0) - u(1), out)),
        IntMult => Some(rwrap(
            (u128::from(ins[0].0) * u128::from(ins[1].0) % rmod(out)) as i128,
            out,
        )),
        IntAnd => Some(ins[0].0 & ins[1].0),
        IntOr => Some(ins[0].0 | ins[1].0),
        IntXor => Some(ins[0].0 ^ ins[1].0),
        IntNegate => Some(rwrap(-u(0) - 1, out)),
        Int2Comp => Some(rwrap(-u(0), out)),
        IntDiv => (ins[1].0 != 0).then(|| ins[0].0 / ins[1].0),
        IntRem => (ins[1].0 != 0).then(|| ins[0].0 % ins[1].0),
        IntLeft | IntRight | IntSRight => {
            let width = 8 * out;
            let mut cur = ins[0].0;
            for _ in 0..ins[1].0.min(u64::from(width)) {
                cur = match opcode {
                    IntLeft => rwrap(i128::from(cur) * 2, out),
                    IntRight => cur / 2,
                    _ => rwrap(rsigned(cur, out).div_euclid(2), out),
                };
            }
            Some(cur)
        }
        IntEqual => Some(u64::from(ins[0].0 == ins[1].0)),
        IntNotEqual => Some(u64::from(ins[0].0 != ins[1].0)),
        IntLess => Some(u64::from(ins[0].0 < ins[1].0)),
        IntLessEqual => Some(u64::from(ins[0].0 <= ins[1].0)),
        IntSLess => Some(u64::from(s(0) < s(1))),
        IntSLessEqual => Some(u64::from(s(0) <= s(1))),
        IntCarry => Some(u64::from(u(0) + u(1) >= rmod(ins[0].1) as i128)),
        IntSCarry => {
            let half = rmod(ins[0].1) as i128 / 2;
            let sum = s(0) + s(1);
            Some(u64::from(sum < -half || sum >= half))
        }
        IntSBorrow => {
            let half = rmod(ins[0].1) as i128 / 2;
            let diff = s(0) - s(1);
            Some(u64::from(diff < -half || diff >= half))
        }
        BoolNegate => Some(ins[0].0 ^ 1),
        BoolAnd => Some(ins[0].0 & ins[1].0),
        BoolOr => Some(ins[0].0 | ins[1].0),
        BoolXor => Some(ins[0].0 ^ ins[1].0),
        SubPiece => Some(rwrap((u(0) >> (8 * ins[1].0)) as i128, out)),
        Piece => Some(rwrap(u(0) * rmod(ins[1].1) as i128 + u(1), out)),
        PopCount => Some((0..64).filter(|b| (ins[0].0 >> b) & 1 == 1).count() as u64),
        _ => None,
    }
}

/// Concrete machine state: little-endian bytes in two small arrays.
struct Machine {
    regs: [u8; 64],
    uniq: [u8; 512],
    run: u64,
    /// Byte order of multi-byte storage; independent of the analysis' own mapping.
    big: bool,
}

fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^ (x >> 33)
}

impl Machine {
    fn new(run: u64, big: bool) -> Self {
        let mut m = Machine {
            regs: [0; 64],
            uniq: [0; 512],
            run,
            big,
        };
        m.scramble();
        m.regs[0] = (run & 0xff) as u8;
        m.regs[1] = ((run >> 8) & 0xff) as u8;
        m
    }

    /// Arbitrary values for every byte (initial state and call clobbers).
    fn scramble(&mut self) {
        let run = self.run;
        for (i, b) in self.regs.iter_mut().enumerate() {
            *b = mix(run.wrapping_mul(0x9e37) ^ i as u64 ^ 0x1111) as u8;
        }
        for (i, b) in self.uniq.iter_mut().enumerate() {
            *b = mix(run.wrapping_mul(0x9e37) ^ i as u64 ^ 0x2222) as u8;
        }
        self.run = mix(self.run);
    }

    fn slot(&mut self, vn: &Varnode, i: u32) -> &mut u8 {
        let position = if self.big { vn.size - 1 - i } else { i };
        let off = vn.offset as usize + position as usize;
        match vn.space_id {
            REG => &mut self.regs[off],
            UNI => &mut self.uniq[off - 0x100],
            other => panic!("oracle does not model space {other}"),
        }
    }

    fn read(&mut self, vn: &Varnode) -> u64 {
        if vn.is_constant {
            return (vn.constant_val as u64) & mask(vn.size);
        }
        (0..vn.size).fold(0u64, |acc, i| {
            acc | (u64::from(*self.slot(vn, i)) << (8 * i))
        })
    }

    fn write(&mut self, vn: &Varnode, value: u64) {
        for i in 0..vn.size {
            *self.slot(vn, i) = (value >> (8 * i)) as u8;
        }
    }
}

#[derive(Debug)]
struct Violation(String);

/// Execute `f` once and check every fact against what actually happens.
fn check_run(
    f: &PcodeFunction,
    facts: &ConditionalConstFacts,
    run: u64,
    big: bool,
) -> Result<(), Violation> {
    let layout: Vec<usize> = (0..f.blocks.len()).collect();
    let mut m = Machine::new(run, big);
    let mut block = 0usize;
    for _ in 0..64 {
        if !facts.block_executable(block) {
            return Err(Violation(format!(
                "run {run}: entered block {block} marked unreachable"
            )));
        }
        if let Some(Some(env)) = facts.entry_envs.get(block) {
            for (&(space, offset), &byte) in &env.0 {
                let actual = match space {
                    REG => m.regs[offset as usize],
                    UNI => m.uniq[offset as usize - 0x100],
                    _ => continue,
                };
                if actual != byte {
                    return Err(Violation(format!(
                        "run {run}: block {block} entry claims space {space} +{offset:#x} = {byte:#x}, run has {actual:#x}"
                    )));
                }
            }
        }
        let mut next = layout.get(block + 1).copied();
        for o in &f.blocks[block].ops {
            match o.opcode {
                PcodeOpcode::Return => return Ok(()),
                PcodeOpcode::Branch => {
                    next = Some(block_index_of(f, &o.inputs[0]));
                    break;
                }
                PcodeOpcode::CBranch => {
                    let taken = m.read(&o.inputs[1]) != 0;
                    match (facts.branch_fact(block), taken) {
                        (BranchFact::AlwaysTaken, false) | (BranchFact::NeverTaken, true) => {
                            return Err(Violation(format!(
                                "run {run}: block {block} branch fact {:?} but taken={taken}",
                                facts.branch_fact(block)
                            )));
                        }
                        _ => {}
                    }
                    next = if taken {
                        Some(block_index_of(f, &o.inputs[0]))
                    } else {
                        layout.get(block + 1).copied()
                    };
                    break;
                }
                PcodeOpcode::Call => m.scramble(),
                PcodeOpcode::Store => {}
                PcodeOpcode::Load => {
                    let out = o.output.clone().unwrap();
                    let v = mix(m.run);
                    m.run = v;
                    m.write(&out, v);
                }
                opcode => {
                    let ins: Vec<(u64, u32)> =
                        o.inputs.iter().map(|i| (m.read(i), i.size)).collect();
                    let out = o.output.clone().unwrap();
                    match ref_eval(opcode, &ins, out.size) {
                        Some(v) => m.write(&out, v),
                        None => return Ok(()), // fault: execution stops
                    }
                }
            }
        }
        match next {
            Some(n) => block = n,
            None => return Ok(()),
        }
    }
    Ok(())
}

fn block_index_of(f: &PcodeFunction, vn: &Varnode) -> usize {
    f.blocks
        .iter()
        .position(|b| b.start_address == vn.offset)
        .expect("fixture branches target block starts")
}

fn check_facts(
    f: &PcodeFunction,
    facts: &ConditionalConstFacts,
    runs: u64,
) -> Result<(), Violation> {
    check_facts_in_order(f, facts, runs, false)
}

fn check_facts_in_order(
    f: &PcodeFunction,
    facts: &ConditionalConstFacts,
    runs: u64,
    big: bool,
) -> Result<(), Violation> {
    for run in 0..runs {
        check_run(f, facts, run, big)?;
    }
    Ok(())
}

// --------------------------------------------------------- hand fixtures

#[test]
fn constants_propagate_and_join_keeps_only_agreeing_bytes() {
    // b0: r0 = 5; r1 = 7; if (unknown r2) goto b2
    // b1: r1 = 9            -> falls to b2
    // b2: (r0 == 5 on both paths, r1 differs)
    let r2 = reg(2, 1);
    let f = func(vec![
        vec![
            copy(reg(0, 1), c(5, 1)),
            copy(reg(1, 1), c(7, 1)),
            cbranch(2, r2),
        ],
        vec![copy(reg(1, 1), c(9, 1))],
        vec![ret()],
    ]);
    let facts = analyze(&f);
    assert_eq!(facts.outcome, AnalysisOutcome::Converged);
    assert_eq!(entry(&facts, 2, &reg(0, 1)), Some(5));
    assert_eq!(
        entry(&facts, 2, &reg(1, 1)),
        None,
        "7 vs 9 must join to unknown"
    );
    assert_eq!(facts.branch_fact(0), BranchFact::Unknown);
    check_facts(&f, &facts, 2048).unwrap();
}

#[test]
fn constant_false_condition_makes_target_non_executable() {
    // b0: u = (3 == 4); if u goto b2      -> never taken
    // b1: ret       b2: ret
    let u = uni(0x100, 1);
    let f = func(vec![
        vec![
            set(u.clone(), PcodeOpcode::IntEqual, vec![c(3, 1), c(4, 1)]),
            cbranch(2, u),
        ],
        vec![ret()],
        vec![ret()],
    ]);
    let facts = analyze(&f);
    assert_eq!(facts.branch_fact(0), BranchFact::NeverTaken);
    assert!(facts.block_executable(1));
    assert!(!facts.block_executable(2));
    assert!(facts.proven_unreachable(2));
    assert_eq!(facts.proven_branch_count(), 1);
    check_facts(&f, &facts, 256).unwrap();
}

#[test]
fn live_in_is_unknown_not_zero_and_not_unreachable() {
    // r0 is never written. `r0 == 0` must not fold.
    let u = uni(0x100, 1);
    let f = func(vec![
        vec![
            set(u.clone(), PcodeOpcode::IntEqual, vec![reg(0, 1), c(0, 1)]),
            cbranch(2, u),
        ],
        vec![ret()],
        vec![ret()],
    ]);
    let facts = analyze(&f);
    assert_eq!(facts.branch_fact(0), BranchFact::Unknown);
    assert!(facts.block_executable(1) && facts.block_executable(2));
    check_facts(&f, &facts, 512).unwrap();
}

#[test]
fn loop_counter_is_not_a_constant_but_the_pre_loop_value_is() {
    // b0: r0 = 0; r1 = 1
    // b1: r0 = r0 + 1; u = r0 < 10; if u goto b1
    // b2: ret
    let u = uni(0x100, 1);
    let f = func(vec![
        vec![copy(reg(0, 1), c(0, 1)), copy(reg(1, 1), c(1, 1))],
        vec![
            set(reg(0, 1), PcodeOpcode::IntAdd, vec![reg(0, 1), c(1, 1)]),
            set(u.clone(), PcodeOpcode::IntLess, vec![reg(0, 1), c(10, 1)]),
            cbranch(1, u),
        ],
        vec![ret()],
    ]);
    let facts = analyze(&f);
    assert_eq!(entry(&facts, 1, &reg(0, 1)), None, "loop-carried value");
    assert_eq!(
        entry(&facts, 1, &reg(1, 1)),
        Some(1),
        "loop-invariant value"
    );
    assert!(
        facts.block_executable(2),
        "exit of an unproven loop stays executable"
    );
    check_facts(&f, &facts, 256).unwrap();
}

#[test]
fn wraparound_and_shift_saturation_match_the_reference() {
    let f = func(vec![
        vec![
            set(reg(0, 1), PcodeOpcode::IntAdd, vec![c(0xff, 1), c(1, 1)]),
            set(
                reg(1, 1),
                PcodeOpcode::IntSRight,
                vec![c(0x80, 1), c(0x1_0000_0000, 8)],
            ),
            set(reg(2, 1), PcodeOpcode::IntLeft, vec![c(1, 1), c(8, 1)]),
            set(reg(3, 1), PcodeOpcode::IntRight, vec![c(0x80, 1), c(7, 1)]),
            set(
                reg(8, 1),
                PcodeOpcode::IntSBorrow,
                vec![c(0x80, 1), c(1, 1)],
            ),
        ],
        vec![ret()],
    ]);
    let facts = analyze(&f);
    assert_eq!(entry(&facts, 1, &reg(0, 1)), Some(0));
    assert_eq!(
        entry(&facts, 1, &reg(1, 1)),
        Some(0xff),
        "sign fill, not the low count bits"
    );
    assert_eq!(entry(&facts, 1, &reg(2, 1)), Some(0));
    assert_eq!(entry(&facts, 1, &reg(3, 1)), Some(1));
    assert_eq!(entry(&facts, 1, &reg(8, 1)), Some(1));
    check_facts(&f, &facts, 64).unwrap();
}

#[test]
fn partial_register_overlap_is_byte_exact() {
    // 4-byte write, then a 1-byte write into its second byte, then reads of
    // every width. Little endian: bytes of 0x11223344 at +0..+3 are 44 33 22 11.
    let f = func(vec![
        vec![
            copy(reg(0, 4), c(0x1122_3344, 4)),
            copy(reg(1, 1), c(0xAA, 1)),
        ],
        vec![ret()],
    ]);
    let facts = analyze(&f);
    assert_eq!(entry(&facts, 1, &reg(0, 4)), Some(0x1122_AA44));
    assert_eq!(entry(&facts, 1, &reg(0, 2)), Some(0xAA44));
    assert_eq!(entry(&facts, 1, &reg(2, 2)), Some(0x1122));
    // A 2-byte read straddling a byte this function never wrote stays unknown.
    assert_eq!(entry(&facts, 1, &reg(3, 2)), None);
    check_facts(&f, &facts, 64).unwrap();
}

#[test]
fn byte_order_is_an_explicit_input() {
    let f = func(vec![vec![copy(reg(0, 4), c(0x1122_3344, 4))], vec![ret()]]);
    let little = ConditionalConstantAnalysis::default().analyze(&f);
    let big = ConditionalConstantAnalysis::new(ConditionalConstConfig {
        byte_order: ByteOrder::Big,
        ..Default::default()
    })
    .analyze(&f);
    assert_eq!(
        little.constant_at_entry(1, &reg(0, 1), ByteOrder::Little),
        Some(0x44)
    );
    assert_eq!(
        big.constant_at_entry(1, &reg(0, 1), ByteOrder::Big),
        Some(0x11)
    );
    assert_eq!(
        big.constant_at_entry(1, &reg(0, 4), ByteOrder::Big),
        Some(0x1122_3344)
    );
}

#[test]
fn calls_drop_the_environment_and_stores_do_not() {
    let f = func(vec![
        vec![
            copy(reg(0, 1), c(1, 1)),
            op(PcodeOpcode::Store, None, vec![target(9), c(3, 1)]),
            copy(reg(1, 1), c(2, 1)),
        ],
        vec![op(PcodeOpcode::Call, None, vec![target(0)])],
        vec![ret()],
    ]);
    let facts = analyze(&f);
    assert_eq!(
        entry(&facts, 1, &reg(0, 1)),
        Some(1),
        "STORE writes RAM only"
    );
    assert_eq!(
        entry(&facts, 2, &reg(0, 1)),
        None,
        "call may clobber any register"
    );
    assert_eq!(entry(&facts, 2, &reg(1, 1)), None);
}

#[test]
fn explicit_store_into_a_tracked_space_drops_the_environment() {
    let f = func(vec![
        vec![
            copy(reg(0, 1), c(1, 1)),
            op(
                PcodeOpcode::Store,
                None,
                vec![c(REG as i64, 4), c(0, 8), c(0, 1)],
            ),
        ],
        vec![ret()],
    ]);
    let facts = analyze(&f);
    assert_eq!(entry(&facts, 1, &reg(0, 1)), None);
}

#[test]
fn division_by_a_zero_constant_is_unknown_not_folded() {
    let f = func(vec![
        vec![
            set(reg(0, 1), PcodeOpcode::IntDiv, vec![c(9, 1), c(0, 1)]),
            set(reg(1, 1), PcodeOpcode::IntDiv, vec![c(9, 1), c(2, 1)]),
        ],
        vec![ret()],
    ]);
    let facts = analyze(&f);
    assert_eq!(entry(&facts, 1, &reg(0, 1)), None);
    assert_eq!(entry(&facts, 1, &reg(1, 1)), Some(4));
}

#[test]
fn indirect_branch_blocks_unreachable_claims() {
    // b0: if (0) goto b2; b0 also ends... use a BranchInd block to make the CFG incomplete.
    let u = uni(0x100, 1);
    let f = func(vec![
        vec![copy(u.clone(), c(0, 1)), cbranch(2, u)],
        vec![op(PcodeOpcode::BranchInd, None, vec![reg(0, 8)])],
        vec![ret()],
    ]);
    let facts = analyze(&f);
    assert_eq!(facts.branch_fact(0), BranchFact::NeverTaken);
    assert!(!facts.block_executable(2));
    assert!(!facts.reachability_complete);
    assert!(
        !facts.proven_unreachable(2),
        "a block missed by the visible CFG may be a jump-table target"
    );
}

#[test]
fn unresolved_direct_target_blocks_unreachable_claims() {
    let u = uni(0x100, 1);
    let mut bad = cbranch(1, u.clone());
    bad.inputs[0].offset = 0xdead_0000;
    let f = func(vec![vec![copy(u, c(1, 1)), bad], vec![ret()]]);
    let facts = analyze(&f);
    assert!(!facts.reachability_complete);
}

#[test]
fn instruction_local_skip_makes_the_block_opaque() {
    // A cmov-style skip: the Copy after the branch may or may not run.
    let u = uni(0x100, 1);
    let mut skip = op(PcodeOpcode::CBranch, None, vec![c(2, 4), u.clone()]);
    skip.address = 0;
    let f = func(vec![
        vec![
            copy(reg(0, 1), c(1, 1)),
            copy(u.clone(), c(0, 1)),
            skip,
            copy(reg(0, 1), c(2, 1)),
        ],
        vec![ret()],
    ]);
    let facts = analyze(&f);
    assert_eq!(
        entry(&facts, 1, &reg(0, 1)),
        None,
        "must not pick one of the two values"
    );
}

#[test]
fn budget_exhaustion_discards_facts() {
    let u = uni(0x100, 1);
    let f = func(vec![
        vec![copy(u.clone(), c(0, 1)), cbranch(1, u.clone())],
        vec![ret()],
    ]);
    let facts = ConditionalConstantAnalysis::new(ConditionalConstConfig {
        max_block_visits: 1,
        ..Default::default()
    })
    .analyze(&f);
    assert_eq!(facts.outcome, AnalysisOutcome::BudgetExhausted);
    assert!(facts.block_executable(1));
    assert_eq!(facts.branch_fact(0), BranchFact::Unknown);
    assert!(!facts.proven_unreachable(1));
}

#[test]
fn unsupported_functions_degrade_to_conservative_facts() {
    // No register/unique evidence at all.
    let ram = Varnode {
        space_id: RAM,
        offset: 0x10,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let f = func(vec![vec![copy(ram, c(1, 1)), ret()]]);
    let facts = analyze(&f);
    assert!(matches!(facts.outcome, AnalysisOutcome::Unsupported(_)));
    assert!(facts.block_executable(0));
    assert!(!facts.proven_unreachable(0));
}

// -------------------------------------------------- evaluator vs reference

#[test]
fn evaluator_agrees_with_reference_on_exhaustive_small_widths() {
    use PcodeOpcode::*;
    let binary = [
        IntAdd, IntSub, IntMult, IntAnd, IntOr, IntXor, IntDiv, IntRem, IntLeft, IntRight,
        IntSRight,
    ];
    let compare = [
        IntEqual,
        IntNotEqual,
        IntLess,
        IntLessEqual,
        IntSLess,
        IntSLessEqual,
        IntCarry,
        IntSCarry,
        IntSBorrow,
    ];
    let unary = [Copy, IntNegate, Int2Comp, PopCount];
    let mut cases = 0u64;
    // Shift counts beyond the operand width are covered by using a 1-byte
    // count (0..=255) against a 1-byte operand.
    for a in 0..=255u64 {
        for b in 0..=255u64 {
            for &o in &binary {
                let ins = [(a, 1), (b, 1)];
                assert_eq!(eval_pure(o, &ins, 1), ref_eval(o, &ins, 1), "{o:?} {a} {b}");
                cases += 1;
            }
            for &o in &compare {
                let ins = [(a, 1), (b, 1)];
                assert_eq!(eval_pure(o, &ins, 1), ref_eval(o, &ins, 1), "{o:?} {a} {b}");
                cases += 1;
            }
        }
        for &o in &unary {
            let ins = [(a, 1)];
            let out = 1;
            assert_eq!(eval_pure(o, &ins, out), ref_eval(o, &ins, out), "{o:?} {a}");
            cases += 1;
        }
        assert_eq!(
            eval_pure(IntZExt, &[(a, 1)], 2),
            ref_eval(IntZExt, &[(a, 1)], 2)
        );
        assert_eq!(
            eval_pure(IntSExt, &[(a, 1)], 2),
            ref_eval(IntSExt, &[(a, 1)], 2)
        );
        assert_eq!(
            eval_pure(IntSExt, &[(a, 1)], 8),
            ref_eval(IntSExt, &[(a, 1)], 8)
        );
        assert_eq!(
            eval_pure(SubPiece, &[(a * 257, 2), (1, 4)], 1),
            ref_eval(SubPiece, &[(a * 257, 2), (1, 4)], 1)
        );
        assert_eq!(
            eval_pure(Piece, &[(a, 1), (a ^ 0x5a, 1)], 2),
            ref_eval(Piece, &[(a, 1), (a ^ 0x5a, 1)], 2)
        );
        cases += 5;
    }
    // Wider widths: structured boundary values rather than exhaustive.
    let edge = [
        0u64,
        1,
        2,
        0x7f,
        0x80,
        0xff,
        0x7fff,
        0x8000,
        0xffff,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        0x7fff_ffff_ffff_ffff,
        0x8000_0000_0000_0000,
        u64::MAX,
        63,
        64,
        65,
        31,
        32,
        33,
    ];
    for size in [2u32, 4, 8] {
        let m = mask(size);
        for &a in &edge {
            for &b in &edge {
                let (a, b) = (a & m, b & m);
                for &o in binary.iter().chain(compare.iter()) {
                    let out = if compare.contains(&o) { 1 } else { size };
                    let ins = [(a, size), (b, size)];
                    assert_eq!(
                        eval_pure(o, &ins, out),
                        ref_eval(o, &ins, out),
                        "{o:?} size {size} {a:#x} {b:#x}"
                    );
                    cases += 1;
                }
            }
        }
    }
    eprintln!("evaluator/reference agreement cases: {cases}");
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
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
}

fn operand(rng: &mut Rng, size: u32) -> Varnode {
    match rng.below(10) {
        0..=3 => {
            let interesting = [
                0i64, 1, 2, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 3, 8, 9,
            ];
            let v = if rng.below(3) == 0 {
                rng.next() as i64
            } else {
                *rng.pick(&interesting)
            };
            c(v, size)
        }
        4..=7 => {
            let offsets: &[u64] = match size {
                1 => &[0, 1, 2, 3, 4, 5],
                2 => &[0, 1, 2, 4],
                _ => &[0, 4],
            };
            reg(*rng.pick(offsets), size)
        }
        _ => uni(0x100 + 8 * rng.below(4), size),
    }
}

fn dest(rng: &mut Rng, size: u32) -> Varnode {
    loop {
        let v = operand(rng, size);
        if !v.is_constant && !(v.space_id == REG && v.offset < 2 && rng.below(3) != 0) {
            return v;
        }
    }
}

fn random_op(rng: &mut Rng) -> PcodeOp {
    use PcodeOpcode::*;
    let size = *rng.pick(&[1u32, 1, 1, 2, 4]);
    match rng.below(24) {
        0 | 1 => set(dest(rng, size), Copy, vec![operand(rng, size)]),
        2..=8 => {
            let o = *rng.pick(&[
                IntAdd, IntSub, IntMult, IntAnd, IntOr, IntXor, IntDiv, IntRem,
            ]);
            set(
                dest(rng, size),
                o,
                vec![operand(rng, size), operand(rng, size)],
            )
        }
        9 | 10 => {
            let o = *rng.pick(&[IntLeft, IntRight, IntSRight]);
            let count_size = *rng.pick(&[1u32, 2, 4]);
            set(
                dest(rng, size),
                o,
                vec![operand(rng, size), operand(rng, count_size)],
            )
        }
        11 | 12 => {
            let o = *rng.pick(&[
                IntEqual,
                IntNotEqual,
                IntLess,
                IntLessEqual,
                IntSLess,
                IntSLessEqual,
                IntCarry,
                IntSCarry,
                IntSBorrow,
            ]);
            set(
                dest(rng, 1),
                o,
                vec![operand(rng, size), operand(rng, size)],
            )
        }
        13 => {
            let o = *rng.pick(&[IntNegate, Int2Comp]);
            set(dest(rng, size), o, vec![operand(rng, size)])
        }
        14 => {
            let o = *rng.pick(&[IntZExt, IntSExt]);
            let out = size * 2;
            set(dest(rng, out), o, vec![operand(rng, size)])
        }
        15 => {
            let src = *rng.pick(&[2u32, 4]);
            let drop = rng.below(u64::from(src)) as u32;
            let out = *rng.pick(&[1u32, 2]).min(&(src - drop));
            set(
                dest(rng, out),
                SubPiece,
                vec![operand(rng, src), c(i64::from(drop), 4)],
            )
        }
        16 => set(dest(rng, 2), Piece, vec![operand(rng, 1), operand(rng, 1)]),
        17 => set(dest(rng, 1), PopCount, vec![operand(rng, size)]),
        18 => {
            let o = *rng.pick(&[BoolNegate]);
            set(dest(rng, 1), o, vec![operand(rng, 1)])
        }
        19 => {
            let o = *rng.pick(&[BoolAnd, BoolOr, BoolXor]);
            set(dest(rng, 1), o, vec![operand(rng, 1), operand(rng, 1)])
        }
        20 => op(Call, None, vec![target(0)]),
        21 => set(
            dest(rng, size),
            Load,
            vec![c(RAM as i64, 4), operand(rng, 4)],
        ),
        22 => op(Store, None, vec![operand(rng, 4), operand(rng, size)]),
        _ => set(dest(rng, size), Copy, vec![operand(rng, size)]),
    }
}

fn random_function(seed: u64) -> PcodeFunction {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let blocks = 2 + rng.below(5) as usize;
    let mut bodies = Vec::new();
    for b in 0..blocks {
        let mut ops: Vec<PcodeOp> = (0..1 + rng.below(6)).map(|_| random_op(&mut rng)).collect();
        // Bias towards decidable conditions: seed a constant-derived flag now and then.
        if rng.below(2) == 0 {
            ops.push(set(
                uni(0x120, 1),
                PcodeOpcode::Copy,
                vec![c(rng.below(2) as i64, 1)],
            ));
        }
        let cond_pool = [
            uni(0x120, 1),
            reg(0, 1),
            reg(2, 1),
            uni(0x100, 1),
            uni(0x108, 1),
        ];
        match rng.below(6) {
            0 | 1 | 2 => {
                let t = rng.below(blocks as u64) as usize;
                let cond = rng.pick(&cond_pool).clone();
                ops.push(cbranch(t, cond));
            }
            3 if b + 1 < blocks => {
                let t = rng.below(blocks as u64) as usize;
                ops.push(branch(t));
            }
            4 => ops.push(ret()),
            _ => {}
        }
        bodies.push(ops);
    }
    func(bodies)
}

fn describe(f: &PcodeFunction) -> String {
    let mut s = String::new();
    for (i, b) in f.blocks.iter().enumerate() {
        s.push_str(&format!("block {i}:\n"));
        for o in &b.ops {
            s.push_str(&format!(
                "  {:?} out={:?} in={:?}\n",
                o.opcode, o.output, o.inputs
            ));
        }
    }
    s
}

fn differential_run(functions: u64, runs: u64, big: bool) {
    let (mut total_branches, mut proven, mut dead_blocks, mut total_blocks) =
        (0usize, 0usize, 0usize, 0usize);
    for seed in 0..functions {
        let f = random_function(seed);
        let facts = ConditionalConstantAnalysis::new(ConditionalConstConfig {
            byte_order: if big {
                ByteOrder::Big
            } else {
                ByteOrder::Little
            },
            ..Default::default()
        })
        .analyze(&f);
        assert_eq!(facts.outcome, AnalysisOutcome::Converged, "seed {seed}");
        if let Err(Violation(msg)) = check_facts_in_order(&f, &facts, runs, big) {
            panic!("seed {seed}: {msg}\n{}", describe(&f));
        }
        total_blocks += f.blocks.len();
        dead_blocks += (0..f.blocks.len())
            .filter(|&b| !facts.block_executable(b))
            .count();
        total_branches += f
            .blocks
            .iter()
            .filter(|b| {
                b.ops
                    .last()
                    .is_some_and(|o| o.opcode == PcodeOpcode::CBranch)
            })
            .count();
        proven += facts.proven_branch_count();
    }
    eprintln!(
        "differential (big endian: {big}): {functions} functions x {runs} runs; blocks {total_blocks} (non-executable {dead_blocks}); conditional branches {total_branches}, proven constant {proven}"
    );
    assert!(
        proven > 0,
        "the generator must exercise the interesting path"
    );
    assert!(
        dead_blocks > 0,
        "the generator must exercise unreachable blocks"
    );
}

#[test]
fn random_functions_agree_with_the_reference_interpreter() {
    differential_run(400, 2048, false);
}

/// The same generator with big-endian storage on both sides: the analysis'
/// byte placement against the interpreter's independent one.
#[test]
fn random_functions_agree_with_the_reference_interpreter_big_endian() {
    differential_run(400, 512, true);
}

/// Full input space for the two input registers (65,536 runs per function).
#[test]
#[ignore = "slow: exhaustive over both 1-byte input registers"]
fn random_functions_agree_exhaustively() {
    differential_run(400, 65_536, false);
}

// ------------------------------------------------------ negative controls

/// A function where the facts are non-trivial in every dimension the checker
/// verifies: a constant env byte, an executable block that is entered, and a
/// constant branch.
fn controlled_function() -> PcodeFunction {
    let u = uni(0x100, 1);
    func(vec![
        vec![
            copy(reg(0, 1), c(5, 1)),
            set(u.clone(), PcodeOpcode::IntEqual, vec![c(1, 1), c(1, 1)]),
            cbranch(2, u),
        ],
        vec![ret()],
        vec![ret()],
    ])
}

#[test]
fn checker_accepts_the_correct_facts() {
    let f = controlled_function();
    let facts = analyze(&f);
    assert_eq!(facts.branch_fact(0), BranchFact::AlwaysTaken);
    assert!(!facts.block_executable(1));
    check_facts(&f, &facts, 256).unwrap();
}

#[test]
fn checker_rejects_a_block_wrongly_marked_unreachable() {
    let f = controlled_function();
    let mut facts = analyze(&f);
    facts.executable[2] = false; // block 2 *is* entered
    assert!(check_facts(&f, &facts, 8).is_err());
}

#[test]
fn checker_rejects_a_flipped_branch_fact() {
    let f = controlled_function();
    let mut facts = analyze(&f);
    facts.branch[0] = BranchFact::NeverTaken;
    assert!(check_facts(&f, &facts, 8).is_err());
}

#[test]
fn checker_rejects_a_wrong_constant() {
    let f = controlled_function();
    let mut facts = analyze(&f);
    facts.entry_envs[2].as_mut().unwrap().0.insert((REG, 0), 6);
    assert!(check_facts(&f, &facts, 8).is_err());
}

#[test]
fn checker_catches_the_classic_live_in_as_zero_unsoundness() {
    // The mistake the issue warns about, injected on purpose: treat the unwritten
    // r0 as zero, so `r0 == 0` folds to true.
    let u = uni(0x100, 1);
    let f = func(vec![
        vec![
            set(u.clone(), PcodeOpcode::IntEqual, vec![reg(0, 1), c(0, 1)]),
            cbranch(2, u),
        ],
        vec![ret()],
        vec![ret()],
    ]);
    let mut unsound = analyze(&f);
    unsound.branch[0] = BranchFact::AlwaysTaken;
    unsound.executable[1] = false;
    assert!(check_facts(&f, &unsound, 512).is_err());
}

// ----------------------------------------------- comparison with existing

/// Compare with the existing optimizer's folding of branch conditions.
///
/// "Existing" = a `CBranch` whose condition operand is a constant after
/// `PcodeOptimizer::optimize`. Where both decide a branch they must agree, and
/// both are checked against the reference interpreter's execution of the
/// *original* function (a disagreement on a genuinely executed branch would
/// make one of them wrong).
#[test]
fn agrees_with_the_existing_optimizer_where_both_decide() {
    let (mut mine_only, mut existing_only, mut both, mut branches) =
        (0usize, 0usize, 0usize, 0usize);
    for seed in 0..400u64 {
        let f = random_function(seed);
        let facts = analyze(&f);
        let mut optimized = f.clone();
        PcodeOptimizer::new(PcodeOptimizerConfig::default()).optimize(&mut optimized);
        if optimized.blocks.len() != f.blocks.len() {
            continue;
        }
        for (idx, (orig, opt)) in f.blocks.iter().zip(&optimized.blocks).enumerate() {
            let is_branch = orig
                .ops
                .last()
                .is_some_and(|o| o.opcode == PcodeOpcode::CBranch);
            if !is_branch || !facts.block_executable(idx) {
                continue;
            }
            branches += 1;
            let existing = opt
                .ops
                .last()
                .filter(|o| o.opcode == PcodeOpcode::CBranch)
                .and_then(|o| o.inputs.get(1))
                .filter(|cond| cond.is_constant)
                .and_then(const_value);
            let mine = match facts.branch_fact(idx) {
                BranchFact::AlwaysTaken => Some(true),
                BranchFact::NeverTaken => Some(false),
                _ => None,
            };
            match (mine, existing) {
                (Some(m), Some(e)) => {
                    both += 1;
                    assert_eq!(
                        m,
                        e != 0,
                        "seed {seed} block {idx}: analyses disagree\n{}",
                        describe(&f)
                    );
                }
                (Some(_), None) => mine_only += 1,
                (None, Some(e)) => {
                    existing_only += 1;
                    // The optimizer's decision is held to the same oracle.
                    let mut claimed = facts.clone();
                    claimed.branch[idx] = if e != 0 {
                        BranchFact::AlwaysTaken
                    } else {
                        BranchFact::NeverTaken
                    };
                    if let Err(Violation(msg)) = check_facts(&f, &claimed, 2048) {
                        panic!(
                            "seed {seed} block {idx}: optimizer fold contradicted: {msg}\n{}",
                            describe(&f)
                        );
                    }
                }
                (None, None) => {}
            }
        }
    }
    eprintln!(
        "vs existing optimizer: {branches} executable conditional branches; decided by both {both}, by this analysis only {mine_only}, by the optimizer only {existing_only}"
    );
}

// ------------------------------------------------ value_after_ops (#jump tables)

/// The x86 `cmp r32, 15; ja` shape: `CF = r < 15`, `ZF = r == 15`, taken
/// when `!CF && !ZF`. Seeding the compared register answers the condition
/// for one input at a time, whatever flag arithmetic the ISA used.
#[test]
fn value_after_ops_answers_a_flag_condition_for_a_seeded_register() {
    let r64 = reg(0x80, 8);
    let r32 = reg(0x80, 4);
    let (cf, zf, ncf, nzf, taken) = (
        uni(0x10, 1),
        uni(0x11, 1),
        uni(0x12, 1),
        uni(0x13, 1),
        uni(0x14, 1),
    );
    let ops = vec![
        set(
            cf.clone(),
            PcodeOpcode::IntLess,
            vec![r32.clone(), c(15, 4)],
        ),
        set(
            zf.clone(),
            PcodeOpcode::IntEqual,
            vec![r32.clone(), c(15, 4)],
        ),
        set(ncf.clone(), PcodeOpcode::BoolNegate, vec![cf]),
        set(nzf.clone(), PcodeOpcode::BoolNegate, vec![zf]),
        set(taken.clone(), PcodeOpcode::BoolAnd, vec![ncf, nzf]),
    ];
    let f = func(vec![ops.clone(), vec![ret()]]);
    let analysis = ConditionalConstantAnalysis::default();
    let taken_for =
        |value: u64| analysis.value_after_ops(&f, &ops, &[(r64.clone(), value)], &taken);
    for value in [0u64, 14, 15] {
        assert_eq!(taken_for(value), Some(0), "r = {value}");
    }
    for value in [16u64, 0xffff_ffff, u64::MAX] {
        assert_eq!(taken_for(value), Some(1), "r = {value}");
    }
    // The 32-bit compare reads the low half of the seeded 64-bit register.
    assert_eq!(taken_for(0x1_0000_0003), Some(0));
}

/// Anything the seed does not fix stays unknown: no live-in is read as zero.
#[test]
fn value_after_ops_leaves_unseeded_inputs_unknown() {
    let (a, b, out) = (reg(0x80, 4), reg(0x90, 4), uni(0x10, 1));
    let ops = vec![set(out.clone(), PcodeOpcode::IntLess, vec![a.clone(), b])];
    let f = func(vec![ops.clone(), vec![ret()]]);
    let analysis = ConditionalConstantAnalysis::default();
    assert_eq!(analysis.value_after_ops(&f, &ops, &[(a, 3)], &out), None);
}

/// `it hi; movhi r, #1`: a branch inside the run skips a write on some paths.
/// Applying the write anyway would answer for a path that may not run.
#[test]
fn value_after_ops_refuses_a_run_with_a_branch_inside() {
    let (r, skip, out) = (reg(0x80, 4), uni(0x10, 1), uni(0x20, 4));
    let ops = vec![
        set(
            skip.clone(),
            PcodeOpcode::IntLess,
            vec![c(15, 4), r.clone()],
        ),
        cbranch(1, skip),
        copy(out.clone(), c(1, 4)),
    ];
    let f = func(vec![ops.clone(), vec![ret()]]);
    let analysis = ConditionalConstantAnalysis::default();
    assert_eq!(
        analysis.value_after_ops(&f, &ops, &[(r.clone(), 3)], &out),
        None
    );
    let straight = vec![ops[0].clone(), ops[2].clone()];
    assert_eq!(
        analysis.value_after_ops(&f, &straight, &[(r, 3)], &out),
        Some(1),
        "the control: without the branch the write is unconditional"
    );
}

/// The answer a run gives is the one the analysis's own transfer function
/// gives, step by step from a state holding only the seeds.
#[test]
fn a_straight_run_agrees_with_the_transfer_function() {
    let (mut known, mut unknown) = (0u32, 0u32);
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let analysis = ConditionalConstantAnalysis::new(ConditionalConstConfig {
            byte_order: order,
            ..ConditionalConstConfig::default()
        });
        for seed in 1..=20_000u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
            let count = 1 + rng.below(8);
            // A call answers nothing, so most runs go without.
            let calls = rng.below(8) == 0;
            let ops: Vec<PcodeOp> = std::iter::repeat_with(|| random_op(&mut rng))
                .filter(|op| calls || op.opcode != PcodeOpcode::Call)
                .take(count as usize)
                .collect();
            let f = func(vec![ops.clone(), vec![ret()]]);
            let Some(unique_space) = function_unique_space_id(&f) else {
                continue;
            };
            let tracked = TrackedSpaces::for_unique_space(unique_space);
            let seeds = [reg(0, 4), dest(&mut rng, 2)];
            let query = operand(&mut rng, 1);
            let mut run = analysis.straight_run(&f, &ops, &seeds, &query);
            for _ in 0..4 {
                let values = [rng.next() & 0xffff_ffff, rng.below(0x1_0000)];
                let mut env = Env::default();
                for (vn, value) in seeds.iter().zip(values) {
                    write_bytes(&mut env, vn, value, order);
                }
                for op in &ops {
                    analysis.transfer(&mut env, op, &tracked);
                }
                let expected = read_bytes(&env, &query, order);
                let actual = run.as_mut().and_then(|run| run.value(&values));
                assert_eq!(actual, expected, "seed {seed}, {order:?}\n{}", describe(&f));
                match expected {
                    Some(_) => known += 1,
                    None => unknown += 1,
                }
            }
        }
    }
    assert!(
        known > 10_000 && unknown > 10_000,
        "{known} known, {unknown} unknown"
    );
}

#[test]
fn callee_saved_register_survives_call_while_caller_saved_clears() {
    let rbp = reg(0x28, 8);
    let rax = reg(0x00, 8);
    let callee = Varnode {
        space_id: RAM,
        offset: 0x2400,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let f = func(vec![
        vec![
            copy(rbp.clone(), c(0x4bd0, 8)),
            copy(rax.clone(), c(0x99, 8)),
            op(PcodeOpcode::Call, None, vec![callee]),
        ],
        vec![ret()],
    ]);

    let without_cs =
        ConditionalConstantAnalysis::new(ConditionalConstConfig::default()).analyze(&f);
    assert_eq!(without_cs.outcome, AnalysisOutcome::Converged);
    assert_eq!(
        without_cs.constant_at_entry(1, &rbp, ByteOrder::Little),
        None
    );

    let with_cs = ConditionalConstantAnalysis::new(ConditionalConstConfig {
        callee_saved_ranges: vec![(RUST_SLEIGH_REGISTER_SPACE_ID, 0x28, 8)],
        ..ConditionalConstConfig::default()
    })
    .analyze(&f);
    assert_eq!(with_cs.outcome, AnalysisOutcome::Converged);
    assert_eq!(
        with_cs.constant_at_entry(1, &rbp, ByteOrder::Little),
        Some(0x4bd0)
    );
    assert_eq!(with_cs.constant_at_entry(1, &rax, ByteOrder::Little), None);
}

#[test]
fn duplicate_block_start_does_not_abort_unrelated_block_constants() {
    let rbp = reg(0x28, 8);
    let cond = reg(0x206, 1);
    let mut f = func(vec![
        vec![copy(rbp.clone(), c(0x4bd0, 8)), cbranch(1, cond.clone())],
        vec![ret()],
        vec![cbranch(4, cond)],
        vec![branch(2)],
        vec![ret()],
    ]);
    // Give blocks 2 and 3 explicit successors and the same start_address
    // (as an intra-instruction `rep` loop does); block 0 -> block 1 is
    // unrelated to that duplicate.
    f.blocks[0].successors = vec![1, 2];
    f.blocks[2].successors = vec![3, 4];
    f.blocks[3].successors = vec![2];
    let dup_addr = f.blocks[2].start_address;
    f.blocks[3].start_address = dup_addr;
    for o in &mut f.blocks[3].ops {
        o.address = dup_addr;
    }

    let facts = ConditionalConstantAnalysis::new(ConditionalConstConfig::default()).analyze(&f);
    assert_eq!(facts.outcome, AnalysisOutcome::Converged);
    assert_eq!(
        facts.constant_at_entry(1, &rbp, ByteOrder::Little),
        Some(0x4bd0)
    );
    // Block 3 explicitly branches to the duplicated start, so it stays
    // conservatively opaque and clears exit state into block 2.
    assert_eq!(facts.constant_at_entry(2, &rbp, ByteOrder::Little), None);
}
