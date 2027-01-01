//! Checks for the known-bits analysis and the local-branch fold.
//!
//! The fixtures model a register stack the way the x86 SLEIGH spec does: a
//! 3-bit TOP field in a status word and a 2-bit tag per physical slot in a tag
//! word (3 = empty). A push checks the tag of slot `TOP + 7`, a store checks the
//! tag of slot `TOP`; both branch to a fault path inside the instruction.
//!
//! Transfer functions are checked against concrete evaluation (`eval_pure`) on
//! random inputs: every concrete result must agree with the abstract one.

use super::*;

const REG: u64 = crate::space::RUST_SLEIGH_REGISTER_SPACE_ID;
const UNI: u64 = crate::space::RUST_SLEIGH_UNIQUE_SPACE_ID;
const RAM: u64 = 3;

const FSW: u64 = 0x10a2;
const FTW: u64 = 0x10a4;
const R8: u64 = 0x80;
const R9: u64 = 0x88;

fn reg(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: REG,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn c(value: i64, size: u32) -> Varnode {
    Varnode::constant(value, size)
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

/// One instruction's p-code, with labels for its local branches.
enum Item {
    Op(PcodeOp),
    Label(&'static str),
    Branch(&'static str),
    CBranch(&'static str, Varnode),
}

/// A small assembler for instruction-local p-code with fresh temporaries.
#[derive(Default)]
struct Asm {
    next_unique: u64,
    items: Vec<Item>,
}

impl Asm {
    fn tmp(&mut self, size: u32) -> Varnode {
        self.next_unique += 0x10;
        Varnode {
            space_id: UNI,
            offset: self.next_unique,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn set(&mut self, out: Varnode, opcode: PcodeOpcode, inputs: Vec<Varnode>) -> Varnode {
        self.items
            .push(Item::Op(op(opcode, Some(out.clone()), inputs)));
        out
    }

    fn calc(&mut self, size: u32, opcode: PcodeOpcode, inputs: Vec<Varnode>) -> Varnode {
        let out = self.tmp(size);
        self.set(out, opcode, inputs)
    }

    /// Tag of physical slot `(TOP + index) & 7`.
    fn tag_of(&mut self, index: i64) -> Varnode {
        use PcodeOpcode::*;
        let top = self.calc(2, IntRight, vec![reg(FSW, 2), c(11, 4)]);
        let slot = self.calc(2, IntAdd, vec![top, c(index, 2)]);
        let slot = self.calc(2, IntAnd, vec![slot, c(7, 2)]);
        let shift = self.calc(2, IntLeft, vec![slot, c(1, 4)]);
        let word = self.calc(2, IntRight, vec![reg(FTW, 2), shift]);
        self.calc(2, IntAnd, vec![word, c(3, 2)])
    }

    /// Write `tag` to slot `TOP`.
    fn set_tag(&mut self, tag: Varnode) {
        use PcodeOpcode::*;
        let top = self.calc(2, IntRight, vec![reg(FSW, 2), c(11, 4)]);
        let slot = self.calc(2, IntAnd, vec![top, c(7, 2)]);
        let shift = self.calc(2, IntLeft, vec![slot, c(1, 4)]);
        let field = self.calc(2, IntLeft, vec![c(3, 2), shift.clone()]);
        let keep = self.calc(2, IntNegate, vec![field]);
        let cleared = self.calc(2, IntAnd, vec![reg(FTW, 2), keep]);
        let placed = self.calc(2, IntLeft, vec![tag, shift]);
        self.set(reg(FTW, 2), IntOr, vec![cleared, placed]);
    }

    /// TOP += delta (mod 8), the other status bits unchanged.
    fn move_top(&mut self, delta: i64) {
        use PcodeOpcode::*;
        let moved = self.calc(2, IntAdd, vec![reg(FSW, 2), c(delta * 0x800, 2)]);
        let field = self.calc(2, IntAnd, vec![moved, c(0x3800, 2)]);
        let rest = self.calc(2, IntAnd, vec![reg(FSW, 2), c(0xc7ff, 2)]);
        self.set(reg(FSW, 2), IntOr, vec![rest, field]);
    }

    /// The tag of a value whose class is unknown, written so that it is visibly
    /// never 3: `zext(!valid) * (2 - zext(zero))`.
    fn value_tag(&mut self) -> Varnode {
        use PcodeOpcode::*;
        let valid = self.calc(1, IntNotEqual, vec![reg(R8, 1), c(0, 1)]);
        let zero = self.calc(1, IntEqual, vec![reg(R9, 1), c(0, 1)]);
        let not_valid = self.calc(1, BoolNegate, vec![valid]);
        let not_valid = self.calc(2, IntZExt, vec![not_valid]);
        let zero = self.calc(2, IntZExt, vec![zero]);
        let special_or_zero = self.calc(2, IntSub, vec![c(2, 2), zero]);
        self.calc(2, IntMult, vec![not_valid, special_or_zero])
    }

    /// The same tag as `2 - 2*zext(valid) - zext(zero)`: equal on every input
    /// the hardware can produce, but 3 for the impossible valid-and-zero case.
    fn value_tag_subtractive(&mut self) -> Varnode {
        use PcodeOpcode::*;
        let valid = self.calc(1, IntNotEqual, vec![reg(R8, 1), c(0, 1)]);
        let zero = self.calc(1, IntEqual, vec![reg(R9, 1), c(0, 1)]);
        let valid = self.calc(2, IntZExt, vec![valid]);
        let zero = self.calc(2, IntZExt, vec![zero]);
        let twice = self.calc(2, IntMult, vec![c(2, 2), valid]);
        let partial = self.calc(2, IntSub, vec![c(2, 2), twice]);
        self.calc(2, IntSub, vec![partial, zero])
    }

    fn fault(&mut self) {
        let faulted = self.calc(2, PcodeOpcode::IntOr, vec![reg(FSW, 2), c(0x41, 2)]);
        self.set(reg(FSW, 2), PcodeOpcode::Copy, vec![faulted]);
    }

    /// A checked push: fault if slot `TOP + 7` is not empty.
    fn push(&mut self) {
        let next = self.tag_of(7);
        let full = self.calc(1, PcodeOpcode::IntNotEqual, vec![next, c(3, 2)]);
        self.items.push(Item::CBranch("overflow", full));
        self.move_top(-1);
        let tag = self.value_tag();
        self.set_tag(tag);
        self.items.push(Item::Branch("done"));
        self.items.push(Item::Label("overflow"));
        self.fault();
        self.items.push(Item::Label("done"));
    }

    /// A pop with no check: slot `TOP` becomes empty, TOP += 1.
    fn pop(&mut self) {
        self.set_tag(c(3, 2));
        self.move_top(1);
    }

    /// A checked store of ST0: fault if slot `TOP` is empty.
    fn store_checked(&mut self) {
        let source = self.tag_of(0);
        let empty = self.calc(1, PcodeOpcode::IntEqual, vec![source, c(3, 2)]);
        self.items.push(Item::CBranch("underflow", empty));
        self.items.push(Item::Branch("done"));
        self.items.push(Item::Label("underflow"));
        self.fault();
        self.items.push(Item::Label("done"));
    }

    /// Resolve labels into relative p-code branches.
    fn finish(&mut self) -> Vec<PcodeOp> {
        let items = std::mem::take(&mut self.items);
        let mut labels: Vec<(&'static str, usize)> = Vec::new();
        let mut index = 0usize;
        for item in &items {
            match item {
                Item::Label(name) => labels.push((name, index)),
                _ => index += 1,
            }
        }
        let resolve = |name: &str, at: usize| -> Varnode {
            let target = labels
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, i)| *i)
                .expect("label");
            c(target as i64 - at as i64, 4)
        };
        let mut ops = Vec::new();
        for item in items {
            let at = ops.len();
            match item {
                Item::Op(o) => ops.push(o),
                Item::Label(_) => {}
                Item::Branch(name) => {
                    ops.push(op(PcodeOpcode::Branch, None, vec![resolve(name, at)]))
                }
                Item::CBranch(name, cond) => ops.push(op(
                    PcodeOpcode::CBranch,
                    None,
                    vec![resolve(name, at), cond],
                )),
            }
        }
        ops
    }
}

fn block_addr(block: usize) -> u64 {
    0x1000 + 0x1000 * block as u64
}

/// Blocks of instructions; every instruction gets its own address and the
/// ops get consecutive sequence numbers.
fn func(blocks: Vec<Vec<Vec<PcodeOp>>>) -> PcodeFunction {
    let mut seq = 0u32;
    let blocks = blocks
        .into_iter()
        .enumerate()
        .map(|(b, instructions)| {
            let mut ops = Vec::new();
            for (k, instruction) in instructions.into_iter().enumerate() {
                for mut o in instruction {
                    o.seq_num = seq;
                    seq += 1;
                    o.address = block_addr(b) + 0x10 * k as u64;
                    ops.push(o);
                }
            }
            PcodeBasicBlock {
                index: b as u32,
                start_address: block_addr(b),
                successors: vec![],
                ops,
            }
        })
        .collect();
    let f = PcodeFunction { blocks };
    f.validate().expect("fixture must be valid p-code");
    f
}

fn instr(build: impl FnOnce(&mut Asm)) -> Vec<PcodeOp> {
    thread_local! {
        static NEXT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    let mut asm = Asm {
        next_unique: NEXT.with(|n| n.get()),
        items: Vec::new(),
    };
    build(&mut asm);
    NEXT.with(|n| n.set(asm.next_unique));
    asm.finish()
}

fn ret() -> Vec<PcodeOp> {
    vec![op(PcodeOpcode::Return, None, vec![c(0, 8)])]
}

fn call() -> Vec<PcodeOp> {
    vec![op(
        PcodeOpcode::Call,
        None,
        vec![Varnode {
            space_id: RAM,
            offset: 0x9000,
            size: 8,
            is_constant: false,
            constant_val: 0,
        }],
    )]
}

fn fact(offset: u64, mask: u64, value: u64) -> BitFact {
    BitFact {
        storage: reg(offset, 2),
        mask,
        value,
    }
}

/// Empty stack, TOP = 0.
fn empty_stack() -> StateFacts {
    vec![fact(FTW, 0xffff, 0xffff), fact(FSW, 0x3800, 0)]
}

/// ST0 holds a value (tag unknown), TOP = 7.
fn one_value() -> StateFacts {
    vec![fact(FTW, 0x3fff, 0x3fff), fact(FSW, 0x3800, 0x3800)]
}

fn config(entry: StateFacts, call_return: Vec<StateFacts>) -> KnownBitsConfig {
    KnownBitsConfig {
        entry,
        call_return,
        ..KnownBitsConfig::default()
    }
}

/// `(block, op)` of every local `CBranch`, in order.
fn local_cbranches(f: &PcodeFunction) -> Vec<(usize, usize)> {
    f.blocks
        .iter()
        .enumerate()
        .flat_map(|(b, block)| {
            block
                .ops
                .iter()
                .enumerate()
                .filter(|(_, o)| o.opcode == PcodeOpcode::CBranch && o.inputs[0].space_id == 0)
                .map(move |(i, _)| (b, i))
        })
        .collect()
}

fn facts_of(f: &PcodeFunction, cfg: KnownBitsConfig) -> Vec<BranchFact> {
    let facts = KnownBitsAnalysis::new(cfg).analyze(f);
    assert_eq!(facts.outcome, AnalysisOutcome::Converged);
    local_cbranches(f)
        .into_iter()
        .map(|(b, i)| facts.branch_fact(f, b, i))
        .collect()
}

fn writes_fault(f: &PcodeFunction) -> bool {
    f.blocks.iter().flat_map(|b| &b.ops).any(|o| {
        o.opcode == PcodeOpcode::IntOr
            && o.inputs
                .get(1)
                .is_some_and(|v| v.is_constant && v.constant_val == 0x41)
    })
}

#[test]
fn an_empty_entry_stack_proves_two_push_checks_never_fire() {
    let f = func(vec![vec![
        instr(Asm::push),
        instr(Asm::push),
        instr(Asm::pop),
        instr(Asm::pop),
        ret(),
    ]]);
    let cfg = config(empty_stack(), vec![]);
    assert_eq!(
        facts_of(&f, cfg.clone()),
        vec![BranchFact::NeverTaken, BranchFact::NeverTaken]
    );

    let facts = KnownBitsAnalysis::new(cfg).analyze(&f);
    let folded = fold_proven_local_branches(&f, &facts).expect("checks fold");
    assert!(local_cbranches(&folded).is_empty());
    assert!(!writes_fault(&folded), "the fault paths are gone");
    assert!(
        folded.blocks[0]
            .ops
            .iter()
            .all(|o| o.opcode != PcodeOpcode::Branch),
        "the skip over the fault path is gone too"
    );
    assert!(folded.validate().is_ok());
}

#[test]
fn without_entry_facts_nothing_is_proven_or_folded() {
    let f = func(vec![vec![instr(Asm::push), ret()]]);
    let cfg = config(vec![], vec![]);
    assert_eq!(facts_of(&f, cfg.clone()), vec![BranchFact::Unknown]);
    let facts = KnownBitsAnalysis::new(cfg).analyze(&f);
    assert!(fold_proven_local_branches(&f, &facts).is_none());
}

#[test]
fn a_ninth_push_is_proven_to_overflow() {
    // Each tag is 0, 1 or 2 after a push: no known bit says so, the pair sets do.
    let mut instructions: Vec<Vec<PcodeOp>> = (0..9).map(|_| instr(Asm::push)).collect();
    instructions.push(ret());
    let f = func(vec![instructions]);
    let got = facts_of(&f, config(empty_stack(), vec![]));
    assert_eq!(got.len(), 9);
    assert!(
        got[..8].iter().all(|b| *b == BranchFact::NeverTaken),
        "{got:?}"
    );
    assert_eq!(got[8], BranchFact::AlwaysTaken, "the stack is full");

    let facts = KnownBitsAnalysis::new(config(empty_stack(), vec![])).analyze(&f);
    let folded = fold_proven_local_branches(&f, &facts).expect("the checks fold");
    assert!(local_cbranches(&folded).is_empty());
    assert!(writes_fault(&folded), "the ninth push faults");
}

#[test]
fn a_full_stack_is_tracked_past_the_value_set_cap() {
    // Seven values: 3^7 tag combinations, far past the value-set cap. The
    // pair sets still prove the store and the next push.
    let mut instructions: Vec<Vec<PcodeOp>> = (0..7).map(|_| instr(Asm::push)).collect();
    instructions.push(instr(Asm::store_checked));
    instructions.push(instr(Asm::push));
    instructions.push(ret());
    let f = func(vec![instructions]);
    let cfg = KnownBitsConfig {
        max_value_set: 16,
        ..config(empty_stack(), vec![])
    };
    let got = facts_of(&f, cfg);
    assert_eq!(got.len(), 9);
    assert!(got.iter().all(|b| *b == BranchFact::NeverTaken), "{got:?}");
}

#[test]
fn a_call_that_may_return_a_value_on_the_stack_still_proves_the_next_push() {
    let f = func(vec![vec![call(), instr(Asm::push), ret()]]);
    let alternatives = vec![empty_stack(), one_value()];
    assert_eq!(
        facts_of(&f, config(empty_stack(), alternatives.clone())),
        vec![BranchFact::NeverTaken]
    );

    // Merging the two outcomes into one known-bits state loses TOP, and with it
    // the proof: the disjunction is what carries it.
    let merged = KnownBitsConfig {
        max_disjuncts: 1,
        ..config(empty_stack(), alternatives)
    };
    assert_eq!(facts_of(&f, merged), vec![BranchFact::Unknown]);

    // With no call facts, nothing is known after the call.
    assert_eq!(
        facts_of(&f, config(empty_stack(), vec![])),
        vec![BranchFact::Unknown]
    );
}

#[test]
fn past_the_state_limit_call_outcomes_are_kept_apart() {
    // block 0: call; CBRANCH block 2 on an unknown condition
    // block 1: R8 = 1                      (falls into block 2)
    // block 2: push; pop; ret
    // Block 2 is reached in 2 x 2 states that differ in R8 and in what the
    // call left on the stack, more than the limit of 3.
    let two_values = vec![fact(FTW, 0x0fff, 0x0fff), fact(FSW, 0x3800, 0x3000)];
    let alternatives = vec![one_value(), two_values];
    let skip = op(
        PcodeOpcode::CBranch,
        None,
        vec![
            Varnode {
                space_id: RAM,
                offset: block_addr(2),
                size: 8,
                is_constant: false,
                constant_val: 0,
            },
            reg(R9, 1),
        ],
    );
    let f = func(vec![
        vec![call(), vec![skip]],
        vec![vec![op(PcodeOpcode::Copy, Some(reg(R8, 1)), vec![c(1, 1)])]],
        vec![instr(Asm::push), instr(Asm::pop), ret()],
    ]);
    let cfg = KnownBitsConfig {
        max_disjuncts: 3,
        ..config(empty_stack(), alternatives)
    };
    assert_eq!(facts_of(&f, cfg), vec![BranchFact::NeverTaken]);
}

#[test]
fn a_store_after_a_push_is_proven_not_to_underflow() {
    let f = func(vec![vec![
        instr(Asm::push),
        instr(Asm::store_checked),
        instr(Asm::pop),
        ret(),
    ]]);
    assert_eq!(
        facts_of(&f, config(empty_stack(), vec![])),
        vec![BranchFact::NeverTaken, BranchFact::NeverTaken]
    );
}

#[test]
fn a_store_on_an_empty_stack_is_proven_to_underflow() {
    let f = func(vec![vec![instr(Asm::store_checked), ret()]]);
    assert_eq!(
        facts_of(&f, config(empty_stack(), vec![])),
        vec![BranchFact::AlwaysTaken]
    );
    let facts = KnownBitsAnalysis::new(config(empty_stack(), vec![])).analyze(&f);
    let folded = fold_proven_local_branches(&f, &facts).expect("folds");
    assert!(writes_fault(&folded), "the fault path is what runs");
    assert!(local_cbranches(&folded).is_empty());
}

#[test]
fn a_subtractive_tag_formula_cannot_be_proven_non_empty() {
    // valid and zero are exclusive, but a non-relational domain cannot see it:
    // 2 - 2*1 - 1 = 3 (empty) looks possible.
    let f = func(vec![vec![
        instr(|a| {
            let next = a.tag_of(7);
            let _ = next;
            a.move_top(-1);
            let tag = a.value_tag_subtractive();
            a.set_tag(tag);
        }),
        instr(Asm::store_checked),
        ret(),
    ]]);
    assert_eq!(
        facts_of(&f, config(empty_stack(), vec![])),
        vec![BranchFact::Unknown]
    );
}

#[test]
fn a_balanced_loop_converges_and_keeps_the_proof() {
    // block 0: push            -> block 1
    // block 1: push; pop; CBRANCH block 1 (unknown) -> fallthrough block 2
    // block 2: pop; ret
    let loop_cond = reg(R8, 1);
    let back = op(
        PcodeOpcode::CBranch,
        None,
        vec![
            Varnode {
                space_id: RAM,
                offset: block_addr(1),
                size: 8,
                is_constant: false,
                constant_val: 0,
            },
            loop_cond,
        ],
    );
    let f = func(vec![
        vec![instr(Asm::push)],
        vec![instr(Asm::push), instr(Asm::pop), vec![back]],
        vec![instr(Asm::pop), ret()],
    ]);
    let got = facts_of(&f, config(empty_stack(), vec![]));
    assert_eq!(got, vec![BranchFact::NeverTaken, BranchFact::NeverTaken]);
}

#[test]
fn a_known_block_terminator_is_left_to_the_cfg_owners() {
    // The terminating branch is provably never taken, but it is not
    // instruction-local, so the fold does not touch it.
    let cond = reg(R8, 1);
    let f = func(vec![
        vec![
            vec![op(PcodeOpcode::Copy, Some(cond.clone()), vec![c(0, 1)])],
            vec![op(
                PcodeOpcode::CBranch,
                None,
                vec![
                    Varnode {
                        space_id: RAM,
                        offset: block_addr(1),
                        size: 8,
                        is_constant: false,
                        constant_val: 0,
                    },
                    cond,
                ],
            )],
        ],
        vec![ret()],
    ]);
    let facts = KnownBitsAnalysis::new(config(vec![], vec![])).analyze(&f);
    assert!(facts.usable());
    assert!(fold_proven_local_branches(&f, &facts).is_none());
}

fn jump(opcode: PcodeOpcode, target: u64) -> Vec<PcodeOp> {
    let mut inputs = vec![Varnode {
        space_id: RAM,
        offset: target,
        size: 8,
        is_constant: false,
        constant_val: 0,
    }];
    if opcode == PcodeOpcode::CBranch {
        inputs.push(reg(R9, 1));
    }
    vec![op(opcode, None, inputs)]
}

#[test]
fn a_tail_call_keeps_the_proof() {
    let f = func(vec![vec![
        instr(Asm::push),
        jump(PcodeOpcode::Branch, 0x9000),
    ]]);
    assert_eq!(
        facts_of(&f, config(empty_stack(), vec![])),
        vec![BranchFact::NeverTaken]
    );
}

#[test]
fn a_jump_the_blocks_do_not_explain_proves_nothing() {
    // Into the middle of block 0, whose state there is not enumerated.
    let inward = func(vec![
        vec![instr(Asm::push), ret()],
        vec![jump(PcodeOpcode::Branch, block_addr(0) + 8)],
    ]);
    // Conditionally out: the code there may be this function's own.
    let outlined = func(vec![
        vec![instr(Asm::push), jump(PcodeOpcode::CBranch, 0x9000)],
        vec![ret()],
    ]);
    for f in [inward, outlined] {
        assert_eq!(
            facts_of(&f, config(empty_stack(), vec![])),
            vec![BranchFact::Unknown]
        );
    }
}

#[test]
fn a_user_op_forgets_the_entry_state() {
    let userop = vec![op(PcodeOpcode::CallOther, None, vec![c(7, 4)])];
    let f = func(vec![vec![userop, instr(Asm::push), ret()]]);
    assert_eq!(
        facts_of(&f, config(empty_stack(), vec![])),
        vec![BranchFact::Unknown]
    );
}

#[test]
fn a_user_op_declared_a_no_op_keeps_the_state() {
    let userop = vec![op(PcodeOpcode::CallOther, None, vec![c(7, 4)])];
    let f = func(vec![vec![userop, instr(Asm::push), ret()]]);
    let cfg = KnownBitsConfig {
        noop_userops: vec![7],
        ..config(empty_stack(), vec![])
    };
    assert_eq!(facts_of(&f, cfg), vec![BranchFact::NeverTaken]);
    // Another user op still forgets it.
    let cfg = KnownBitsConfig {
        noop_userops: vec![8],
        ..config(empty_stack(), vec![])
    };
    assert_eq!(facts_of(&f, cfg), vec![BranchFact::Unknown]);
}

/// An instruction that loops internally (as x86 `BSR` lifts): count R8 down
/// to zero, optionally moving TOP on every round.
fn counting_loop(moves_top: bool) -> Vec<PcodeOp> {
    instr(|a| {
        use PcodeOpcode::*;
        a.items.push(Item::Label("again"));
        let less = a.calc(1, IntSub, vec![reg(R8, 1), c(1, 1)]);
        a.set(reg(R8, 1), Copy, vec![less]);
        if moves_top {
            a.move_top(1);
        }
        let more = a.calc(1, IntNotEqual, vec![reg(R8, 1), c(0, 1)]);
        a.items.push(Item::CBranch("again", more));
    })
}

#[test]
fn an_internally_looping_instruction_keeps_what_it_does_not_write() {
    let f = func(vec![vec![
        instr(Asm::push),
        counting_loop(false),
        instr(Asm::store_checked),
        instr(Asm::pop),
        ret(),
    ]]);
    assert_eq!(
        facts_of(&f, config(empty_stack(), vec![])),
        vec![
            BranchFact::NeverTaken,
            BranchFact::Unknown,
            BranchFact::NeverTaken
        ]
    );
    let facts = KnownBitsAnalysis::new(config(empty_stack(), vec![])).analyze(&f);
    let folded = fold_proven_local_branches(&f, &facts).expect("folds");
    assert_eq!(local_cbranches(&folded).len(), 1, "the loop stays");
    assert!(!writes_fault(&folded));
}

#[test]
fn an_internally_looping_instruction_forgets_what_it_writes() {
    let f = func(vec![vec![
        instr(Asm::push),
        counting_loop(true),
        instr(Asm::store_checked),
        ret(),
    ]]);
    assert_eq!(
        facts_of(&f, config(empty_stack(), vec![])),
        vec![
            BranchFact::NeverTaken,
            BranchFact::Unknown,
            BranchFact::Unknown
        ]
    );
}

// ------------------------------------------------- transfer-function soundness

/// xorshift64*, deterministic.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A value biased towards small numbers and edge bits.
    fn value(&mut self) -> u64 {
        match self.next() % 4 {
            0 => self.next() % 16,
            1 => !(self.next() % 16),
            _ => self.next(),
        }
    }
}

/// An abstraction of `concrete`: random known bits, sometimes with a value set
/// that contains it.
fn abstraction(rng: &mut Rng, concrete: u64, size: u32) -> AVal {
    let wm = AVal::width(size);
    let concrete = concrete & wm;
    let known = match rng.next() % 4 {
        0 => 0,
        1 => wm,
        _ => rng.next(),
    };
    let mut out = AVal::bits(size, known, concrete);
    if rng.next() % 3 == 0 {
        // Random pair sets that keep the concrete value's pairs.
        let mut pairs: Pairs = 0;
        for k in 0..pair_count(size) {
            let own = 1u8 << ((concrete >> (2 * k)) & 3);
            let set = if rng.next() % 2 == 0 {
                own
            } else {
                own | (rng.next() & 0xf) as u8
            };
            pairs |= Pairs::from(set) << (4 * k);
        }
        out = out.refine(pairs);
    }
    if rng.next() % 3 == 0 {
        let mut values = vec![concrete];
        for _ in 0..(rng.next() % 4) {
            // Other members must agree with the known bits.
            values.push((rng.value() & !out.mask) | out.val);
        }
        out = out.refine(AVal::from_values(size, values.clone(), 32).pairs);
        let mut values: Vec<u64> = values.into_iter().filter(|&v| contains(&out, v)).collect();
        values.sort_unstable();
        values.dedup();
        if values.len() >= 2 {
            out.set = Some(values);
        }
    }
    assert!(
        contains(&out, concrete),
        "abstraction {out:?} misses {concrete:#x}"
    );
    out
}

fn contains(abs: &AVal, concrete: u64) -> bool {
    let concrete = concrete & AVal::width(abs.size);
    concrete & abs.mask == abs.val
        && fits_pairs(abs.size, abs.pairs, concrete)
        && abs.set.as_ref().is_none_or(|s| s.contains(&concrete))
}

#[test]
fn every_transfer_function_contains_the_concrete_result() {
    use PcodeOpcode::*;
    let binary = [
        IntAdd, IntSub, IntMult, IntAnd, IntOr, IntXor, IntLeft, IntRight, IntSRight,
    ];
    let compare = [IntEqual, IntNotEqual, IntLess, IntLessEqual];
    let unary = [IntNegate, Int2Comp, Copy];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut checked = 0usize;
    let mut pair_checked = 0usize;
    for round in 0..40_000 {
        let size = [1u32, 2, 4, 8][(rng.next() % 4) as usize];
        let (a, b) = (rng.value() & mask(size), rng.value() & mask(size));
        let (abs_a, abs_b) = (
            abstraction(&mut rng, a, size),
            abstraction(&mut rng, b, size),
        );
        let pick = round % 4;
        let (opcode, ins, abs, out_size) = if pick == 0 {
            let opcode = binary[(rng.next() % binary.len() as u64) as usize];
            // Keep shift counts mostly in range.
            let (b, abs_b) = if matches!(opcode, IntLeft | IntRight | IntSRight) {
                let b = rng.next() % (u64::from(8 * size) + 4);
                (b, abstraction(&mut rng, b, size))
            } else {
                (b, abs_b)
            };
            (opcode, vec![(a, size), (b, size)], vec![abs_a, abs_b], size)
        } else if pick == 1 {
            let opcode = compare[(rng.next() % compare.len() as u64) as usize];
            (opcode, vec![(a, size), (b, size)], vec![abs_a, abs_b], 1)
        } else if pick == 2 {
            let opcode = unary[(rng.next() % unary.len() as u64) as usize];
            (opcode, vec![(a, size)], vec![abs_a], size)
        } else if size < 8 {
            let wide = [2u32, 4, 8]
                .into_iter()
                .find(|w| *w > size)
                .expect("wider size");
            let opcode = if rng.next() % 2 == 0 {
                IntZExt
            } else {
                IntSExt
            };
            (opcode, vec![(a, size)], vec![abs_a], wide)
        } else {
            let dropped = rng.next() % 8;
            let out = 8 - dropped as u32;
            let out = [1u32, 2, 4].into_iter().find(|s| *s <= out).unwrap_or(1);
            (
                SubPiece,
                vec![(a, size), (dropped, 4)],
                vec![abs_a, AVal::constant(dropped, 4)],
                out,
            )
        };
        let Some(concrete) = eval_pure(opcode, &ins, out_size) else {
            continue;
        };
        let got = eval(opcode, &abs, out_size, 32);
        assert!(
            contains(&got, concrete),
            "{opcode:?} {ins:?} abstract {abs:?} -> {got:?} misses {concrete:#x}"
        );
        // The known-bits path alone must be sound too.
        let bits_only = eval_bits(opcode, &abs, out_size);
        assert!(
            contains(&bits_only, concrete),
            "{opcode:?} {ins:?} abstract {abs:?} -> bits {bits_only:?} misses {concrete:#x}"
        );
        // So must the pair path.
        if let Some(pairs) = eval_pairs(opcode, &abs, out_size) {
            assert!(
                fits_pairs(out_size, pairs, concrete),
                "{opcode:?} {ins:?} abstract {abs:?} -> pairs {pairs:#x} misses {concrete:#x}"
            );
            pair_checked += 1;
        }
        checked += 1;
    }
    assert!(checked > 30_000, "only {checked} cases checked");
    assert!(
        pair_checked > 10_000,
        "only {pair_checked} pair cases checked"
    );
}

#[test]
fn the_soundness_check_catches_a_wrong_transfer() {
    // Negative control: an addition that forgets the carry is caught.
    let mut rng = Rng(7);
    let mut caught = false;
    for _ in 0..10_000 {
        let (a, b) = (rng.value() & 0xffff, rng.value() & 0xffff);
        let abs_a = abstraction(&mut rng, a, 2);
        let abs_b = abstraction(&mut rng, b, 2);
        let wrong = AVal::bits(
            2,
            abs_a.mask & abs_b.mask,
            (abs_a.val ^ abs_b.val) & abs_a.mask & abs_b.mask,
        );
        if !contains(&wrong, a.wrapping_add(b)) {
            caught = true;
            break;
        }
    }
    assert!(caught);
}

/// A user operation reads its control word through the known bits: `or 0x10`
/// and `and ~0x20` fix two bits of an unknown one, and where two paths meet
/// only the bits both agree on are left.
#[test]
fn the_control_word_of_a_value_userop_has_its_known_bits() {
    use PcodeOpcode::*;
    let word = || reg(R8, 4);
    let rounds = |asm: &mut Asm| {
        asm.calc(4, ValueUserOp, vec![c(7, 4), reg(R9, 4), word()]);
    };
    let f = func(vec![vec![
        instr(rounds),
        instr(|asm| {
            let set = asm.calc(4, IntOr, vec![word(), c(0x10, 4)]);
            asm.set(word(), IntAnd, vec![set, c(!0x20, 4)]);
        }),
        instr(rounds),
        instr(|asm| {
            let other = asm.calc(1, IntEqual, vec![reg(R9, 4), c(0, 4)]);
            asm.items.push(Item::CBranch("done", other));
            asm.set(word(), Copy, vec![c(0x11, 4)]);
            asm.items.push(Item::Label("done"));
            rounds(asm);
        }),
        instr(|asm| {
            asm.set(word(), Copy, vec![c(0x20, 4)]);
        }),
        instr(rounds),
        ret(),
    ]]);
    let facts = KnownBitsAnalysis::new(config(vec![], vec![])).analyze(&f);
    let ops = f.blocks[0].ops.iter().enumerate();
    let bits: Vec<_> = ops
        .filter(|(_, op)| op.opcode == ValueUserOp)
        .map(|(at, _)| facts.last_operand_bits(0, at))
        .collect();
    let all = 0xffff_ffff;
    assert_eq!(bits, [(0, 0), (0x30, 0x10), (0x30, 0x10), (all, 0x20)]);
    assert_eq!(
        facts.last_operand_bits(0, 1),
        (0, 0),
        "not a user operation"
    );
}
