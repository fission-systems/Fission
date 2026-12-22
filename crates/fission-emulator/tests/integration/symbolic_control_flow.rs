//! Symbolic branches leave the machine in the state the instruction defines,
//! and every one of them is recorded with its whole condition.
//!
//! The explorer forks on [`SymBranch`] events and continues from the state the
//! run stopped in. A branch that is not recorded is a path nobody explores; a
//! stop that skips the rest of an instruction is a state no input reaches; a
//! condition that reads one byte of the varnode, or an operand the shadow
//! dropped, describes another path than the one that ran.
//!
//! The blocks are written in p-code, so each test names the shape it is about
//! instead of the instruction that happens to lift to it. The programs in
//! `fission-sym`'s `exhaustive_inputs` run the same shapes from x86 code.
//!
//! [`SymBranch`]: fission_emulator::core::SymBranch

use std::sync::OnceLock;

use fission_emulator::block::GuestInsn;
use fission_emulator::interp::InterpExit;
use fission_emulator::observe::ShadowMode;
use fission_emulator::{BareMetalEnv, Emulator, MachineState};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode as O, Varnode};
use fission_solver::{SatResult, SymExpr};

const PC: u64 = 0x10_0000;
/// Where the branches out of the block go.
const AWAY: u64 = PC + 0x100;

struct Machine {
    emu: Emulator,
}

impl Machine {
    fn new(stop_on_branch: bool) -> Self {
        let mut emu = Emulator::from_image(
            MachineState::new(),
            "x86:LE:64:default",
            "ELF",
            Box::new(BareMetalEnv::new()),
        )
        .expect("machine");
        emu.set_shadow_mode(ShadowMode::Symbolic);
        emu.concolic_stop_on_branch = stop_on_branch;
        Self { emu }
    }

    /// Put `value` in register byte `at` and make it the variable `name`.
    fn symbolic(&mut self, name: &str, at: u64, value: u8) -> SymExpr {
        let node = self.emu.solver.register_var(name.to_string(), 8);
        let space = self.emu.state.register_space();
        self.emu.state.write_space(space, at, &[value]).unwrap();
        self.emu.state.set_shadow_memory(space, at, node);
        self.emu.solver.nodes()[&node].clone()
    }

    fn run(&mut self, insns: Vec<Vec<PcodeOp>>) -> InterpExit {
        let insns: Vec<GuestInsn> = insns
            .into_iter()
            .zip(0u64..)
            .map(|(ops, i)| GuestInsn {
                pc: PC + 4 * i,
                len: 4,
                ops,
            })
            .collect();
        self.emu.interpret_translation_block(&insns).expect("run")
    }

    fn byte(&self, at: u64) -> u8 {
        let space = self.emu.state.register_space();
        self.emu.state.read_space_readonly(space, at, 1).unwrap()[0]
    }

    fn condition(&self, event: usize) -> SymExpr {
        let node = self.emu.sym_events[event].condition_node.expect("node");
        self.emu.solver.nodes()[&node].clone()
    }

    /// Whether `claim` holds when the byte `var` is `value`.
    fn holds(&mut self, claim: &SymExpr, var: &SymExpr, value: u8) -> bool {
        let is = SymExpr::new_eq(var.clone(), SymExpr::new_const(u64::from(value), 8));
        match self
            .emu
            .solver
            .check_sat_with_oracle(None, &[is, claim.clone()])
        {
            Ok(SatResult::Sat) => true,
            Ok(SatResult::Unsat) => false,
            other => panic!("the solver did not decide {claim:?}: {other:?}"),
        }
    }
}

/// The register and RAM space ids of the machine above.
fn spaces() -> (u64, u64) {
    static SPACES: OnceLock<(u64, u64)> = OnceLock::new();
    *SPACES.get_or_init(|| {
        let state = Machine::new(false).emu.state;
        (state.register_space(), state.ram_space())
    })
}

fn register(at: u64, size: u32) -> Varnode {
    Varnode {
        space_id: spaces().0,
        offset: at,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn address(at: u64) -> Varnode {
    Varnode {
        space_id: spaces().1,
        offset: at,
        size: 8,
        is_constant: false,
        constant_val: 0,
    }
}

fn number(value: i64, size: u32) -> Varnode {
    Varnode::constant(value, size)
}

fn op(opcode: O, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address: PC,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn set(at: u64, value: i64) -> PcodeOp {
    op(O::Copy, Some(register(at, 1)), vec![number(value, 1)])
}

fn branch_if(at: u64, to: Varnode) -> PcodeOp {
    op(O::CBranch, None, vec![to, register(at, 1)])
}

fn left_at(exit: &InterpExit) -> u64 {
    match exit {
        InterpExit::FallThrough(at) | InterpExit::Branch(at) => *at,
        _ => panic!("the block ended without an address"),
    }
}

/// `cmov`: `if (c) goto inst_next; r8 = 7`. Stopping at the branch must not
/// lose the move, and must not run the next instruction either. That one
/// overwrites the move, which a block run to its end could have skipped.
#[test]
fn the_rest_of_the_instruction_runs_before_the_stop() {
    for (condition, moved) in [(0, 7), (1, 0)] {
        let mut m = Machine::new(true);
        m.symbolic("c", 0, condition);
        let exit = m.run(vec![
            vec![branch_if(0, address(PC + 4)), set(8, 7)],
            vec![set(8, 9)],
        ]);
        assert!(m.emu.sym_stop_requested);
        assert_eq!(left_at(&exit), PC + 4, "c = {condition}");
        assert_eq!(m.byte(8), moved, "c = {condition}");
        assert_eq!(m.emu.sym_events.len(), 1);
    }
}

/// A branch to another op of the same instruction decides a path like any
/// other: `bsf`, `cmov` and `rep` lift to them.
#[test]
fn a_branch_inside_an_instruction_is_recorded() {
    for (condition, skipped) in [(0, 7), (1, 0)] {
        let mut m = Machine::new(true);
        let c = m.symbolic("c", 0, condition);
        let exit = m.run(vec![
            vec![branch_if(0, number(2, 4)), set(8, 7), set(9, 9)],
            vec![set(10, 10)],
        ]);
        assert_eq!(left_at(&exit), PC + 4);
        assert_eq!((m.byte(8), m.byte(9), m.byte(10)), (skipped, 9, 0));
        assert_eq!(m.emu.sym_events.len(), 1, "c = {condition}");
        let event = &m.emu.sym_events[0];
        assert_eq!((event.pc, event.condition_val_taken), (PC, condition != 0));
        // The other way stays in the instruction, so it has no address.
        assert_eq!(event.alt_addr, None);
        assert_eq!(event.alt_rel_idx, Some(if condition == 0 { 2 } else { 1 }));
        let taken = m.condition(0);
        for value in [0, 1, 255] {
            assert_eq!(m.holds(&taken, &c, value), value != 0);
        }
    }
}

/// `goto inst_next` reaches the lifter's output as a distance past the
/// instruction's last op. The other side then has an address.
#[test]
fn a_distance_past_the_instruction_names_the_next_one() {
    for following in [vec![], vec![vec![set(9, 9)]]] {
        let mut m = Machine::new(true);
        m.symbolic("c", 0, 0);
        let first = vec![branch_if(0, number(2, 4)), set(8, 7)];
        let exit = m.run([vec![first], following].concat());
        assert_eq!(left_at(&exit), PC + 4);
        assert_eq!(m.emu.sym_events[0].alt_addr, Some(PC + 4));
        assert_eq!(m.emu.sym_events[0].alt_rel_idx, None);
    }
}

/// `do { n -= 1 } while (n)`: one event per time round, all of them before
/// the stop, which waits for the end of the instruction.
#[test]
fn every_turn_of_a_loop_inside_an_instruction_is_recorded() {
    let mut m = Machine::new(true);
    let n = m.symbolic("n", 0, 3);
    let exit = m.run(vec![
        vec![
            op(
                O::IntSub,
                Some(register(0, 1)),
                vec![register(0, 1), number(1, 1)],
            ),
            branch_if(0, number(-1, 4)),
            set(8, 7),
        ],
        vec![set(9, 9)],
    ]);
    assert_eq!(left_at(&exit), PC + 4);
    assert_eq!((m.byte(8), m.byte(9)), (7, 0));
    let sides: Vec<bool> = (m.emu.sym_events.iter())
        .map(|event| event.condition_val_taken)
        .collect();
    assert_eq!(sides, [true, true, false]);
    let last = m.condition(2);
    for value in 0..=255 {
        assert_eq!(m.holds(&last, &n, value), value != 3, "n = {value}");
    }
}

/// A condition is true when any of its bytes is nonzero, so any symbolic
/// byte makes it symbolic, and the concrete ones still count.
#[test]
fn a_condition_is_read_from_all_of_its_bytes() {
    for symbolic_byte in [0, 1] {
        for other in [0, 5] {
            let mut m = Machine::new(false);
            let space = m.emu.state.register_space();
            (m.emu.state.write_space(space, 0, &[other, other])).unwrap();
            let c = m.symbolic("c", symbolic_byte, 1);
            m.run(vec![vec![op(
                O::CBranch,
                None,
                vec![address(AWAY), register(0, 2)],
            )]]);
            assert_eq!(m.emu.sym_events.len(), 1, "byte {symbolic_byte}");
            let taken = m.condition(0);
            assert_eq!(taken.get_bit_width(), 1, "a condition is one bit");
            for value in [0, 1, 128] {
                let expected = value != 0 || other != 0;
                assert_eq!(m.holds(&taken, &c, value), expected);
            }
        }
    }
}

/// A 0-or-1 byte computed by boolean ops is an 8-bit expression. As a branch
/// condition it still has to be one the solver can take as a constraint.
#[test]
fn a_boolean_byte_becomes_a_one_bit_condition() {
    let mut m = Machine::new(false);
    let a = m.symbolic("a", 0, 1);
    let compare = |opcode, to| {
        let inputs = vec![register(0, 1), number(5, 1)];
        op(opcode, Some(register(to, 1)), inputs)
    };
    let either = vec![register(8, 1), register(9, 1)];
    m.run(vec![vec![
        compare(O::IntLess, 8),
        compare(O::IntEqual, 9),
        op(O::BoolOr, Some(register(10, 1)), either),
        branch_if(10, address(AWAY)),
    ]]);
    let taken = m.condition(0);
    assert_eq!(taken.get_bit_width(), 1);
    for value in 0..=255 {
        assert_eq!(m.holds(&taken, &a, value), value <= 5, "a = {value}");
    }
}

/// Carry, signed carry, signed borrow and `PTRADD` against the concrete
/// evaluator's answer for every value of the symbolic operand.
#[test]
fn carries_borrows_and_ptradd_have_expressions() {
    // A machine of its own for the answers: the other one's shadow is tested.
    let mut concrete = Machine::new(false);
    let space = spaces().0;
    for opcode in [O::IntCarry, O::IntSCarry, O::IntSBorrow, O::PtrAdd] {
        for other in [0u8, 1, 0x7F, 0x80, 0xFF] {
            for symbolic_first in [true, false] {
                let mut m = Machine::new(false);
                let a = m.symbolic("a", 0, 0);
                let mut inputs = vec![register(0, 1), number(i64::from(other), 1)];
                if !symbolic_first {
                    inputs.reverse();
                }
                if opcode == O::PtrAdd {
                    inputs.push(number(3, 1));
                }
                let compute = vec![vec![op(opcode, Some(register(8, 1)), inputs)]];
                m.run(compute.clone());
                let node = m.emu.state.get_shadow_memory(space, 8);
                let node = node.unwrap_or_else(|| panic!("{opcode:?} has no expression"));
                let result = m.emu.solver.nodes()[&node].clone();
                for value in 0..=255 {
                    (concrete.emu.state.write_space(space, 0, &[value])).unwrap();
                    concrete.run(compute.clone());
                    let answer = u64::from(concrete.byte(8));
                    let width = result.get_bit_width();
                    let differs =
                        SymExpr::new_neq(result.clone(), SymExpr::new_const(answer, width));
                    assert!(
                        !m.holds(&differs, &a, value),
                        "{opcode:?} {value} {other}, symbolic first: {symbolic_first}"
                    );
                }
            }
        }
    }
}

/// An op with no symbolic model leaves a constant where a dependency was. The
/// report has to say so.
#[test]
fn an_op_without_a_model_is_counted() {
    let mut m = Machine::new(false);
    m.symbolic("a", 0, 1);
    m.run(vec![vec![op(
        O::SegmentOp,
        Some(register(8, 1)),
        vec![register(0, 1), number(1, 1)],
    )]]);
    let dropped = &m.emu.metrics.shadow_dependencies_dropped;
    assert_eq!(dropped.get("SegmentOp"), Some(&1), "{dropped:?}");
    // Concrete inputs lose nothing.
    let mut m = Machine::new(false);
    m.run(vec![vec![op(
        O::SegmentOp,
        Some(register(8, 1)),
        vec![register(0, 1), number(1, 1)],
    )]]);
    assert!(m.emu.metrics.shadow_dependencies_dropped.is_empty());
}
