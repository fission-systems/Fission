//! The symbolic half of the Lean comparison of P-code execution (FVI-18).
//!
//! The input bytes of a program become variables, and the block runs once
//! from each probe. The run leaves a decision for each branch on an input and
//! an expression for each byte that depends on one. Every probe is then put
//! into them. The expressions must say what a run of that probe does, as far
//! as it takes the same path.
//!
//! The solver is not involved: [`value`] evaluates the few operators that
//! these ops build. `formal/conformance/pcode_paths.py` describes the answer.

use std::collections::HashMap;

use fission_emulator::Emulator;
use fission_emulator::block::GuestInsn;
use fission_emulator::core::SymBranch;
use fission_emulator::interp::InterpExit;
use fission_emulator::observe::ShadowMode;
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_solver::ast::SymNodeId;
use fission_solver::{Solver, Sort, SymExpr};

use crate::formal_pcode::{
    LIMIT, PC, Program, constant, engine, hex, observe, op, place_bytes, refusal,
};

/// A temporary that no program names, to read one byte into.
const SPARE: u64 = 0x4000;

/// The value of each variable.
type Env = HashMap<SymNodeId, u8>;

/// A value and its width in bits.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Bits {
    value: u64,
    width: u32,
}

impl Bits {
    fn new(value: u64, width: u32) -> Self {
        assert!((1..=64).contains(&width), "no word has {width} bits");
        let value = value & (u64::MAX >> (64 - width));
        Self { value, width }
    }

    fn signed(self) -> i64 {
        let unused = 64 - self.width;
        ((self.value << unused) as i64) >> unused
    }
}

fn value(expr: &SymExpr, env: &Env) -> Bits {
    let both = |a: &SymExpr, b: &SymExpr| (value(a, env), value(b, env));
    // A result as wide as the operands, which must agree on it.
    let word = |a: &SymExpr, b: &SymExpr, f: fn(u64, u64) -> u64| {
        let (a, b) = both(a, b);
        assert_eq!(a.width, b.width, "operands of two widths in {expr:?}");
        Bits::new(f(a.value, b.value), a.width)
    };
    // The solver fills the narrower operand with zeros.
    let unsigned = |a: &SymExpr, b: &SymExpr, f: fn(&u64, &u64) -> bool| {
        let (a, b) = both(a, b);
        Bits::new(f(&a.value, &b.value).into(), 1)
    };
    let signed = |a: &SymExpr, b: &SymExpr, f: fn(&i64, &i64) -> bool| {
        let (a, b) = both(a, b);
        assert_eq!(a.width, b.width, "operands of two widths in {expr:?}");
        Bits::new(f(&a.signed(), &b.signed()).into(), 1)
    };
    match expr {
        SymExpr::Const { val, size } => Bits::new(*val, *size),
        SymExpr::Var { id, .. } => Bits::new(env[id].into(), 8),
        SymExpr::Add(a, b) => word(a, b, u64::wrapping_add),
        SymExpr::Sub(a, b) => word(a, b, u64::wrapping_sub),
        SymExpr::And(a, b) => word(a, b, |a, b| a & b),
        SymExpr::Or(a, b) => word(a, b, |a, b| a | b),
        SymExpr::Xor(a, b) => word(a, b, |a, b| a ^ b),
        SymExpr::Eq(a, b) => unsigned(a, b, u64::eq),
        SymExpr::Neq(a, b) => unsigned(a, b, u64::ne),
        SymExpr::Ult(a, b) => unsigned(a, b, u64::lt),
        SymExpr::Ule(a, b) => unsigned(a, b, u64::le),
        SymExpr::Slt(a, b) => signed(a, b, i64::lt),
        SymExpr::Sle(a, b) => signed(a, b, i64::le),
        SymExpr::Extract { expr, lsb, size } => {
            let from = value(expr, env);
            assert!(lsb + size <= from.width, "a slice past its value");
            Bits::new(from.value >> lsb, *size)
        }
        SymExpr::Concat(high, low) => {
            let (high, low) = both(high, low);
            Bits::new(high.value << low.width | low.value, high.width + low.width)
        }
        other => panic!("no compared op builds {other:?}"),
    }
}

/// One byte of the final state.
enum Byte {
    Known(u8),
    Expr(SymExpr),
}

impl Byte {
    fn at(&self, env: &Env) -> u8 {
        let expr = match self {
            Self::Known(byte) => return *byte,
            Self::Expr(expr) => expr,
        };
        let seen = value(expr, env);
        assert_eq!(seen.width, 8, "not a byte: {expr:?}");
        seen.value as u8
    }
}

/// The condition of a branch, one bit, and the side the run took.
struct Decision {
    condition: SymExpr,
    taken: bool,
}

impl Decision {
    fn holds(&self, env: &Env) -> bool {
        let seen = value(&self.condition, env);
        assert_eq!(seen.width, 1, "not a condition: {:?}", self.condition);
        (seen.value == 1) == self.taken
    }
}

/// What a run from one probe says about every input that takes its path.
struct Path {
    steps: u64,
    exit: String,
    variables: Vec<SymNodeId>,
    decisions: Vec<Decision>,
    windows: Vec<Vec<Byte>>,
}

impl Path {
    fn env(&self, probe: &[u8]) -> Env {
        assert_eq!(self.variables.len(), probe.len(), "a value for each input");
        self.variables
            .iter()
            .copied()
            .zip(probe.iter().copied())
            .collect()
    }

    /// The first decision `probe` does not make, or the bytes it ends with.
    fn cell(&self, probe: &[u8]) -> String {
        let env = self.env(probe);
        if let Some(k) = self.decisions.iter().position(|d| !d.holds(&env)) {
            return k.to_string();
        }
        let windows = self.windows.iter().map(|window| {
            let bytes: Vec<u8> = window.iter().map(|byte| byte.at(&env)).collect();
            hex(&bytes)
        });
        format!("={}", windows.collect::<Vec<_>>().join("."))
    }

    fn row(&self, probes: &[Vec<u8>]) -> String {
        let cells: Vec<String> = probes.iter().map(|probe| self.cell(probe)).collect();
        let (steps, exit, made) = (self.steps, &self.exit, self.decisions.len());
        format!("{steps}:{exit}:{made}:{}", cells.join("|"))
    }
}

/// Start a symbolic run from `probe`, with a variable for each input byte.
fn begin(emu: &mut Emulator, program: &Program, probe: &[u8]) -> Vec<SymNodeId> {
    emu.state = program.state.clone();
    emu.solver = Solver::new();
    emu.sym_events.clear();
    (emu.inst_count, emu.max_inst) = (0, Some(LIMIT));
    let mut variables = Vec::new();
    for (&(space, offset), &byte) in program.inputs.iter().zip(probe) {
        place_bytes(&mut emu.state, (space, offset), &[byte]);
        let node = emu.solver.register_var(format!("{space}:{offset}"), 8);
        emu.state.set_shadow_memory(space, offset, node);
        variables.push(node);
    }
    variables
}

/// Run the block to its end, resuming after each stop at a branch.
fn run(emu: &mut Emulator, insns: &[GuestInsn]) -> (u64, String) {
    let (before, mut from) = (emu.pcode_ops, 0);
    while from < insns.len() {
        emu.sym_stop_requested = false;
        let result = emu.interpret_translation_block(&insns[from..]);
        let steps = emu.pcode_ops - before;
        match result {
            Ok(InterpExit::FallThrough(pc)) => from = ((pc - PC) / 4) as usize,
            Ok(InterpExit::Branch(address)) => return (steps, format!("j@{address}")),
            Ok(_) => panic!("the block ended in a way the model does not have"),
            Err(error) => return (steps - 1, refusal(&error)),
        }
        let resumes = from == insns.len() || emu.sym_stop_requested;
        assert!(resumes, "the block stopped by itself");
    }
    (emu.pcode_ops - before, "ok".into())
}

/// The op that reads the byte at `(space, offset)` into [`SPARE`].
fn read(emu: &Emulator, (space, offset): (u64, u64)) -> PcodeOp {
    let ram = emu.state.ram_space();
    let register = |space_id, offset| Varnode {
        space_id,
        offset,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let spare = Some(register(emu.state.unique_space(), SPARE));
    if space == ram {
        op(
            PcodeOpcode::Load,
            spare,
            vec![constant(ram, 8), constant(offset, 8)],
        )
    } else {
        op(
            PcodeOpcode::IntAdd,
            spare,
            vec![register(space, offset), constant(0, 1)],
        )
    }
}

/// The byte as the next instruction would read it. The state may keep a slice
/// of a wider value there, and only an op puts it together.
fn byte(emu: &mut Emulator, at: (u64, u64)) -> Byte {
    if emu.state.get_shadow_memory(at.0, at.1).is_none() {
        let bytes = emu.state.read_space_readonly(at.0, at.1, 1);
        return Byte::Known(bytes.expect("a byte of a window")[0]);
    }
    let ops = vec![read(emu, at)];
    let insn = GuestInsn {
        pc: PC,
        len: 4,
        ops,
    };
    emu.interpret_translation_block(&[insn])
        .expect("a plain read");
    let node = emu
        .state
        .get_shadow_memory(emu.state.unique_space(), SPARE)
        .expect("a symbolic byte has an expression");
    Byte::Expr(emu.solver.nodes()[&node].clone())
}

fn decision(emu: &Emulator, event: &SymBranch) -> Decision {
    let node = event.condition_node.expect("a condition");
    Decision {
        condition: emu.solver.nodes()[&node].clone(),
        taken: event.condition_val_taken,
    }
}

fn trace(emu: &mut Emulator, program: &Program, probe: &[u8]) -> Path {
    let variables = begin(emu, program, probe);
    let (steps, exit) = run(emu, &program.insns);
    let decisions = emu.sym_events.iter().map(|e| decision(emu, e)).collect();
    emu.state.enforce_page_faults = false;
    let mut windows = Vec::new();
    for &(space, offset, len) in &program.windows {
        let places = offset..offset + len as u64;
        windows.push(places.map(|at| byte(emu, (space, at))).collect());
    }
    Path {
        steps,
        exit,
        variables,
        decisions,
        windows,
    }
}

/// One row per probe, or `-` for a program without inputs.
fn rows(emu: &mut Emulator, program: &Program) -> String {
    let rows: Vec<String> = program
        .probes
        .iter()
        .map(|probe| trace(emu, program, probe).row(&program.probes))
        .collect();
    if rows.is_empty() {
        "-".into()
    } else {
        rows.join("/")
    }
}

/// The rows of every way to run the block, which must be the same: threaded or
/// not, and at once or with a stop after each branch, as the explorer runs it.
pub(crate) fn answer(emu: &mut Emulator, program: &Program) -> String {
    emu.set_shadow_mode(ShadowMode::Symbolic);
    let mut seen = Vec::new();
    for (threaded, stopping) in [(true, false), (false, false), (true, true), (false, true)] {
        (emu.thread_blocks, emu.concolic_stop_on_branch) = (threaded, stopping);
        seen.push(rows(emu, program));
    }
    emu.concolic_stop_on_branch = false;
    emu.set_shadow_mode(ShadowMode::Off);
    seen.dedup();
    assert_eq!(seen.len(), 1, "the ways to run a block disagree");
    seen.remove(0)
}

/// Answers worked out by hand, so the adapter is checked without the runner.
#[test]
fn paths_report_decisions_and_the_bytes_of_every_probe() {
    let emu = &mut engine();
    for (line, expected) in [
        // if (r0 < 5) goto end; r3 += 1; end: r4 = r0 + 1. The path of 4 also
        // says where 0 ends. The one of 5 leaves both at the first decision.
        (
            "0 le - r:0:0400000000 ult:1:r2:r0:i5;cond:1:r2:+2;add:1:r3:r3:i1|add:1:r4:r0:i1 \
             r0,r1 0400,0007,0500",
            "0 3 2 ok 0400010005 \
             3:ok:1:=0400010005|=0007010001|0/\
             3:ok:1:=0400010005|=0007010001|0/\
             4:ok:1:0|0|=0500000106",
        ),
        // A countdown decides once per round.
        (
            "1 be - r:0:03 add:1:r0:r0:i255;cond:1:r0:-1 r0 03,01",
            "1 6 1 ok 00 6:ok:3:=00|0/2:ok:1:0|=00",
        ),
        // One side is refused at its second byte and keeps what it did. The
        // other never gets there.
        (
            "2 le 1=rw r:0:0000,m:8191:00 \
             add:1:r1:r0:i1;cond:1:r0:+2;store:2:8191:r0 r0 00,02",
            "2 2 0 w@8192 0001,00 2:w@8192:1:=0001.00|0/2:ok:1:0|=0203.00",
        ),
        // A known condition is no decision. The input goes to memory and back.
        (
            "3 le 1=rw r:0:07ff,m:4096:0000 \
             cond:1:i0:+2;store:1:4096:r0;load:2:r0:4096 r0 07,09",
            "3 3 1 ok 0700,0700 3:ok:0:=0700.0700|=0900.0900/3:ok:0:=0700.0700|=0900.0900",
        ),
    ] {
        assert_eq!(observe(emu, line), expected, "{line}");
    }
}

#[test]
fn values_have_the_width_of_their_expression() {
    let x = || SymExpr::Var {
        id: 1,
        name: "x".into(),
        sort: Sort::BitVector(8),
    };
    let byte = |value| SymExpr::new_const(value, 8);
    let boxed = Box::new;
    let env = Env::from([(1, 0x80)]);
    let slice = SymExpr::Extract {
        expr: boxed(SymExpr::Concat(boxed(byte(0x12)), boxed(x()))),
        lsb: 4,
        size: 8,
    };
    for (expr, expected, width) in [
        (SymExpr::Add(boxed(x()), boxed(byte(0x81))), 1, 8),
        (SymExpr::Sub(boxed(byte(0)), boxed(x())), 0x80, 8),
        (SymExpr::Slt(boxed(x()), boxed(byte(0))), 1, 1),
        (SymExpr::Ult(boxed(x()), boxed(byte(0))), 0, 1),
        (SymExpr::Sle(boxed(byte(0)), boxed(x())), 0, 1),
        (slice, 0x28, 8),
    ] {
        let expected = Bits {
            value: expected,
            width,
        };
        assert_eq!(value(&expr, &env), expected, "{expr:?}");
    }
}
