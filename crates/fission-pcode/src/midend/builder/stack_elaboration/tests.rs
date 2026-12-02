//! Tests for the typed stack fragment.
//!
//! Three oracles, none of which shares code with the elaborator:
//!
//! * an interpreter over the instruction tree written here, with
//!   WebAssembly's semantics stated directly (label stack, unwinding,
//!   wrapping arithmetic, traps);
//! * V8, running the same programs encoded as WebAssembly binaries
//!   (`wasm.rs`, needs `node`);
//! * the existing `JVM.slaspec`, lifting the same programs compiled to JVM
//!   bytecode, where the two languages agree (`jvm.rs`).
//!
//! Elaborated p-code is run by a small executor over the shared test
//! machine, with real memory for `LOAD` and `STORE` (the shared executor
//! scrambles memory instead, which a stack in memory cannot survive).

use super::*;
use crate::midend::builder::ssa_test_support::{mix, ref_eval};
use std::collections::HashMap;

mod jvm;
mod measure;
mod validation;
mod wasm;

// ------------------------------------------------------------ the reference

/// What running a function does.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Outcome {
    Returned(Vec<u64>),
    Trapped,
}

enum Flow {
    Next,
    Branch(u32),
    Return,
    Trap,
    OutOfFuel,
}

struct Interpreter<'a> {
    function: &'a StackFunction,
    locals: Vec<u64>,
    stack: Vec<u64>,
    fuel: u64,
}

fn signed(t: ValType, value: u64) -> i64 {
    match t {
        ValType::I32 => i64::from(value as u32 as i32),
        ValType::I64 => value as i64,
    }
}

/// WebAssembly's arithmetic, stated directly. `None` is a trap.
pub(super) fn apply(t: ValType, op: BinOp, a: u64, b: u64) -> Option<u64> {
    let (sa, sb) = (signed(t, a), signed(t, b));
    let bits = u64::from(t.bits());
    let min = match t {
        ValType::I32 => i64::from(i32::MIN),
        ValType::I64 => i64::MIN,
    };
    let value = match op {
        BinOp::Add => a.wrapping_add(b),
        BinOp::Sub => a.wrapping_sub(b),
        BinOp::Mul => a.wrapping_mul(b),
        BinOp::DivU => a.checked_div(b)?,
        BinOp::RemU => a.checked_rem(b)?,
        BinOp::DivS => {
            if sb == 0 || (sa == min && sb == -1) {
                return None;
            }
            (sa / sb) as u64
        }
        BinOp::RemS => {
            if sb == 0 {
                return None;
            }
            if sb == -1 { 0 } else { (sa % sb) as u64 }
        }
        BinOp::And => a & b,
        BinOp::Or => a | b,
        BinOp::Xor => a ^ b,
        BinOp::Shl => a << (b % bits),
        BinOp::ShrU => a >> (b % bits),
        BinOp::ShrS => (sa >> (b % bits)) as u64,
    };
    Some(t.wrap(value))
}

pub(super) fn relate(t: ValType, op: RelOp, a: u64, b: u64) -> bool {
    let (sa, sb) = (signed(t, a), signed(t, b));
    match op {
        RelOp::Eq => a == b,
        RelOp::Ne => a != b,
        RelOp::LtS => sa < sb,
        RelOp::LtU => a < b,
        RelOp::GtS => sa > sb,
        RelOp::GtU => a > b,
        RelOp::LeS => sa <= sb,
        RelOp::LeU => a <= b,
        RelOp::GeS => sa >= sb,
        RelOp::GeU => a >= b,
    }
}

impl Interpreter<'_> {
    fn pop(&mut self) -> u64 {
        self.stack.pop().expect("the program was validated")
    }

    /// Leave the top `arity` values at `height`.
    fn unwind(&mut self, height: usize, arity: usize) {
        let top = self.stack.split_off(self.stack.len() - arity);
        self.stack.truncate(height);
        self.stack.extend(top);
    }

    fn body(&mut self, body: &[Instr]) -> Flow {
        for instr in body {
            if self.fuel == 0 {
                return Flow::OutOfFuel;
            }
            self.fuel -= 1;
            match self.step(instr) {
                Flow::Next => {}
                other => return other,
            }
        }
        Flow::Next
    }

    /// Run a structured body as label 0; `loop_arity` is `Some` for a loop.
    fn labelled(&mut self, block: &BlockType, body: &[Instr], is_loop: bool) -> Flow {
        let height = self.stack.len() - block.params.len();
        loop {
            match self.body(body) {
                Flow::Next => return Flow::Next,
                Flow::Branch(0) if is_loop => {
                    self.unwind(height, block.params.len());
                }
                Flow::Branch(0) => {
                    self.unwind(height, block.results.len());
                    return Flow::Next;
                }
                Flow::Branch(n) => return Flow::Branch(n - 1),
                other => return other,
            }
        }
    }

    fn step(&mut self, instr: &Instr) -> Flow {
        match instr {
            Instr::Const(t, value) => self.stack.push(t.wrap(*value)),
            Instr::LocalGet(i) => self.stack.push(self.locals[*i as usize]),
            Instr::LocalSet(i) => {
                let value = self.pop();
                self.locals[*i as usize] = value;
            }
            Instr::LocalTee(i) => {
                self.locals[*i as usize] = *self.stack.last().expect("validated");
            }
            Instr::Drop => {
                self.pop();
            }
            Instr::Select => {
                let condition = self.pop();
                let second = self.pop();
                let first = self.pop();
                self.stack.push(if condition != 0 { first } else { second });
            }
            Instr::Eqz(_) => {
                let value = self.pop();
                self.stack.push(u64::from(value == 0));
            }
            Instr::Binary(t, op) => {
                let b = self.pop();
                let a = self.pop();
                match apply(*t, *op, a, b) {
                    Some(value) => self.stack.push(value),
                    None => return Flow::Trap,
                }
            }
            Instr::Compare(t, op) => {
                let b = self.pop();
                let a = self.pop();
                self.stack.push(u64::from(relate(*t, *op, a, b)));
            }
            Instr::Convert(conversion) => {
                let value = self.pop();
                self.stack.push(match conversion {
                    Conversion::WrapI64 => value & 0xffff_ffff,
                    Conversion::ExtendI32S => signed(ValType::I32, value) as u64,
                    Conversion::ExtendI32U => value,
                });
            }
            Instr::Block(block, body) => return self.labelled(block, body, false),
            Instr::Loop(block, body) => return self.labelled(block, body, true),
            Instr::If(block, then_body, else_body) => {
                let condition = self.pop();
                let arm = if condition != 0 { then_body } else { else_body };
                return self.labelled(block, arm, false);
            }
            Instr::Br(depth) => return Flow::Branch(*depth),
            Instr::BrIf(depth) => {
                if self.pop() != 0 {
                    return Flow::Branch(*depth);
                }
            }
            Instr::Return => return Flow::Return,
            Instr::Unreachable => return Flow::Trap,
        }
        Flow::Next
    }
}

/// Run `function` on `args`; `None` when it does not finish within `fuel`
/// instructions.
pub(super) fn interpret(function: &StackFunction, args: &[u64], fuel: u64) -> Option<Outcome> {
    let mut interpreter = Interpreter {
        function,
        locals: args
            .iter()
            .zip(&function.params)
            .map(|(&a, t)| t.wrap(a))
            .chain(function.locals.iter().map(|_| 0))
            .collect(),
        stack: Vec::new(),
        fuel,
    };
    match interpreter.body(&function.body) {
        Flow::Next | Flow::Return | Flow::Branch(0) => {
            let results = interpreter.function.results.len();
            let at = interpreter.stack.len() - results;
            Some(Outcome::Returned(interpreter.stack[at..].to_vec()))
        }
        Flow::Trap => Some(Outcome::Trapped),
        Flow::OutOfFuel => None,
        Flow::Branch(_) => unreachable!("validated labels"),
    }
}

// ------------------------------------------------------------- the executor

/// Byte storage for every space, filled lazily with arbitrary bytes: a read
/// of a cell nothing wrote returns junk, not zero.
pub(super) struct Machine {
    bytes: HashMap<(u64, u64), u8>,
    entropy: u64,
    big: bool,
}

impl Machine {
    pub(super) fn new(run: u64, big: bool) -> Self {
        Self {
            bytes: HashMap::new(),
            entropy: mix(run ^ 0x5eed_5eed),
            big,
        }
    }

    fn byte(&mut self, space: u64, offset: u64) -> &mut u8 {
        let entropy = self.entropy;
        self.bytes
            .entry((space, offset))
            .or_insert_with(|| mix(entropy ^ mix(space.wrapping_mul(31) ^ offset)) as u8)
    }

    pub(super) fn read(&mut self, v: &Varnode) -> u64 {
        if v.is_constant {
            let raw = v.constant_val as u64;
            return if v.size >= 8 {
                raw
            } else {
                raw & ((1u64 << (8 * v.size)) - 1)
            };
        }
        (0..v.size).fold(0u64, |acc, i| {
            let position = if self.big { v.size - 1 - i } else { i };
            let byte = *self.byte(v.space_id, v.offset.wrapping_add(u64::from(position)));
            acc | (u64::from(byte) << (8 * i))
        })
    }

    pub(super) fn write(&mut self, v: &Varnode, value: u64) {
        for i in 0..v.size {
            let position = if self.big { v.size - 1 - i } else { i };
            *self.byte(v.space_id, v.offset.wrapping_add(u64::from(position))) =
                (value >> (8 * i)) as u8;
        }
    }
}

/// How a p-code run ended without an outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Stuck {
    /// An operation the reference cannot evaluate (division by zero in
    /// p-code without a guard, an unsupported opcode).
    Fault(String),
    OutOfFuel,
}

/// Where a p-code function keeps its inputs and outputs.
pub(super) struct Interface {
    /// Varnodes holding the arguments on entry.
    pub(super) args: Vec<Varnode>,
    /// Varnodes holding the results at `RETURN`.
    pub(super) results: Vec<Varnode>,
    /// Register initialised to a fixed stack address, if any.
    pub(super) stack_pointer: Option<Varnode>,
    pub(super) trap_userop: Option<i64>,
}

pub(super) const STACK_TOP: u64 = 0x7fff_0000;

/// Execute `f` with real memory: `LOAD` and `STORE` read and write the
/// machine's bytes at the computed address.
pub(super) fn execute_with_memory(
    f: &PcodeFunction,
    interface: &Interface,
    args: &[u64],
    big: bool,
    run: u64,
    max_steps: usize,
) -> Result<Outcome, Stuck> {
    let mut m = Machine::new(run, big);
    if let Some(sp) = &interface.stack_pointer {
        m.write(sp, STACK_TOP);
    }
    for (place, &value) in interface.args.iter().zip(args) {
        m.write(place, value);
    }
    // A branch may name an instruction inside a block (a jump to the next
    // instruction is not a block boundary): resume at its first operation.
    let resolve = |target: &Varnode| -> (usize, usize) {
        if let Some(b) = f
            .blocks
            .iter()
            .position(|b| b.start_address == target.offset)
        {
            return (b, 0);
        }
        f.blocks
            .iter()
            .enumerate()
            .find_map(|(b, block)| {
                block
                    .ops
                    .iter()
                    .position(|o| o.address == target.offset)
                    .map(|k| (b, k))
            })
            .expect("a branch names an instruction of the function")
    };
    let mut block = 0usize;
    let mut start = 0usize;
    let mut steps = 0usize;
    let cell = |space: u64, address: u64, size: u32| Varnode {
        space_id: space,
        offset: address,
        size,
        is_constant: false,
        constant_val: 0,
    };
    loop {
        let ops = &f.blocks[block].ops;
        let mut next = (block + 1 < f.blocks.len()).then_some((block + 1, 0));
        let mut k = start;
        while k < ops.len() {
            steps += 1;
            if steps > max_steps {
                return Err(Stuck::OutOfFuel);
            }
            let o = &ops[k];
            let mut jump = None;
            match o.opcode {
                PcodeOpcode::Return => {
                    let results = interface.results.iter().map(|r| m.read(r)).collect();
                    return Ok(Outcome::Returned(results));
                }
                PcodeOpcode::CallOther
                    if interface.trap_userop == Some(o.inputs[0].constant_val) =>
                {
                    return Ok(Outcome::Trapped);
                }
                PcodeOpcode::Branch | PcodeOpcode::CBranch => {
                    let taken = o.opcode == PcodeOpcode::Branch || m.read(&o.inputs[1]) != 0;
                    if o.inputs[0].is_constant {
                        if taken {
                            jump = Some((k as i64 + o.inputs[0].constant_val) as usize);
                        }
                    } else if taken {
                        next = Some(resolve(&o.inputs[0]));
                        break;
                    }
                    // Not taken: a conditional branch to the next
                    // instruction need not end its block, so carry on.
                }
                PcodeOpcode::Load => {
                    let address = m.read(&o.inputs[1]);
                    let out = o.output.as_ref().expect("a load has an output");
                    let space = o.inputs[0].constant_val as u64;
                    let value = m.read(&cell(space, address, out.size));
                    m.write(out, value);
                }
                PcodeOpcode::Store => {
                    let address = m.read(&o.inputs[1]);
                    let value = m.read(&o.inputs[2]);
                    let space = o.inputs[0].constant_val as u64;
                    m.write(&cell(space, address, o.inputs[2].size), value);
                }
                opcode => {
                    let ins: Vec<(u64, u32)> =
                        o.inputs.iter().map(|i| (m.read(i), i.size)).collect();
                    let Some(out) = o.output.as_ref() else {
                        return Err(Stuck::Fault(format!("{opcode:?} without an output")));
                    };
                    match ref_eval(opcode, &ins, out.size) {
                        Some(v) => m.write(out, v),
                        None => return Err(Stuck::Fault(format!("{opcode:?} on {ins:?}"))),
                    }
                }
            }
            k = jump.unwrap_or(k + 1);
        }
        match next {
            Some((b, k)) => (block, start) = (b, k),
            None => return Err(Stuck::Fault("fell off the end".to_string())),
        }
    }
}

pub(super) fn interface_of(elaboration: &Elaboration, params: usize) -> Interface {
    Interface {
        args: elaboration.layout.locals[..params].to_vec(),
        results: elaboration.layout.results.clone(),
        stack_pointer: elaboration.layout.stack_pointer.clone(),
        trap_userop: Some(TRAP_USEROP),
    }
}

// ------------------------------------------------------------ the generator

pub(super) struct Rng(pub(super) u64);

impl Rng {
    pub(super) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub(super) fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub(super) fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// Which programs to generate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Dialect {
    /// Everything the fragment has.
    Full,
    /// What compiles to JVM bytecode one-for-one and means the same there:
    /// no unsigned division, remainder, comparison or extension, constants
    /// a `sipush` can hold, no `unreachable`, at most one result.
    Jvm,
}

const MAX_LOOP_NESTING: usize = 3;

struct GenLabel {
    types: Vec<ValType>,
    is_loop: bool,
}

pub(super) struct Generator {
    rng: Rng,
    dialect: Dialect,
    locals: Vec<ValType>,
    /// Index of the counter local for each loop nesting level.
    counters: Vec<u32>,
    results: Vec<ValType>,
    labels: Vec<GenLabel>,
    loop_nesting: usize,
    budget: i64,
}

const TYPES: [ValType; 2] = [ValType::I32, ValType::I64];

impl Generator {
    fn pick_type(&mut self) -> ValType {
        TYPES[self.rng.below(2) as usize]
    }

    fn types(&mut self, max: u64) -> Vec<ValType> {
        (0..self.rng.below(max + 1))
            .map(|_| self.pick_type())
            .collect()
    }

    fn constant(&mut self, t: ValType) -> u64 {
        if self.dialect == Dialect::Jvm {
            let small = [0i64, 1, -1, 2, 5, 31, 32, 63, 64, -32768, 32767];
            let v = if self.rng.chance(50) {
                small[self.rng.below(small.len() as u64) as usize]
            } else {
                self.rng.below(65536) as i64 - 32768
            };
            return t.wrap(v as u64);
        }
        let v = match self.rng.below(8) {
            0 => 0,
            1 => 1,
            2 => u64::MAX,
            3 => 1 << (t.bits() - 1),
            4 => (1 << (t.bits() - 1)) - 1,
            5 => self.rng.below(70),
            _ => self.rng.next(),
        };
        t.wrap(v)
    }

    fn locals_of(&self, t: ValType) -> Vec<u32> {
        let counters = &self.counters;
        self.locals
            .iter()
            .enumerate()
            .filter(|(i, l)| **l == t && !counters.contains(&(*i as u32)))
            .map(|(i, _)| i as u32)
            .collect()
    }

    fn binop(&mut self) -> BinOp {
        use BinOp::*;
        let all = [
            Add, Sub, Mul, DivS, DivU, RemS, RemU, And, Or, Xor, Shl, ShrS, ShrU,
        ];
        loop {
            let op = all[self.rng.below(all.len() as u64) as usize];
            if self.dialect == Dialect::Jvm && matches!(op, DivU | RemU) {
                continue;
            }
            return op;
        }
    }

    fn relop(&mut self) -> RelOp {
        use RelOp::*;
        let all = [Eq, Ne, LtS, LtU, GtS, GtU, LeS, LeU, GeS, GeU];
        loop {
            let op = all[self.rng.below(all.len() as u64) as usize];
            if self.dialect == Dialect::Jvm && matches!(op, LtU | GtU | LeU | GeU) {
                continue;
            }
            return op;
        }
    }

    /// Instructions that push one value of type `t`.
    fn value(&mut self, t: ValType, depth: usize) -> Vec<Instr> {
        self.budget -= 1;
        let leaf = self.budget <= 0 || depth > 5;
        let choice = if leaf {
            self.rng.below(2)
        } else {
            self.rng.below(16)
        };
        let mut out = Vec::new();
        match choice {
            0 => out.push(Instr::Const(t, self.constant(t))),
            1 => match self.locals_of(t).as_slice() {
                [] => out.push(Instr::Const(t, self.constant(t))),
                locals => {
                    let i = locals[self.rng.below(locals.len() as u64) as usize];
                    out.push(Instr::LocalGet(i));
                }
            },
            2..=4 => {
                out.extend(self.value(t, depth + 1));
                out.extend(self.value(t, depth + 1));
                out.push(Instr::Binary(t, self.binop()));
            }
            5 if t == ValType::I32 => {
                let u = self.pick_type();
                out.extend(self.value(u, depth + 1));
                out.extend(self.value(u, depth + 1));
                out.push(Instr::Compare(u, self.relop()));
            }
            6 if t == ValType::I32 => {
                let u = self.pick_type();
                out.extend(self.value(u, depth + 1));
                out.push(Instr::Eqz(u));
            }
            7 => {
                let conversion = match t {
                    ValType::I32 => Conversion::WrapI64,
                    ValType::I64 if self.dialect == Dialect::Jvm || self.rng.chance(50) => {
                        Conversion::ExtendI32S
                    }
                    ValType::I64 => Conversion::ExtendI32U,
                };
                out.extend(self.value(conversion.from_to().0, depth + 1));
                out.push(Instr::Convert(conversion));
            }
            8 => {
                out.extend(self.value(t, depth + 1));
                out.extend(self.value(t, depth + 1));
                out.extend(self.value(ValType::I32, depth + 1));
                out.push(Instr::Select);
            }
            9 => {
                // A block, possibly with parameters.
                let params = self.types(2);
                for &p in &params {
                    out.extend(self.value(p, depth + 1));
                }
                let block = BlockType {
                    params: params.clone(),
                    results: vec![t],
                };
                let body = self.labelled(&block, false, depth);
                out.push(Instr::Block(block, body));
            }
            10 => {
                // A block with two results, one of them consumed.
                let u = self.pick_type();
                let block = BlockType {
                    params: vec![],
                    results: vec![t, u],
                };
                let body = self.labelled(&block, false, depth);
                out.push(Instr::Block(block, body));
                if u == t && self.rng.chance(50) {
                    out.push(Instr::Binary(t, self.binop()));
                } else {
                    out.push(Instr::Drop);
                }
            }
            11 => {
                let params = self.types(1);
                for &p in &params {
                    out.extend(self.value(p, depth + 1));
                }
                out.extend(self.value(ValType::I32, depth + 1));
                let block = BlockType {
                    params: params.clone(),
                    results: vec![t],
                };
                let then_body = self.labelled(&block, false, depth);
                let else_body = self.labelled(&block, false, depth);
                out.push(Instr::If(block, then_body, else_body));
            }
            12 if self.loop_nesting < MAX_LOOP_NESTING => {
                out.extend(self.counted_loop(t, depth));
            }
            13 => {
                let locals = self.locals_of(t);
                out.extend(self.value(t, depth + 1));
                if let Some(&i) = locals.first() {
                    out.push(Instr::LocalTee(i));
                }
            }
            _ => {
                out.extend(self.statement(depth + 1));
                out.extend(self.value(t, depth + 1));
            }
        }
        out
    }

    /// A loop that runs one to three times: either `[] -> [t]` or
    /// `[t] -> [t]` with the value carried around the back edge.
    fn counted_loop(&mut self, t: ValType, depth: usize) -> Vec<Instr> {
        let counter = self.counters[self.loop_nesting];
        let carried = self.rng.chance(50);
        let block = BlockType {
            params: if carried { vec![t] } else { vec![] },
            results: vec![t],
        };
        // The carried value first: it may hold a loop of its own at this
        // nesting level, which uses (and runs down) the same counter.
        let mut out = if carried {
            self.value(t, depth + 1)
        } else {
            Vec::new()
        };
        out.extend([
            Instr::Const(ValType::I32, 1 + self.rng.below(3)),
            Instr::LocalSet(counter),
        ]);
        self.labels.push(GenLabel {
            types: block.params.clone(),
            is_loop: true,
        });
        self.loop_nesting += 1;
        let mut body = Vec::new();
        if carried {
            body.extend(self.value(t, depth + 1));
            body.push(Instr::Binary(t, self.binop_total()));
        }
        body.extend(self.statement(depth + 1));
        body.extend([
            Instr::LocalGet(counter),
            Instr::Const(ValType::I32, 1),
            Instr::Binary(ValType::I32, BinOp::Sub),
            Instr::LocalTee(counter),
            Instr::BrIf(0),
        ]);
        if !carried {
            body.extend(self.value(t, depth + 1));
        }
        self.loop_nesting -= 1;
        self.labels.pop();
        out.push(Instr::Loop(block, body));
        out
    }

    /// An operation that never traps, for the carried loop value.
    fn binop_total(&mut self) -> BinOp {
        use BinOp::*;
        [Add, Sub, Mul, Xor, Or, And, Shl, ShrS, ShrU][self.rng.below(9) as usize]
    }

    /// A label to branch to: not a loop (a branch to a loop header could
    /// skip its counter), with its types.
    fn exit_label(&mut self) -> Option<(u32, Vec<ValType>)> {
        let candidates: Vec<usize> = (0..self.labels.len())
            .filter(|&i| !self.labels[i].is_loop)
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let index = candidates[self.rng.below(candidates.len() as u64) as usize];
        let depth = (self.labels.len() - 1 - index) as u32;
        Some((depth, self.labels[index].types.clone()))
    }

    /// The body of a frame: from its parameters on the stack to its results.
    fn labelled(&mut self, block: &BlockType, is_loop: bool, depth: usize) -> Vec<Instr> {
        self.labels.push(GenLabel {
            types: if is_loop {
                block.params.clone()
            } else {
                block.results.clone()
            },
            is_loop,
        });
        let mut body = Vec::new();
        // Use the parameters: fold a single matching one into the result,
        // or put them away.
        let fold = block.params.len() == 1
            && block.results.len() == 1
            && block.params == block.results
            && self.rng.chance(60);
        if fold {
            body.extend(self.value(block.results[0], depth + 1));
            body.push(Instr::Binary(block.results[0], self.binop()));
        } else {
            for &p in block.params.iter().rev() {
                match self.locals_of(p).as_slice() {
                    [] => body.push(Instr::Drop),
                    locals if self.rng.chance(70) => {
                        let i = locals[self.rng.below(locals.len() as u64) as usize];
                        body.push(Instr::LocalSet(i));
                    }
                    _ => body.push(Instr::Drop),
                }
            }
        }
        if self.rng.chance(50) {
            body.extend(self.statement(depth + 1));
        }
        if !fold {
            body.extend(self.produce(&block.results.clone(), depth));
        }
        self.labels.pop();
        body
    }

    /// Push `types` onto an empty frame, ending now and then in a transfer
    /// followed by dead code.
    fn produce(&mut self, types: &[ValType], depth: usize) -> Vec<Instr> {
        let mut out = Vec::new();
        let roll = self.rng.below(100);
        if roll < 12 {
            if let Some((label, label_types)) = self.exit_label() {
                for &t in &label_types {
                    out.extend(self.value(t, depth + 1));
                }
                out.push(Instr::Br(label));
                out.extend(self.dead_tail(types));
                return out;
            }
        } else if roll < 16 {
            for &t in &self.results.clone() {
                out.extend(self.value(t, depth + 1));
            }
            out.push(Instr::Return);
            out.extend(self.dead_tail(types));
            return out;
        } else if roll < 18 && self.dialect == Dialect::Full {
            out.push(Instr::Unreachable);
            out.extend(self.dead_tail(types));
            return out;
        }
        for &t in types {
            out.extend(self.value(t, depth + 1));
        }
        out
    }

    /// Code after a transfer: never runs, must still type-check against the
    /// polymorphic stack and leave nothing the frame end would reject.
    fn dead_tail(&mut self, types: &[ValType]) -> Vec<Instr> {
        let last = types.last().copied();
        match (self.rng.below(6), last) {
            (1, Some(t)) => vec![Instr::Binary(t, BinOp::Add)],
            (2, Some(t)) => vec![Instr::Const(t, 7)],
            (3, Some(_)) => vec![Instr::Select],
            (4, _) => vec![Instr::Drop, Instr::Drop],
            (5, Some(ValType::I32)) => vec![Instr::Compare(ValType::I64, RelOp::LtS)],
            _ => vec![],
        }
    }

    /// Instructions with no net effect on the stack.
    fn statement(&mut self, depth: usize) -> Vec<Instr> {
        self.budget -= 1;
        let mut out = Vec::new();
        if self.budget <= 0 || depth > 5 {
            return out;
        }
        match self.rng.below(9) {
            0 | 1 => {
                let t = self.pick_type();
                out.extend(self.value(t, depth + 1));
                match self.locals_of(t).as_slice() {
                    [] => out.push(Instr::Drop),
                    locals => {
                        let i = locals[self.rng.below(locals.len() as u64) as usize];
                        out.push(Instr::LocalSet(i));
                    }
                }
            }
            2 => {
                let block = BlockType::default();
                let body = self.labelled(&block, false, depth);
                out.push(Instr::Block(block, body));
            }
            3 => {
                out.extend(self.value(ValType::I32, depth + 1));
                let block = BlockType::default();
                let then_body = self.labelled(&block, false, depth);
                let else_body = if self.rng.chance(50) {
                    self.labelled(&block, false, depth)
                } else {
                    vec![]
                };
                out.push(Instr::If(block, then_body, else_body));
            }
            4 if self.loop_nesting < MAX_LOOP_NESTING => {
                let t = self.pick_type();
                out.extend(self.counted_loop(t, depth));
                out.push(Instr::Drop);
            }
            5 | 6 => {
                // br_if with the label's values, which stay on the stack
                // when the branch is not taken.
                if let Some((label, types)) = self.exit_label() {
                    for &t in &types {
                        out.extend(self.value(t, depth + 1));
                    }
                    out.extend(self.value(ValType::I32, depth + 1));
                    out.push(Instr::BrIf(label));
                    out.extend(types.iter().map(|_| Instr::Drop));
                }
            }
            7 if self.dialect == Dialect::Full => {
                // An `if` without `else` that passes its parameters through.
                let params = self.types(2);
                for &p in &params {
                    out.extend(self.value(p, depth + 1));
                }
                out.extend(self.value(ValType::I32, depth + 1));
                let block = BlockType {
                    params: params.clone(),
                    results: params.clone(),
                };
                let then_body = self.labelled(&block, false, depth);
                out.push(Instr::If(block, then_body, vec![]));
                out.extend(params.iter().map(|_| Instr::Drop));
            }
            _ => {
                let t = self.pick_type();
                out.extend(self.value(t, depth + 1));
                out.push(Instr::Drop);
            }
        }
        out
    }
}

/// A random valid function and the seed that made it.
pub(super) fn random_function(seed: u64, dialect: Dialect) -> StackFunction {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let params: Vec<ValType> = (0..rng.below(4))
        .map(|_| TYPES[rng.below(2) as usize])
        .collect();
    let max_results = if dialect == Dialect::Jvm { 1 } else { 2 };
    let results: Vec<ValType> = (0..rng.below(max_results + 1))
        .map(|_| TYPES[rng.below(2) as usize])
        .collect();
    let mut locals: Vec<ValType> = vec![ValType::I32, ValType::I64];
    locals.extend((0..rng.below(3)).map(|_| TYPES[rng.below(2) as usize]));
    let first_counter = (params.len() + locals.len()) as u32;
    locals.extend([ValType::I32; MAX_LOOP_NESTING]);
    let mut generator = Generator {
        rng,
        dialect,
        locals: params.iter().chain(&locals).copied().collect(),
        counters: (0..MAX_LOOP_NESTING as u32)
            .map(|k| first_counter + k)
            .collect(),
        results: results.clone(),
        labels: Vec::new(),
        loop_nesting: 0,
        budget: 30,
    };
    // The function body is a frame whose label is the function's results.
    generator.labels.push(GenLabel {
        types: results.clone(),
        is_loop: false,
    });
    let mut body = Vec::new();
    for _ in 0..generator.rng.below(3) {
        body.extend(generator.statement(0));
    }
    body.extend(generator.produce(&results, 0));
    let function = StackFunction {
        params,
        results,
        locals,
        body,
    };
    if let Err(error) = validate(&function) {
        panic!("generator made an invalid function (seed {seed}): {error:?}\n{function:#?}");
    }
    function
}

/// Arguments for one run.
pub(super) fn arguments(function: &StackFunction, run: u64, dialect: Dialect) -> Vec<u64> {
    let mut rng = Rng(run.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1);
    function
        .params
        .iter()
        .map(|t| {
            let v = match rng.below(6) {
                0 => 0,
                1 => 1,
                2 => u64::MAX,
                3 => rng.below(40),
                _ => rng.next(),
            };
            let _ = dialect;
            t.wrap(v)
        })
        .collect()
}

pub(super) const FUEL: u64 = 20_000;
pub(super) const STEPS: usize = 200_000;

// ----------------------------------------------------------------- checks

#[test]
fn elaborations_compute_what_the_reference_computes() {
    let (mut functions, mut runs, mut traps, mut endless) = (0u64, 0u64, 0u64, 0u64);
    let mut ops = [0usize; 2];
    for seed in 0..1500 {
        let function = random_function(seed, Dialect::Full);
        functions += 1;
        let elaborations = [
            elaborate(&function, StackStorage::Typed).expect("valid"),
            elaborate(&function, StackStorage::Memory).expect("valid"),
        ];
        for (slot, e) in elaborations.iter().enumerate() {
            ops[slot] += e.function.blocks.iter().map(|b| b.ops.len()).sum::<usize>();
        }
        for run in 0..12 {
            let args = arguments(&function, run, Dialect::Full);
            let Some(expected) = interpret(&function, &args, FUEL) else {
                endless += 1;
                continue;
            };
            runs += 1;
            traps += u64::from(expected == Outcome::Trapped);
            for e in &elaborations {
                let interface = interface_of(e, function.params.len());
                for big in [false, true] {
                    let got = execute_with_memory(&e.function, &interface, &args, big, run, STEPS);
                    assert_eq!(
                        got,
                        Ok(expected.clone()),
                        "seed {seed} run {run} big {big} {:?}\nargs {args:?}\n{function:#?}",
                        e.layout.stack_pointer.as_ref().map(|_| "memory")
                    );
                }
            }
        }
    }
    eprintln!(
        "differential: {functions} functions, {runs} runs ({traps} trap, {endless} out of fuel and skipped) x 2 storages x 2 byte orders, all equal to the reference; p-code operations typed {} memory {}",
        ops[0], ops[1]
    );
}
