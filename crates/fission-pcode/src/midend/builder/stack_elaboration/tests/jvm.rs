//! The existing solution: the same programs compiled to JVM bytecode and
//! lifted by `JVM.slaspec`, which keeps the operand stack in RAM below `SP`
//! and the locals in a RAM space of their own.
//!
//! The compiler covers [`Dialect::Jvm`], where the two languages mean the
//! same thing, with two exceptions the comparison respects: JVM division
//! does not trap on `MIN / -1` and throws (which the spec does not model) on
//! a zero divisor, so runs that trap in the reference are not compared.
//!
//! Where WebAssembly has an instruction the JVM lacks, the compiler uses the
//! sequence `javac` would: comparisons become a conditional branch over
//! `iconst_0`/`iconst_1`, `select` a branch over a `pop` or `swap; pop`, and
//! a branch that leaves values below its label's goes through scratch
//! locals.

use super::*;
use fission_sleigh::runtime::{RuntimeSleighFrontend, build_cfg_blocks};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const CODE_BASE: u64 = 0x1000;
pub(super) const LOCAL_VARIABLE_SPACE: u64 = 6;
pub(super) const JVM_SP: u64 = 8;

struct JFrame {
    label: usize,
    label_types: Vec<ValType>,
    results: Vec<ValType>,
    height: usize,
    below: Vec<ValType>,
    targeted: bool,
    is_loop: bool,
}

struct Compiler<'a> {
    function: &'a StackFunction,
    code: Vec<u8>,
    starts: Vec<usize>,
    labels: Vec<Option<usize>>,
    fixups: Vec<(usize, usize)>,
    /// JVM slot of each local.
    slots: Vec<u8>,
    next_slot: u8,
    stack: Vec<ValType>,
    frames: Vec<JFrame>,
    reachable: bool,
}

fn wide(t: ValType) -> bool {
    t == ValType::I64
}

impl Compiler<'_> {
    fn op(&mut self, bytes: &[u8]) {
        self.starts.push(self.code.len());
        self.code.extend_from_slice(bytes);
    }

    fn new_label(&mut self) -> usize {
        self.labels.push(None);
        self.labels.len() - 1
    }

    fn place(&mut self, label: usize) {
        self.labels[label] = Some(self.code.len());
    }

    fn jump(&mut self, opcode: u8, label: usize) {
        let at = self.code.len();
        self.op(&[opcode, 0, 0]);
        self.fixups.push((at, label));
    }

    fn int_const(&mut self, v: i32) {
        match v {
            -1..=5 => self.op(&[(0x03 + v) as u8]),
            -128..=127 => self.op(&[0x10, v as i8 as u8]),
            _ => {
                let v = i16::try_from(v).expect("the JVM dialect keeps constants in sipush range");
                let [hi, lo] = v.to_be_bytes();
                self.op(&[0x11, hi, lo]);
            }
        }
    }

    fn load(&mut self, slot: u8, t: ValType) {
        self.op(&[if wide(t) { 0x16 } else { 0x15 }, slot]);
    }

    fn store(&mut self, slot: u8, t: ValType) {
        self.op(&[if wide(t) { 0x37 } else { 0x36 }, slot]);
    }

    fn pop_value(&mut self, t: ValType) {
        self.op(&[if wide(t) { 0x58 } else { 0x57 }]);
    }

    /// A boolean result from a conditional branch: `opcode` jumps when
    /// true.
    fn boolean(&mut self, opcode: u8) {
        let yes = self.new_label();
        let done = self.new_label();
        self.jump(opcode, yes);
        self.op(&[0x03]);
        self.jump(0xa7, done);
        self.place(yes);
        self.op(&[0x04]);
        self.place(done);
    }

    fn scratch(&mut self, t: ValType) -> u8 {
        let slot = self.next_slot;
        self.next_slot += if wide(t) { 2 } else { 1 };
        slot
    }

    /// Leave the top `arity` values at `height`, via scratch locals.
    fn move_top_to(&mut self, arity: usize, height: usize) {
        let from = self.stack.len() - arity;
        if from == height {
            return;
        }
        let top: Vec<ValType> = self.stack[from..].to_vec();
        let saved: Vec<u8> = top.iter().map(|&t| self.scratch(t)).collect();
        for (&t, &slot) in top.iter().zip(&saved).rev() {
            self.store(slot, t);
        }
        for i in (height..from).rev() {
            let t = self.stack[i];
            self.pop_value(t);
        }
        for (&t, &slot) in top.iter().zip(&saved) {
            self.load(slot, t);
        }
        self.stack.truncate(height);
        self.stack.extend(top);
    }

    fn body(&mut self, body: &[Instr]) {
        for instr in body {
            if !self.reachable {
                break;
            }
            self.instr(instr);
        }
    }

    fn end_frame(&mut self) {
        let frame = self.frames.pop().expect("open");
        self.stack = frame.below;
        self.stack.extend(frame.results);
        if !frame.is_loop {
            if self.reachable || frame.targeted {
                self.place(frame.label);
                self.reachable = true;
            }
        }
    }

    fn branch_target(&mut self, depth: u32) -> (usize, usize, usize) {
        let index = self.frames.len() - 1 - depth as usize;
        self.frames[index].targeted = true;
        let frame = &self.frames[index];
        (frame.label, frame.height, frame.label_types.len())
    }

    fn instr(&mut self, instr: &Instr) {
        match instr {
            Instr::Const(t, v) => {
                match (t, *v as i64) {
                    (ValType::I64, 0) => self.op(&[0x09]),
                    (ValType::I64, 1) => self.op(&[0x0a]),
                    (ValType::I64, v) => {
                        self.int_const(v as i32);
                        self.op(&[0x85]);
                    }
                    (ValType::I32, _) => self.int_const(*v as u32 as i32),
                }
                self.stack.push(*t);
            }
            Instr::LocalGet(i) => {
                let t = self.function.local_types()[*i as usize];
                self.load(self.slots[*i as usize], t);
                self.stack.push(t);
            }
            Instr::LocalSet(i) | Instr::LocalTee(i) => {
                let t = self.function.local_types()[*i as usize];
                if matches!(instr, Instr::LocalTee(_)) {
                    self.op(&[if wide(t) { 0x5c } else { 0x59 }]);
                } else {
                    self.stack.pop();
                }
                self.store(self.slots[*i as usize], t);
            }
            Instr::Drop => {
                let t = self.stack.pop().expect("validated");
                self.pop_value(t);
            }
            Instr::Select => {
                self.stack.pop();
                let t = self.stack.pop().expect("validated");
                let second = self.new_label();
                let done = self.new_label();
                self.jump(0x99, second);
                self.pop_value(t);
                self.jump(0xa7, done);
                self.place(second);
                if wide(t) {
                    self.op(&[0x5e]);
                    self.op(&[0x58]);
                    self.op(&[0x58]);
                } else {
                    self.op(&[0x5f]);
                    self.op(&[0x57]);
                }
                self.place(done);
            }
            Instr::Eqz(t) => {
                if wide(*t) {
                    self.op(&[0x09]);
                    self.op(&[0x94]);
                }
                self.stack.pop();
                self.boolean(0x99);
                self.stack.push(ValType::I32);
            }
            Instr::Compare(t, op) => {
                let (int_opcode, long_opcode) = match op {
                    RelOp::Eq => (0x9f, 0x99),
                    RelOp::Ne => (0xa0, 0x9a),
                    RelOp::LtS => (0xa1, 0x9b),
                    RelOp::GeS => (0xa2, 0x9c),
                    RelOp::GtS => (0xa3, 0x9d),
                    RelOp::LeS => (0xa4, 0x9e),
                    _ => panic!("unsigned comparison outside the JVM dialect"),
                };
                if wide(*t) {
                    self.op(&[0x94]);
                    self.boolean(long_opcode);
                } else {
                    self.boolean(int_opcode);
                }
                self.stack.truncate(self.stack.len() - 2);
                self.stack.push(ValType::I32);
            }
            Instr::Binary(t, op) => {
                let base = match op {
                    BinOp::Add => 0x60,
                    BinOp::Sub => 0x64,
                    BinOp::Mul => 0x68,
                    BinOp::DivS => 0x6c,
                    BinOp::RemS => 0x70,
                    BinOp::And => 0x7e,
                    BinOp::Or => 0x80,
                    BinOp::Xor => 0x82,
                    BinOp::Shl => 0x78,
                    BinOp::ShrS => 0x7a,
                    BinOp::ShrU => 0x7c,
                    BinOp::DivU | BinOp::RemU => panic!("outside the JVM dialect"),
                };
                if wide(*t) && matches!(op, BinOp::Shl | BinOp::ShrS | BinOp::ShrU) {
                    // A long shift takes an int count.
                    self.op(&[0x88]);
                }
                self.op(&[base + u8::from(wide(*t))]);
                self.stack.pop();
            }
            Instr::Convert(conversion) => {
                match conversion {
                    Conversion::WrapI64 => self.op(&[0x88]),
                    Conversion::ExtendI32S => self.op(&[0x85]),
                    Conversion::ExtendI32U => panic!("outside the JVM dialect"),
                }
                self.stack.pop();
                self.stack.push(conversion.from_to().1);
            }
            Instr::Block(block, body) | Instr::Loop(block, body) => {
                let is_loop = matches!(instr, Instr::Loop(..));
                let height = self.stack.len() - block.params.len();
                let label = self.new_label();
                if is_loop {
                    self.place(label);
                }
                self.frames.push(JFrame {
                    label,
                    label_types: if is_loop {
                        block.params.clone()
                    } else {
                        block.results.clone()
                    },
                    results: block.results.clone(),
                    height,
                    below: self.stack[..height].to_vec(),
                    targeted: false,
                    is_loop,
                });
                self.body(body);
                self.end_frame();
            }
            Instr::If(block, then_body, else_body) => {
                self.stack.pop();
                let height = self.stack.len() - block.params.len();
                let entry = self.stack.clone();
                let label = self.new_label();
                let otherwise = self.new_label();
                self.jump(0x99, otherwise);
                self.frames.push(JFrame {
                    label,
                    label_types: block.results.clone(),
                    results: block.results.clone(),
                    height,
                    below: self.stack[..height].to_vec(),
                    targeted: false,
                    is_loop: false,
                });
                self.body(then_body);
                if self.reachable {
                    self.jump(0xa7, label);
                    self.frames.last_mut().expect("open").targeted = true;
                }
                self.stack = entry;
                self.place(otherwise);
                self.reachable = true;
                self.body(else_body);
                self.end_frame();
            }
            Instr::Br(depth) => {
                let (label, height, arity) = self.branch_target(*depth);
                self.move_top_to(arity, height);
                self.jump(0xa7, label);
                self.reachable = false;
            }
            Instr::BrIf(depth) => {
                self.stack.pop();
                let (label, height, arity) = self.branch_target(*depth);
                if self.stack.len() - arity == height {
                    self.jump(0x9a, label);
                } else {
                    let skip = self.new_label();
                    self.jump(0x99, skip);
                    let saved = self.stack.clone();
                    self.move_top_to(arity, height);
                    self.jump(0xa7, label);
                    self.stack = saved;
                    self.place(skip);
                }
            }
            Instr::Return => {
                self.ret();
                self.reachable = false;
            }
            Instr::Unreachable => panic!("outside the JVM dialect"),
        }
    }

    fn ret(&mut self) {
        match self.function.results.as_slice() {
            [] => self.op(&[0xb1]),
            [ValType::I32] => self.op(&[0xac]),
            [ValType::I64] => self.op(&[0xad]),
            _ => panic!("the JVM returns at most one value"),
        }
    }
}

/// JVM bytecode for `function`, with the offset where each instruction
/// starts.
pub(super) fn compile(function: &StackFunction) -> (Vec<u8>, Vec<usize>) {
    let mut slots = Vec::new();
    let mut next_slot = 0u8;
    for t in function.local_types() {
        slots.push(next_slot);
        next_slot += if wide(t) { 2 } else { 1 };
    }
    let mut compiler = Compiler {
        function,
        code: Vec::new(),
        starts: Vec::new(),
        labels: Vec::new(),
        fixups: Vec::new(),
        slots,
        next_slot,
        stack: Vec::new(),
        frames: Vec::new(),
        reachable: true,
    };
    // Locals are zero, as in WebAssembly; the JVM needs them assigned.
    for (index, t) in function.local_types().into_iter().enumerate() {
        if index >= function.params.len() {
            compiler.op(&[if wide(t) { 0x09 } else { 0x03 }]);
            compiler.store(compiler.slots[index], t);
        }
    }
    let exit = compiler.new_label();
    compiler.frames.push(JFrame {
        label: exit,
        label_types: function.results.clone(),
        results: function.results.clone(),
        height: 0,
        below: Vec::new(),
        targeted: false,
        is_loop: false,
    });
    compiler.body(&function.body);
    let frame = compiler.frames.pop().expect("function frame");
    if compiler.reachable || frame.targeted {
        compiler.place(exit);
        compiler.ret();
    }
    for &(at, label) in &compiler.fixups {
        let target = compiler.labels[label].expect("every jumped-to label is placed");
        let offset = i16::try_from(target as i64 - at as i64).expect("short branches");
        compiler.code[at + 1..at + 3].copy_from_slice(&offset.to_be_bytes());
    }
    (compiler.code, compiler.starts)
}

thread_local! {
    static FRONTEND: RuntimeSleighFrontend =
        RuntimeSleighFrontend::new_for_language("JVM:BE:32:default").expect("JVM runtime");
}

/// Lift `code` with the existing JVM spec into a p-code function.
pub(super) fn lift(code: &[u8], starts: &[usize]) -> PcodeFunction {
    FRONTEND.with(|frontend| {
        let mut ops = Vec::new();
        let mut lengths = BTreeMap::new();
        let mut addresses = Vec::new();
        for (i, &start) in starts.iter().enumerate() {
            let address = CODE_BASE + start as u64;
            let (lifted, length) = frontend
                .decode_and_lift_with_len(&code[start..], address)
                .unwrap_or_else(|e| panic!("lift at {start:#x}: {e}"));
            let end = starts.get(i + 1).copied().unwrap_or(code.len());
            assert_eq!(length as usize, end - start, "length at {start:#x}");
            addresses.push(address);
            lengths.insert(address, length as u64);
            ops.extend(lifted);
        }
        let blocks = build_cfg_blocks(
            CODE_BASE,
            &addresses,
            &lengths,
            ops,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
        );
        PcodeFunction { blocks }
    })
}

pub(super) fn jvm_register(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

/// Where the lifted function keeps its arguments and result.
pub(super) fn jvm_interface(function: &StackFunction) -> Interface {
    let mut slot = 0u64;
    let args = function
        .params
        .iter()
        .map(|&t| {
            let place = Varnode {
                space_id: LOCAL_VARIABLE_SPACE,
                offset: 4 * slot,
                size: t.bytes(),
                is_constant: false,
                constant_val: 0,
            };
            slot += if wide(t) { 2 } else { 1 };
            place
        })
        .collect();
    let results = match function.results.as_slice() {
        [] => vec![],
        // `return_value` and `cat2_return_value`.
        [ValType::I32] => vec![jvm_register(4, 4)],
        [ValType::I64] => vec![jvm_register(0, 8)],
        _ => panic!("the JVM returns at most one value"),
    };
    Interface {
        args,
        results,
        stack_pointer: Some(jvm_register(JVM_SP, 4)),
        trap_userop: None,
    }
}

/// The lifted JVM version of `function`.
pub(super) fn jvm_pcode(function: &StackFunction) -> PcodeFunction {
    let (code, starts) = compile(function);
    lift(&code, &starts)
}

#[test]
fn the_jvm_lifting_computes_what_the_reference_computes() {
    let (mut functions, mut compared, mut skipped, mut instructions, mut ops) =
        (0u64, 0u64, 0u64, 0usize, 0usize);
    for seed in 0..600 {
        let function = random_function(seed, Dialect::Jvm);
        let (code, starts) = compile(&function);
        let pcode = lift(&code, &starts);
        functions += 1;
        instructions += starts.len();
        ops += pcode.blocks.iter().map(|b| b.ops.len()).sum::<usize>();
        let interface = jvm_interface(&function);
        for run in 0..12 {
            let args = arguments(&function, run, Dialect::Jvm);
            let expected = interpret(&function, &args, FUEL).expect("terminates");
            if expected == Outcome::Trapped {
                // Division by zero throws and MIN / -1 does not trap in
                // the JVM: not the same semantics, not compared.
                skipped += 1;
                continue;
            }
            let got = execute_with_memory(&pcode, &interface, &args, true, run, STEPS);
            assert_eq!(
                got,
                Ok(expected),
                "seed {seed} run {run} args {args:?}\n{function:#?}"
            );
            compared += 1;
        }
    }
    eprintln!(
        "JVM.slaspec: {functions} functions, {instructions} bytecode instructions lifted to {ops} p-code operations; {compared} runs equal to the reference, {skipped} trapping runs not compared"
    );
}
