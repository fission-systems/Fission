//! Typed operand-stack fragment: validation and elaboration to p-code
//! (research prototype, #1239).
//!
//! # What this is
//!
//! A stack machine lifted through SLEIGH arrives with its operand stack
//! emulated: `JVM.slaspec` keeps an `SP` register over a RAM space, so
//! "add the top two values" becomes two loads, a store and three stack
//! pointer updates, and nothing downstream can follow a value from the
//! instruction that pushed it to the one that consumed it. The scalar SSA
//! never holds RAM, so every stack value is opaque to it.
//!
//! This module asks what changes if the stack is kept *typed* instead. It
//! defines a small fragment of WebAssembly-style bytecode, validates it with
//! the operand-stack typing rules, and elaborates it to ordinary p-code in
//! one of two ways:
//!
//! * [`StackStorage::Typed`]: the value at stack depth `d` of type `t` lives
//!   in a register of its own. The stack disappears into storage the scalar
//!   SSA tracks, so a value pushed in one block and consumed in another is
//!   one SSA value, and a join of stack values is a phi of the right width.
//! * [`StackStorage::Memory`]: the stack lives in RAM below a stack pointer,
//!   as `JVM.slaspec` does it. Same control flow, same locals, same traps;
//!   only the stack storage differs.
//!
//! It is **opt-in and unused**: nothing in the pipeline calls it. It sits
//! next to the scalar SSA because that is what it is evaluated against, not
//! because the builder needs it; a production front end would live with the
//! lifters.
//!
//! # The fragment
//!
//! Values are `i32` and `i64`. A function has typed parameters, typed
//! locals (zero-initialised, as in WebAssembly) and a result list.
//! Instructions:
//!
//! * `const`, `local.get`, `local.set`, `local.tee`, `drop`, `select`;
//! * integer arithmetic, bitwise operations and shifts, with WebAssembly
//!   semantics: wrapping, shift counts taken modulo the width, and the
//!   divisions trapping on a zero divisor (and signed division on
//!   `MIN / -1`);
//! * `eqz`, the ten comparisons (producing `i32`), `i32.wrap_i64`,
//!   `i64.extend_i32_s` and `i64.extend_i32_u`;
//! * `block`, `loop` and `if`/`else` with a block type of parameter and
//!   result lists (multi-value);
//! * `br`, `br_if`, `return` and `unreachable`.
//!
//! **Not supported**, and not representable: memory, globals, calls,
//! `br_table`, floating point, reference types, and anything else outside
//! the list above.
//!
//! # Typing
//!
//! [`validate`] is the operand-stack algorithm of the WebAssembly
//! specification's validation appendix. A control frame records the stack
//! height below its parameters, its parameter and result types, and whether
//! the rest of its body is unreachable. The judgements it enforces:
//!
//! * an instruction pops its operand types and pushes its result types; a
//!   pop below the current frame's height is an underflow, a pop of the wrong
//!   type a mismatch;
//! * a frame ends with exactly its result types above its height;
//! * a branch to label `n` passes the label's types: the results of a
//!   `block` or `if`, the *parameters* of a `loop`; `br_if` passes them and
//!   leaves them on the stack;
//! * an `if` without `else` is valid only when its parameters equal its
//!   results (the missing arm passes them through);
//! * after `br`, `return` or `unreachable` the stack is polymorphic: pops
//!   from the empty part of an unreachable frame yield an unknown type that
//!   matches anything.
//!
//! # Elaboration
//!
//! [`elaborate`] validates first and elaborates only a valid function. It
//! keeps, at every reachable point, the static types on the stack, so every
//! slot a value occupies is known at elaboration time. Control maps onto
//! blocks: a `block` or `if` label is the block after it, a `loop` label its
//! header. A branch moves the label's values to the label's slots (depth =
//! the target frame's height) and jumps. Code after an unconditional
//! transfer is not emitted. A label nothing reaches is not emitted either.
//!
//! The layout, for a test or a consumer to find things:
//!
//! * local `i` (parameters first) is register `LOCAL_BASE + 8i`;
//! * result `j` is written to register `RESULT_BASE + 8j` before `RETURN`;
//! * typed stack slot `(d, i32)` is register `STACK_BASE + 16d`, `(d, i64)`
//!   is `STACK_BASE + 16d + 8`;
//! * in memory mode the stack pointer is register `STACK_POINTER` and the
//!   value at depth `d` is the 8-byte RAM cell `SP_entry - 8(d + 1)`;
//! * a trap is `CALLOTHER TRAP_USEROP` followed by `RETURN`, in one shared
//!   block.
//!
//! # Status
//!
//! A prototype with **no decompiler-quality claim**. Its tests compare it
//! against an independent interpreter, against V8 running the same programs
//! as real WebAssembly, and against the existing `JVM.slaspec` lifting of
//! the same programs; none of that is a corpus measurement.

use fission_pcode_ir::space::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};
use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

#[cfg(test)]
mod tests;

// ------------------------------------------------------------------ fragment

/// A value type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ValType {
    I32,
    I64,
}

impl ValType {
    /// Width in bytes.
    pub fn bytes(self) -> u32 {
        match self {
            ValType::I32 => 4,
            ValType::I64 => 8,
        }
    }

    /// Width in bits.
    pub fn bits(self) -> u32 {
        8 * self.bytes()
    }

    /// `value` reduced to this width.
    pub fn wrap(self, value: u64) -> u64 {
        match self {
            ValType::I32 => value & 0xffff_ffff,
            ValType::I64 => value,
        }
    }
}

/// Two-operand arithmetic, bitwise and shift operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    DivS,
    DivU,
    RemS,
    RemU,
    And,
    Or,
    Xor,
    Shl,
    ShrS,
    ShrU,
}

/// Comparisons. Each produces an `i32` that is 0 or 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelOp {
    Eq,
    Ne,
    LtS,
    LtU,
    GtS,
    GtU,
    LeS,
    LeU,
    GeS,
    GeU,
}

/// Conversions between the two widths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Conversion {
    /// `i32.wrap_i64`
    WrapI64,
    /// `i64.extend_i32_s`
    ExtendI32S,
    /// `i64.extend_i32_u`
    ExtendI32U,
}

impl Conversion {
    pub fn from_to(self) -> (ValType, ValType) {
        match self {
            Conversion::WrapI64 => (ValType::I64, ValType::I32),
            Conversion::ExtendI32S | Conversion::ExtendI32U => (ValType::I32, ValType::I64),
        }
    }
}

/// The parameters a structured instruction takes from the stack and the
/// results it leaves.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct BlockType {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
}

/// One instruction of the fragment.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Instr {
    Const(ValType, u64),
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    Drop,
    /// `c ? first : second`, popping `c`, then `second`, then `first`.
    Select,
    Eqz(ValType),
    Binary(ValType, BinOp),
    Compare(ValType, RelOp),
    Convert(Conversion),
    Block(BlockType, Vec<Instr>),
    Loop(BlockType, Vec<Instr>),
    /// `if` with its two arms; an empty `else` arm is an `if` without one.
    If(BlockType, Vec<Instr>, Vec<Instr>),
    Br(u32),
    BrIf(u32),
    Return,
    Unreachable,
}

/// A function of the fragment.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct StackFunction {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
    /// Locals after the parameters, zero on entry.
    pub locals: Vec<ValType>,
    pub body: Vec<Instr>,
}

impl StackFunction {
    /// Parameters and locals, in index order.
    pub fn local_types(&self) -> Vec<ValType> {
        self.params.iter().chain(&self.locals).copied().collect()
    }
}

// ---------------------------------------------------------------- validation

/// Where in the body an instruction is: the index in each enclosing body,
/// outermost first. Inside an `if`, the arm counts as a level: `[2, 1, 0]` is
/// the first instruction of the else arm of the `if` at index 2 (arm 0 is
/// then, arm 1 else).
pub type Path = Vec<usize>;

/// Why a function is not valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// An instruction pops below the height of the frame it is in.
    Underflow { at: Path },
    /// An operand has the wrong type.
    TypeMismatch {
        at: Path,
        expected: ValType,
        found: ValType,
    },
    /// Two operands that must agree (`select`) do not.
    OperandsDisagree { at: Path },
    /// A frame ends with values left above its results.
    ExtraValues { at: Path },
    /// A branch names a label that does not exist.
    UnknownLabel { at: Path, depth: u32 },
    /// A local index past the parameters and locals.
    UnknownLocal { at: Path, index: u32 },
}

/// One entry of the validation stack: a type, or the unknown type an
/// unreachable pop produces.
type Operand = Option<ValType>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Function,
    Block,
    Loop,
    If,
}

struct ValidationFrame {
    kind: FrameKind,
    params: Vec<ValType>,
    results: Vec<ValType>,
    height: usize,
    unreachable: bool,
}

impl ValidationFrame {
    fn label_types(&self) -> &[ValType] {
        if self.kind == FrameKind::Loop {
            &self.params
        } else {
            &self.results
        }
    }
}

struct Validator<'a> {
    locals: Vec<ValType>,
    function: &'a StackFunction,
    values: Vec<Operand>,
    frames: Vec<ValidationFrame>,
    path: Path,
}

impl Validator<'_> {
    fn error_underflow(&self) -> ValidationError {
        ValidationError::Underflow {
            at: self.path.clone(),
        }
    }

    fn push(&mut self, value: Operand) {
        self.values.push(value);
    }

    fn pop_any(&mut self) -> Result<Operand, ValidationError> {
        let frame = self.frames.last().expect("a frame is always open");
        if self.values.len() == frame.height {
            return if frame.unreachable {
                Ok(None)
            } else {
                Err(self.error_underflow())
            };
        }
        Ok(self.values.pop().expect("above the frame height"))
    }

    fn pop(&mut self, expected: ValType) -> Result<Operand, ValidationError> {
        match self.pop_any()? {
            Some(found) if found != expected => Err(ValidationError::TypeMismatch {
                at: self.path.clone(),
                expected,
                found,
            }),
            _ => Ok(Some(expected)),
        }
    }

    fn pop_all(&mut self, types: &[ValType]) -> Result<(), ValidationError> {
        for &t in types.iter().rev() {
            self.pop(t)?;
        }
        Ok(())
    }

    fn push_all(&mut self, types: &[ValType]) {
        self.values.extend(types.iter().map(|&t| Some(t)));
    }

    fn push_frame(&mut self, kind: FrameKind, block: &BlockType) {
        self.frames.push(ValidationFrame {
            kind,
            params: block.params.clone(),
            results: block.results.clone(),
            height: self.values.len(),
            unreachable: false,
        });
        self.push_all(&block.params);
    }

    fn pop_frame(&mut self) -> Result<ValidationFrame, ValidationError> {
        let results = self.frames.last().expect("open").results.clone();
        self.pop_all(&results)?;
        let frame = self.frames.last().expect("open");
        if self.values.len() != frame.height {
            return Err(ValidationError::ExtraValues {
                at: self.path.clone(),
            });
        }
        Ok(self.frames.pop().expect("open"))
    }

    fn set_unreachable(&mut self) {
        let frame = self.frames.last_mut().expect("open");
        self.values.truncate(frame.height);
        frame.unreachable = true;
    }

    fn label(&self, depth: u32) -> Result<Vec<ValType>, ValidationError> {
        let index = self
            .frames
            .len()
            .checked_sub(1 + depth as usize)
            .ok_or_else(|| ValidationError::UnknownLabel {
                at: self.path.clone(),
                depth,
            })?;
        Ok(self.frames[index].label_types().to_vec())
    }

    fn local(&self, index: u32) -> Result<ValType, ValidationError> {
        self.locals
            .get(index as usize)
            .copied()
            .ok_or_else(|| ValidationError::UnknownLocal {
                at: self.path.clone(),
                index,
            })
    }

    fn body(&mut self, body: &[Instr]) -> Result<(), ValidationError> {
        for (index, instr) in body.iter().enumerate() {
            self.path.push(index);
            self.instr(instr)?;
            self.path.pop();
        }
        Ok(())
    }

    fn instr(&mut self, instr: &Instr) -> Result<(), ValidationError> {
        match instr {
            Instr::Const(t, _) => self.push(Some(*t)),
            Instr::LocalGet(i) => {
                let t = self.local(*i)?;
                self.push(Some(t));
            }
            Instr::LocalSet(i) => {
                let t = self.local(*i)?;
                self.pop(t)?;
            }
            Instr::LocalTee(i) => {
                let t = self.local(*i)?;
                self.pop(t)?;
                self.push(Some(t));
            }
            Instr::Drop => {
                self.pop_any()?;
            }
            Instr::Select => {
                self.pop(ValType::I32)?;
                let second = self.pop_any()?;
                let first = self.pop_any()?;
                let result = match (first, second) {
                    (Some(a), Some(b)) if a != b => {
                        return Err(ValidationError::OperandsDisagree {
                            at: self.path.clone(),
                        });
                    }
                    (Some(a), _) | (_, Some(a)) => Some(a),
                    (None, None) => None,
                };
                self.push(result);
            }
            Instr::Eqz(t) => {
                self.pop(*t)?;
                self.push(Some(ValType::I32));
            }
            Instr::Binary(t, _) => {
                self.pop(*t)?;
                self.pop(*t)?;
                self.push(Some(*t));
            }
            Instr::Compare(t, _) => {
                self.pop(*t)?;
                self.pop(*t)?;
                self.push(Some(ValType::I32));
            }
            Instr::Convert(conversion) => {
                let (from, to) = conversion.from_to();
                self.pop(from)?;
                self.push(Some(to));
            }
            Instr::Block(block, body) | Instr::Loop(block, body) => {
                let kind = if matches!(instr, Instr::Loop(..)) {
                    FrameKind::Loop
                } else {
                    FrameKind::Block
                };
                self.pop_all(&block.params)?;
                self.push_frame(kind, block);
                self.body(body)?;
                let frame = self.pop_frame()?;
                self.push_all(&frame.results);
            }
            Instr::If(block, then_body, else_body) => {
                self.pop(ValType::I32)?;
                self.pop_all(&block.params)?;
                self.push_frame(FrameKind::If, block);
                self.path.push(0);
                self.body(then_body)?;
                self.path.pop();
                self.pop_frame()?;
                self.push_frame(FrameKind::If, block);
                self.path.push(1);
                self.body(else_body)?;
                self.path.pop();
                let frame = self.pop_frame()?;
                self.push_all(&frame.results);
            }
            Instr::Br(depth) => {
                let types = self.label(*depth)?;
                self.pop_all(&types)?;
                self.set_unreachable();
            }
            Instr::BrIf(depth) => {
                let types = self.label(*depth)?;
                self.pop(ValType::I32)?;
                self.pop_all(&types)?;
                self.push_all(&types);
            }
            Instr::Return => {
                let results = self.function.results.clone();
                self.pop_all(&results)?;
                self.set_unreachable();
            }
            Instr::Unreachable => self.set_unreachable(),
        }
        Ok(())
    }
}

/// Check `function` against the operand-stack typing rules.
pub fn validate(function: &StackFunction) -> Result<(), ValidationError> {
    let mut validator = Validator {
        locals: function.local_types(),
        function,
        values: Vec::new(),
        frames: Vec::new(),
        path: Vec::new(),
    };
    validator.push_frame(
        FrameKind::Function,
        &BlockType {
            params: Vec::new(),
            results: function.results.clone(),
        },
    );
    validator.body(&function.body)?;
    validator.pop_frame()?;
    Ok(())
}

// --------------------------------------------------------------- elaboration

/// Where the operand stack lives in the elaborated p-code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StackStorage {
    /// One register per (depth, type): stack values are SSA values.
    Typed,
    /// RAM below a stack pointer, as a SLEIGH spec for a stack machine
    /// emulates it.
    Memory,
}

pub const LOCAL_BASE: u64 = 0x1_0000;
pub const RESULT_BASE: u64 = 0x2_0000;
pub const STACK_BASE: u64 = 0x3_0000;
pub const STACK_POINTER: u64 = 0x4_0000;
/// The RAM space the memory-mode stack lives in and branch targets name.
pub const RAM_SPACE: u64 = 3;
pub const TRAP_USEROP: i64 = 0x7472;
const BLOCK_BASE: u64 = 0x1000;
const BLOCK_STRIDE: u64 = 0x100;

/// Where things are in an elaborated function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElaboratedLayout {
    /// Parameters and locals, in index order.
    pub locals: Vec<Varnode>,
    pub results: Vec<Varnode>,
    /// The stack pointer, in memory mode.
    pub stack_pointer: Option<Varnode>,
}

/// An elaborated function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elaboration {
    pub function: PcodeFunction,
    pub layout: ElaboratedLayout,
    /// The type of every stack slot register the typed elaboration wrote,
    /// for a consumer that wants the type rather than the width.
    pub slot_types: Vec<(Varnode, ValType)>,
}

fn register(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

pub fn local_register(index: usize, t: ValType) -> Varnode {
    register(LOCAL_BASE + 8 * index as u64, t.bytes())
}

pub fn result_register(index: usize, t: ValType) -> Varnode {
    register(RESULT_BASE + 8 * index as u64, t.bytes())
}

pub fn stack_slot(depth: usize, t: ValType) -> Varnode {
    let lane = if t == ValType::I64 { 8 } else { 0 };
    register(STACK_BASE + 16 * depth as u64 + lane, t.bytes())
}

pub fn stack_pointer() -> Varnode {
    register(STACK_POINTER, 8)
}

fn constant(value: u64, size: u32) -> Varnode {
    Varnode::constant(value as i64, size)
}

/// A block under construction. Its position in the final layout is decided
/// when it is opened (or at the end, for blocks only ever jumped to).
#[derive(Default)]
struct Draft {
    ops: Vec<PcodeOp>,
    /// Ends in `BRANCH` or `RETURN`. A block ending in `CBRANCH` is not
    /// terminated: it falls through, to the next block in layout order.
    terminated: bool,
    /// Where control goes when the block ends without a terminator.
    falls_to: Option<usize>,
}

struct Frame {
    kind: FrameKind,
    /// Draft index of the label: the block after a `block`/`if`, the header
    /// of a `loop`.
    label: usize,
    label_types: Vec<ValType>,
    results: Vec<ValType>,
    /// Stack height below the frame's parameters.
    height: usize,
    /// The static stack below the frame's parameters, restored when the
    /// frame ends (a branch out of the frame rearranges the stack it sees).
    below: Vec<ValType>,
    /// Some branch targets the label.
    targeted: bool,
}

struct Elaborator<'a> {
    function: &'a StackFunction,
    storage: StackStorage,
    locals: Vec<ValType>,
    drafts: Vec<Draft>,
    order: Vec<usize>,
    /// The block being written; `None` where control cannot reach.
    current: Option<usize>,
    /// Static types on the operand stack.
    stack: Vec<ValType>,
    frames: Vec<Frame>,
    next_unique: u64,
    trap: Option<usize>,
    slot_types: Vec<(Varnode, ValType)>,
}

impl Elaborator<'_> {
    fn new_draft(&mut self) -> usize {
        self.drafts.push(Draft::default());
        self.drafts.len() - 1
    }

    /// Make `draft` the block being written, placing it next in layout.
    /// Control falls into it from the current block, if there is one.
    fn open(&mut self, draft: usize) {
        if let Some(current) = self.current
            && !self.drafts[current].terminated
        {
            self.drafts[current].falls_to = Some(draft);
        }
        debug_assert!(!self.order.contains(&draft), "a block is opened once");
        self.order.push(draft);
        self.current = Some(draft);
    }

    fn open_fresh(&mut self) {
        let draft = self.new_draft();
        self.open(draft);
    }

    fn emit(&mut self, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) {
        let current = self.current.expect("emitting into reachable code");
        self.drafts[current].ops.push(PcodeOp {
            seq_num: 0,
            opcode,
            address: 0,
            output,
            inputs,
            asm_mnemonic: None,
        });
    }

    fn set(&mut self, output: Varnode, opcode: PcodeOpcode, inputs: Vec<Varnode>) {
        self.emit(opcode, Some(output), inputs);
    }

    fn copy(&mut self, output: Varnode, input: Varnode) {
        if output != input {
            self.set(output, PcodeOpcode::Copy, vec![input]);
        }
    }

    /// A branch target: the draft's address is fixed at layout, so the
    /// varnode carries the draft index and is patched then.
    fn target(draft: usize) -> Varnode {
        Varnode {
            space_id: RAM_SPACE,
            offset: draft as u64,
            size: 8,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn terminate(&mut self, opcode: PcodeOpcode, inputs: Vec<Varnode>) {
        self.emit(opcode, None, inputs);
        let current = self.current.expect("reachable");
        self.drafts[current].terminated = opcode != PcodeOpcode::CBranch;
    }

    fn branch(&mut self, draft: usize) {
        self.terminate(PcodeOpcode::Branch, vec![Self::target(draft)]);
        self.current = None;
    }

    /// Jump to `draft` when `condition` (one byte) is non-zero; otherwise
    /// continue in a fresh block placed right after.
    fn branch_if(&mut self, draft: usize, condition: Varnode) {
        self.terminate(PcodeOpcode::CBranch, vec![Self::target(draft), condition]);
        self.open_fresh();
    }

    fn unique(&mut self, size: u32) -> Varnode {
        let offset = self.next_unique;
        self.next_unique += 16;
        Varnode {
            space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn trap_block(&mut self) -> usize {
        if let Some(trap) = self.trap {
            return trap;
        }
        let trap = self.new_draft();
        self.drafts[trap].ops = vec![
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::CallOther,
                address: 0,
                output: None,
                inputs: vec![Varnode::constant(TRAP_USEROP, 4)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::Return,
                address: 0,
                output: None,
                inputs: vec![],
                asm_mnemonic: None,
            },
        ];
        self.drafts[trap].terminated = true;
        self.trap = Some(trap);
        trap
    }

    fn trap_if(&mut self, condition: Varnode) {
        let trap = self.trap_block();
        self.branch_if(trap, condition);
    }

    // ----------------------------------------------------- stack access

    /// The storage of the value at `depth` in typed mode.
    fn slot(&mut self, depth: usize, t: ValType) -> Varnode {
        let slot = stack_slot(depth, t);
        if !self.slot_types.iter().any(|(v, _)| *v == slot) {
            self.slot_types.push((slot.clone(), t));
        }
        slot
    }

    fn adjust_stack_pointer(&mut self, cells: i64) {
        if cells != 0 {
            let sp = stack_pointer();
            self.set(
                sp.clone(),
                PcodeOpcode::IntAdd,
                vec![sp, Varnode::constant(8 * cells, 8)],
            );
        }
    }

    /// Pop the top `types.len()` values, returning varnodes that hold them
    /// (first = deepest). In typed mode these are the slots themselves.
    fn pop_values(&mut self, count: usize) -> Vec<Varnode> {
        let base = self.stack.len() - count;
        let types: Vec<ValType> = self.stack.drain(base..).collect();
        match self.storage {
            StackStorage::Typed => types
                .iter()
                .enumerate()
                .map(|(i, &t)| self.slot(base + i, t))
                .collect(),
            StackStorage::Memory => {
                let mut values = vec![None; count];
                for (i, &t) in types.iter().enumerate().rev() {
                    let value = self.unique(t.bytes());
                    self.set(
                        value.clone(),
                        PcodeOpcode::Load,
                        vec![constant(RAM_SPACE, 8), stack_pointer()],
                    );
                    self.adjust_stack_pointer(1);
                    values[i] = Some(value);
                }
                values.into_iter().map(Option::unwrap).collect()
            }
        }
    }

    /// Where the next pushed value of type `t` is computed.
    fn push_place(&mut self, t: ValType) -> Varnode {
        match self.storage {
            StackStorage::Typed => {
                let depth = self.stack.len();
                self.slot(depth, t)
            }
            StackStorage::Memory => self.unique(t.bytes()),
        }
    }

    /// Commit a value computed into `place` as the new top of stack.
    fn push(&mut self, place: Varnode, t: ValType) {
        if self.storage == StackStorage::Memory {
            self.adjust_stack_pointer(-1);
            self.emit(
                PcodeOpcode::Store,
                None,
                vec![constant(RAM_SPACE, 8), stack_pointer(), place],
            );
        }
        self.stack.push(t);
    }

    /// Move the top `count` values down so that they start at `height`.
    fn move_top_to(&mut self, count: usize, height: usize) {
        let from = self.stack.len() - count;
        if from == height {
            return;
        }
        match self.storage {
            StackStorage::Typed => {
                for i in 0..count {
                    let t = self.stack[from + i];
                    let source = self.slot(from + i, t);
                    let dest = self.slot(height + i, t);
                    self.copy(dest, source);
                }
                let moved: Vec<ValType> = self.stack.drain(from..).collect();
                self.stack.truncate(height);
                self.stack.extend(moved);
            }
            StackStorage::Memory => {
                let types: Vec<ValType> = self.stack[from..].to_vec();
                let values = self.pop_values(count);
                self.adjust_stack_pointer((from - height) as i64);
                self.stack.truncate(height);
                for (value, t) in values.into_iter().zip(types) {
                    self.push(value, t);
                }
            }
        }
    }

    // ------------------------------------------------------ instructions

    fn local(&self, index: u32) -> (Varnode, ValType) {
        let t = self.locals[index as usize];
        (local_register(index as usize, t), t)
    }

    fn body(&mut self, body: &[Instr]) {
        for instr in body {
            if self.current.is_none() {
                // The rest of this body cannot be reached.
                break;
            }
            self.instr(instr);
        }
    }

    fn nonzero(&mut self, value: Varnode) -> Varnode {
        let flag = self.unique(1);
        let zero = constant(0, value.size);
        self.set(flag.clone(), PcodeOpcode::IntNotEqual, vec![value, zero]);
        flag
    }

    fn boolean_to_i32(&mut self, opcode: PcodeOpcode, inputs: Vec<Varnode>) {
        let flag = self.unique(1);
        self.set(flag.clone(), opcode, inputs);
        let out = self.push_place(ValType::I32);
        self.set(out.clone(), PcodeOpcode::IntZExt, vec![flag]);
        self.push(out, ValType::I32);
    }

    fn binary(&mut self, t: ValType, op: BinOp) {
        let operands = self.pop_values(2);
        let (a, b) = (operands[0].clone(), operands[1].clone());
        let size = t.bytes();
        if matches!(op, BinOp::DivS | BinOp::DivU | BinOp::RemS | BinOp::RemU) {
            let zero = self.unique(1);
            self.set(
                zero.clone(),
                PcodeOpcode::IntEqual,
                vec![b.clone(), constant(0, size)],
            );
            self.trap_if(zero);
        }
        if op == BinOp::DivS {
            let min = 1u64 << (t.bits() - 1);
            let is_min = self.unique(1);
            self.set(
                is_min.clone(),
                PcodeOpcode::IntEqual,
                vec![a.clone(), constant(min, size)],
            );
            let is_minus_one = self.unique(1);
            self.set(
                is_minus_one.clone(),
                PcodeOpcode::IntEqual,
                vec![b.clone(), constant(t.wrap(u64::MAX), size)],
            );
            let overflow = self.unique(1);
            self.set(
                overflow.clone(),
                PcodeOpcode::BoolAnd,
                vec![is_min, is_minus_one],
            );
            self.trap_if(overflow);
        }
        let b = if matches!(op, BinOp::Shl | BinOp::ShrS | BinOp::ShrU) {
            let count = self.unique(size);
            self.set(
                count.clone(),
                PcodeOpcode::IntAnd,
                vec![b, constant(u64::from(t.bits() - 1), size)],
            );
            count
        } else {
            b
        };
        let opcode = match op {
            BinOp::Add => PcodeOpcode::IntAdd,
            BinOp::Sub => PcodeOpcode::IntSub,
            BinOp::Mul => PcodeOpcode::IntMult,
            BinOp::DivS => PcodeOpcode::IntSDiv,
            BinOp::DivU => PcodeOpcode::IntDiv,
            BinOp::RemS => PcodeOpcode::IntSRem,
            BinOp::RemU => PcodeOpcode::IntRem,
            BinOp::And => PcodeOpcode::IntAnd,
            BinOp::Or => PcodeOpcode::IntOr,
            BinOp::Xor => PcodeOpcode::IntXor,
            BinOp::Shl => PcodeOpcode::IntLeft,
            BinOp::ShrS => PcodeOpcode::IntSRight,
            BinOp::ShrU => PcodeOpcode::IntRight,
        };
        let out = self.push_place(t);
        self.set(out.clone(), opcode, vec![a, b]);
        self.push(out, t);
    }

    fn compare(&mut self, op: RelOp) {
        let operands = self.pop_values(2);
        let (a, b) = (operands[0].clone(), operands[1].clone());
        // `a > b` is `b < a`, `a >= b` is `b <= a`.
        let (opcode, inputs) = match op {
            RelOp::Eq => (PcodeOpcode::IntEqual, vec![a, b]),
            RelOp::Ne => (PcodeOpcode::IntNotEqual, vec![a, b]),
            RelOp::LtS => (PcodeOpcode::IntSLess, vec![a, b]),
            RelOp::LtU => (PcodeOpcode::IntLess, vec![a, b]),
            RelOp::GtS => (PcodeOpcode::IntSLess, vec![b, a]),
            RelOp::GtU => (PcodeOpcode::IntLess, vec![b, a]),
            RelOp::LeS => (PcodeOpcode::IntSLessEqual, vec![a, b]),
            RelOp::LeU => (PcodeOpcode::IntLessEqual, vec![a, b]),
            RelOp::GeS => (PcodeOpcode::IntSLessEqual, vec![b, a]),
            RelOp::GeU => (PcodeOpcode::IntLessEqual, vec![b, a]),
        };
        self.boolean_to_i32(opcode, inputs);
    }

    fn instr(&mut self, instr: &Instr) {
        match instr {
            Instr::Const(t, value) => {
                let out = self.push_place(*t);
                self.copy(out.clone(), constant(t.wrap(*value), t.bytes()));
                self.push(out, *t);
            }
            Instr::LocalGet(index) => {
                let (local, t) = self.local(*index);
                match self.storage {
                    StackStorage::Typed => {
                        let out = self.push_place(t);
                        self.copy(out.clone(), local);
                        self.push(out, t);
                    }
                    // A store straight from the local, as a SLEIGH spec
                    // would write it.
                    StackStorage::Memory => self.push(local, t),
                }
            }
            Instr::LocalSet(index) | Instr::LocalTee(index) => {
                let (local, t) = self.local(*index);
                let value = self.pop_values(1).remove(0);
                self.copy(local.clone(), value.clone());
                if matches!(instr, Instr::LocalTee(_)) {
                    match self.storage {
                        // The slot still holds the value.
                        StackStorage::Typed => self.stack.push(t),
                        StackStorage::Memory => self.push(local, t),
                    }
                }
            }
            Instr::Drop => match self.storage {
                StackStorage::Typed => {
                    self.stack.pop();
                }
                StackStorage::Memory => {
                    self.stack.pop();
                    self.adjust_stack_pointer(1);
                }
            },
            Instr::Select => {
                let t = self.stack[self.stack.len() - 2];
                let operands = self.pop_values(3);
                let (first, second, condition) = (
                    operands[0].clone(),
                    operands[1].clone(),
                    operands[2].clone(),
                );
                let out = self.push_place(t);
                let join = self.new_draft();
                self.copy(out.clone(), first);
                let keep = self.nonzero(condition);
                self.branch_if(join, keep);
                self.copy(out.clone(), second);
                self.open(join);
                self.push(out, t);
            }
            Instr::Eqz(t) => {
                let value = self.pop_values(1).remove(0);
                self.boolean_to_i32(PcodeOpcode::IntEqual, vec![value, constant(0, t.bytes())]);
            }
            Instr::Binary(t, op) => self.binary(*t, *op),
            Instr::Compare(_, op) => self.compare(*op),
            Instr::Convert(conversion) => {
                let value = self.pop_values(1).remove(0);
                let (_, to) = conversion.from_to();
                let out = self.push_place(to);
                match conversion {
                    Conversion::WrapI64 => self.set(
                        out.clone(),
                        PcodeOpcode::SubPiece,
                        vec![value, constant(0, 4)],
                    ),
                    Conversion::ExtendI32S => {
                        self.set(out.clone(), PcodeOpcode::IntSExt, vec![value]);
                    }
                    Conversion::ExtendI32U => {
                        self.set(out.clone(), PcodeOpcode::IntZExt, vec![value]);
                    }
                }
                self.push(out, to);
            }
            Instr::Block(block, body) => {
                let height = self.stack.len() - block.params.len();
                let label = self.new_draft();
                self.frames.push(Frame {
                    kind: FrameKind::Block,
                    label,
                    label_types: block.results.clone(),
                    results: block.results.clone(),
                    height,
                    below: self.stack[..height].to_vec(),
                    targeted: false,
                });
                self.body(body);
                self.end_frame();
            }
            Instr::Loop(block, body) => {
                let height = self.stack.len() - block.params.len();
                let header = self.new_draft();
                self.open(header);
                self.frames.push(Frame {
                    kind: FrameKind::Loop,
                    label: header,
                    label_types: block.params.clone(),
                    results: block.results.clone(),
                    height,
                    below: self.stack[..height].to_vec(),
                    targeted: false,
                });
                self.body(body);
                self.end_frame();
            }
            Instr::If(block, then_body, else_body) => {
                let condition = self.pop_values(1).remove(0);
                let height = self.stack.len() - block.params.len();
                let entry_stack = self.stack.clone();
                let label = self.new_draft();
                let else_draft = self.new_draft();
                let zero = self.unique(1);
                self.set(
                    zero.clone(),
                    PcodeOpcode::IntEqual,
                    vec![condition, constant(0, 4)],
                );
                self.branch_if(else_draft, zero);
                self.frames.push(Frame {
                    kind: FrameKind::If,
                    label,
                    label_types: block.results.clone(),
                    results: block.results.clone(),
                    height,
                    below: self.stack[..height].to_vec(),
                    targeted: false,
                });
                self.body(then_body);
                if self.current.is_some() {
                    self.branch(label);
                    self.frames.last_mut().expect("open").targeted = true;
                }
                // The else arm starts from the stack the `if` saw.
                self.stack = entry_stack;
                self.open(else_draft);
                self.body(else_body);
                self.end_frame();
            }
            Instr::Br(depth) => {
                self.branch_to(*depth);
                self.current = None;
            }
            Instr::BrIf(depth) => {
                let condition = self.pop_values(1).remove(0);
                let flag = self.nonzero(condition);
                let frame = &self.frames[self.frames.len() - 1 - *depth as usize];
                let (label, height, arity) = (frame.label, frame.height, frame.label_types.len());
                let index = self.frames.len() - 1 - *depth as usize;
                self.frames[index].targeted = true;
                if self.stack.len() - arity == height {
                    self.branch_if(label, flag);
                } else {
                    // Values have to move only on the taken path: skip the
                    // move when the condition is false.
                    let skip = self.new_draft();
                    let zero = self.unique(1);
                    self.set(zero.clone(), PcodeOpcode::BoolNegate, vec![flag]);
                    self.branch_if(skip, zero);
                    let saved = self.stack.clone();
                    self.move_top_to(arity, height);
                    self.branch(label);
                    self.stack = saved;
                    self.open(skip);
                }
            }
            Instr::Return => {
                self.return_values();
            }
            Instr::Unreachable => {
                let trap = self.trap_block();
                self.branch(trap);
            }
        }
    }

    /// Move the label's values into place and jump to label `depth`.
    fn branch_to(&mut self, depth: u32) {
        let index = self.frames.len() - 1 - depth as usize;
        let (label, height, arity) = {
            let frame = &self.frames[index];
            (frame.label, frame.height, frame.label_types.len())
        };
        self.frames[index].targeted = true;
        self.move_top_to(arity, height);
        self.branch(label);
    }

    fn return_values(&mut self) {
        let results = self.function.results.clone();
        let values = self.pop_values(results.len());
        for (j, (value, t)) in values.into_iter().zip(&results).enumerate() {
            self.copy(result_register(j, *t), value);
        }
        self.terminate(PcodeOpcode::Return, vec![]);
        self.current = None;
    }

    /// Close the innermost frame: continue after it with its results on the
    /// stack, or mark what follows unreachable.
    fn end_frame(&mut self) {
        let frame = self.frames.pop().expect("open");
        debug_assert_eq!(frame.below.len(), frame.height);
        self.stack = frame.below;
        self.stack.extend(frame.results.iter().copied());
        match frame.kind {
            FrameKind::Loop => {
                // Control leaves a loop only by falling off its end.
            }
            FrameKind::Block | FrameKind::If => {
                if self.current.is_some() || frame.targeted {
                    self.open(frame.label);
                } else {
                    self.current = None;
                }
            }
            FrameKind::Function => unreachable!("the function frame is closed by `finish`"),
        }
    }

    fn finish(mut self) -> Elaboration {
        let locals = self.locals.clone();
        let function = self.function;
        // Zero the locals that are not parameters, then run the body. The
        // body is a frame of its own: a branch to it returns.
        let entry = self.new_draft();
        self.open(entry);
        for (index, &t) in locals.iter().enumerate().skip(function.params.len()) {
            self.copy(local_register(index, t), constant(0, t.bytes()));
        }
        let exit = self.new_draft();
        self.frames.push(Frame {
            kind: FrameKind::Function,
            label: exit,
            label_types: function.results.clone(),
            results: function.results.clone(),
            height: 0,
            below: Vec::new(),
            targeted: false,
        });
        self.body(&function.body);
        let frame = self.frames.pop().expect("the function frame");
        if self.current.is_some() || frame.targeted {
            self.stack = function.results.clone();
            self.open(exit);
            self.return_values();
        }

        // Layout: opened blocks in the order they were opened, then blocks
        // only ever jumped to (the trap block).
        let mut order = self.order.clone();
        for draft in 0..self.drafts.len() {
            if !order.contains(&draft) && !self.drafts[draft].ops.is_empty() {
                order.push(draft);
            }
        }
        let mut position = vec![usize::MAX; self.drafts.len()];
        for (at, &draft) in order.iter().enumerate() {
            position[draft] = at;
        }
        let address = |at: usize| BLOCK_BASE + BLOCK_STRIDE * at as u64;
        let mut blocks = Vec::with_capacity(order.len());
        for (at, &draft) in order.iter().enumerate() {
            let mut ops = std::mem::take(&mut self.drafts[draft].ops);
            let last = ops.last().map(|op| op.opcode);
            let next = order.get(at + 1).copied();
            match last {
                Some(PcodeOpcode::CBranch) => {
                    assert_eq!(
                        self.drafts[draft].falls_to, next,
                        "a conditional branch falls through to the next block"
                    );
                }
                Some(PcodeOpcode::Branch | PcodeOpcode::Return) => {}
                _ => {
                    let successor = self.drafts[draft]
                        .falls_to
                        .expect("an open block ends by falling into another");
                    if Some(successor) != next {
                        ops.push(PcodeOp {
                            seq_num: 0,
                            opcode: PcodeOpcode::Branch,
                            address: 0,
                            output: None,
                            inputs: vec![Self::target(successor)],
                            asm_mnemonic: None,
                        });
                    }
                }
            }
            for (seq, op) in ops.iter_mut().enumerate() {
                op.seq_num = seq as u32;
                op.address = address(at);
                if matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
                    let draft_target = op.inputs[0].offset as usize;
                    op.inputs[0].offset = address(position[draft_target]);
                }
            }
            blocks.push(PcodeBasicBlock {
                index: at as u32,
                start_address: address(at),
                successors: vec![],
                ops,
            });
        }
        let function = PcodeFunction { blocks };
        debug_assert!(function.validate().is_ok(), "{function:?}");
        Elaboration {
            function,
            layout: ElaboratedLayout {
                locals: locals
                    .iter()
                    .enumerate()
                    .map(|(i, &t)| local_register(i, t))
                    .collect(),
                results: self
                    .function
                    .results
                    .iter()
                    .enumerate()
                    .map(|(j, &t)| result_register(j, t))
                    .collect(),
                stack_pointer: (self.storage == StackStorage::Memory).then(stack_pointer),
            },
            slot_types: self.slot_types,
        }
    }
}

/// Validate `function` and elaborate it to p-code with the stack in
/// `storage`.
pub fn elaborate(
    function: &StackFunction,
    storage: StackStorage,
) -> Result<Elaboration, ValidationError> {
    validate(function)?;
    let elaborator = Elaborator {
        function,
        storage,
        locals: function.local_types(),
        drafts: Vec::new(),
        order: Vec::new(),
        current: None,
        stack: Vec::new(),
        frames: Vec::new(),
        next_unique: 0x10_0000,
        trap: None,
        slot_types: Vec::new(),
    };
    Ok(elaborator.finish())
}
