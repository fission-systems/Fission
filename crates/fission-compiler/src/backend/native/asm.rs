//! The machine operations the target-independent lowering needs, and the code
//! buffer both encoders fill.

/// Registers the lowering uses. No value lives in one across two semantic ops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reg {
    T0,
    T1,
    T2,
    /// Argument register `0..8`; `Arg(0)` also carries the return value.
    Arg(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Alu {
    Add,
    Sub,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cmp {
    Eq,
    Ne,
    Lt,
    Ltu,
    Le,
    Leu,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Label(usize);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Reloc {
    pub offset: u64,
    /// ELF relocation type of the target machine.
    pub kind: u32,
    pub symbol: String,
}

/// A symbol local to `.text`: a runtime helper or a relocation anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LocalSymbol {
    pub name: String,
    pub offset: u64,
}

#[derive(Debug, Clone, Copy)]
struct Fixup {
    word: usize,
    label: Label,
}

/// Instruction words with their unresolved branches and relocations.
#[derive(Debug, Default)]
pub(super) struct CodeBuffer {
    pub words: Vec<u32>,
    labels: Vec<Option<usize>>,
    fixups: Vec<Fixup>,
    pub relocs: Vec<Reloc>,
    pub locals: Vec<LocalSymbol>,
}

impl CodeBuffer {
    pub fn offset(&self) -> u64 {
        4 * self.words.len() as u64
    }

    pub fn emit(&mut self, word: u32) {
        self.words.push(word);
    }

    pub fn label(&mut self) -> Label {
        self.labels.push(None);
        Label(self.labels.len() - 1)
    }

    pub fn bind(&mut self, label: Label) {
        self.labels[label.0] = Some(self.words.len());
    }

    /// Emit `word`, whose displacement to `label` is filled in by
    /// [`Self::resolve`].
    pub fn emit_branch(&mut self, word: u32, label: Label) {
        self.fixups.push(Fixup {
            word: self.words.len(),
            label,
        });
        self.emit(word);
    }

    pub fn relocate(&mut self, kind: u32, symbol: &str) {
        self.relocs.push(Reloc {
            offset: self.offset(),
            kind,
            symbol: symbol.to_string(),
        });
    }

    /// Patch every branch with `encode(word, byte_distance)`; `false` when a
    /// target is out of reach.
    pub fn resolve(&mut self, encode: impl Fn(u32, i64) -> Option<u32>) -> bool {
        for fixup in &self.fixups {
            let Some(target) = self.labels[fixup.label.0] else {
                return false;
            };
            let distance = 4 * (target as i64 - fixup.word as i64);
            let Some(word) = encode(self.words[fixup.word], distance) else {
                return false;
            };
            self.words[fixup.word] = word;
        }
        true
    }
}

/// One target's encoder. Stack offsets are bytes above the stack pointer.
pub(super) trait Assembler {
    const ELF_MACHINE: u16;
    const ELF_FLAGS: u32;
    /// Relocation writing a symbol's 64-bit address into data.
    const RELOC_ABS64: u32;

    fn code(&mut self) -> &mut CodeBuffer;

    fn constant(&mut self, rd: Reg, value: u64);
    fn load_stack(&mut self, rd: Reg, offset: u64);
    fn store_stack(&mut self, rs: Reg, offset: u64);
    fn stack_address(&mut self, rd: Reg, offset: u64);
    fn load(&mut self, rd: Reg, base: Reg, bytes: u32, signed: bool);
    fn store(&mut self, rs: Reg, base: Reg, bytes: u32);
    /// Sign- or zero-extend the low `bits` of `rs` to 64 bits.
    fn extend(&mut self, rd: Reg, rs: Reg, bits: u32, signed: bool);
    /// Extension the ABI requires of an argument or result beyond the
    /// normalized form.
    fn extend_for_abi(&mut self, _reg: Reg, _bits: u32) {}

    fn alu(&mut self, op: Alu, rd: Reg, lhs: Reg, rhs: Reg);
    fn multiply(&mut self, rd: Reg, lhs: Reg, rhs: Reg);
    fn multiply_constant(&mut self, rd: Reg, rs: Reg, factor: u64);
    /// Quotient or remainder; the divisor is already known to be valid.
    fn divide(&mut self, rd: Reg, lhs: Reg, rhs: Reg, signed: bool, remainder: bool);
    fn compare(&mut self, cmp: Cmp, rd: Reg, lhs: Reg, rhs: Reg);

    fn jump(&mut self, label: Label);
    fn branch_if_zero(&mut self, reg: Reg, label: Label);
    fn branch_if_nonzero(&mut self, reg: Reg, label: Label);
    fn trap(&mut self);
    fn call(&mut self, symbol: &str);
    fn call_register(&mut self, reg: Reg);
    fn symbol_address(&mut self, rd: Reg, symbol: &str);
    /// Allocate `frame` bytes and save the return address at its top.
    fn prologue(&mut self, frame: u64);
    fn epilogue(&mut self, frame: u64);

    /// Append runtime helpers that were referenced and resolve branches.
    fn finish(self) -> Option<CodeBuffer>;
}
