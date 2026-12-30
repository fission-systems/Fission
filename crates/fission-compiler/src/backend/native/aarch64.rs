//! AArch64 (A64) encoder, AAPCS64. Every instruction is asked for the way the
//! SLEIGH tables print it, which for several is an alias of its base form:
//! `MOVZ` prints as `mov` with the shifted value, `SUBS XZR` as `cmp`.

use std::sync::OnceLock;

use fission_sleigh::runtime::{Alias, Operand, Required};

use super::asm::{Alu, Assembler, Cmp, CodeBuffer, Label, Pending, Reg};
use super::sleigh::{Insn, Sleigh};

const LANGUAGE: &str = "AARCH64:LE:64:v8A";

const T0: u32 = 9;
const T1: u32 = 10;
const T2: u32 = 11;
/// Address scratch of large stack offsets (`IP1`).
const SCRATCH: u32 = 17;
const LR: u32 = 30;

/// An `add` of `#0` to or from `sp` prints as `mov`.
const MOV_FROM_ADD: Alias<'static> = Alias {
    mnemonic: "mov",
    syntax: "{0}, {1}",
    requires: &[(2, Required::Immediate(0))],
};

/// The tables do not print an offset of zero.
const fn bare(mnemonic: &'static str) -> Alias<'static> {
    Alias {
        mnemonic,
        syntax: "{0}, [{1}]",
        requires: &[(2, Required::Immediate(0))],
    }
}

const MOV: Insn = Insn::new("mov");
const MOVK: Insn = Insn::new("movk");
const ADD: Insn = Insn::new("add").or_read_as(&[MOV_FROM_ADD]);
const SUB: Insn = Insn::new("sub");
const AND: Insn = Insn::new("and");
const ORR: Insn = Insn::new("orr");
const EOR: Insn = Insn::new("eor");
const LSL: Insn = Insn::new("lsl");
const LSR: Insn = Insn::new("lsr");
const ASR: Insn = Insn::new("asr");
const MUL: Insn = Insn::new("mul");
const MSUB: Insn = Insn::new("msub");
const SDIV: Insn = Insn::new("sdiv");
const UDIV: Insn = Insn::new("udiv");
const SXTB: Insn = Insn::new("sxtb");
const SXTH: Insn = Insn::new("sxth");
const SXTW: Insn = Insn::new("sxtw");
const SBFX: Insn = Insn::new("sbfx");
const UBFX: Insn = Insn::new("ubfx");
const CMP: Insn = Insn::new("cmp");
const CSET: Insn = Insn::new("cset");
const LDR: Insn = Insn::new("ldr").or_read_as(&[bare("ldr")]);
const LDRB: Insn = Insn::new("ldrb").or_read_as(&[bare("ldrb")]);
const LDRH: Insn = Insn::new("ldrh").or_read_as(&[bare("ldrh")]);
const LDRSB: Insn = Insn::new("ldrsb").or_read_as(&[bare("ldrsb")]);
const LDRSH: Insn = Insn::new("ldrsh").or_read_as(&[bare("ldrsh")]);
const LDRSW: Insn = Insn::new("ldrsw").or_read_as(&[bare("ldrsw")]);
const STR: Insn = Insn::new("str").or_read_as(&[bare("str")]);
const STRB: Insn = Insn::new("strb").or_read_as(&[bare("strb")]);
const STRH: Insn = Insn::new("strh").or_read_as(&[bare("strh")]);
const ADRP: Insn = Insn::new("adrp");
const B: Insn = Insn::new("b");
const BL: Insn = Insn::new("bl");
const BLR: Insn = Insn::new("blr");
const CBZ: Insn = Insn::new("cbz");
const CBNZ: Insn = Insn::new("cbnz");
const RET: Insn = Insn::new("ret");
const BRK: Insn = Insn::new("brk");

const TWO: &str = "{}, {}";
const THREE: &str = "{}, {}, {}";
/// `rd, rn, #imm`.
const WITH_IMMEDIATE: &str = "{}, {}, #{}";

const R_AARCH64_ABS64: u32 = 257;
const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275;
const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277;
const R_AARCH64_CALL26: u32 = 283;

fn number(reg: Reg) -> u32 {
    match reg {
        Reg::T0 => T0,
        Reg::T1 => T1,
        Reg::T2 => T2,
        Reg::Arg(index) => u32::from(index),
    }
}

fn x(number: u32) -> Operand {
    Operand::Register(format!("x{number}"))
}

fn w(number: u32) -> Operand {
    Operand::Register(format!("w{number}"))
}

fn sp() -> Operand {
    Operand::Register("sp".to_string())
}

fn immediate(value: u64) -> Operand {
    // The encoder compares immediates modulo 2^64.
    Operand::Immediate(value as i64)
}

pub(super) struct Aarch64 {
    sleigh: &'static Sleigh,
    code: CodeBuffer,
}

impl Aarch64 {
    pub(super) fn new() -> Result<Self, String> {
        static SLEIGH: OnceLock<Result<Sleigh, String>> = OnceLock::new();
        Ok(Self {
            sleigh: Sleigh::shared(&SLEIGH, LANGUAGE)?,
            code: CodeBuffer::default(),
        })
    }

    fn emit(&mut self, insn: Insn, syntax: &str, operands: &[Operand]) {
        let word = self.sleigh.word(insn, syntax, operands, self.code.offset());
        self.code.emit_encoded(word);
    }

    /// `MOVZ` the first nonzero halfword and `MOVK` the others over it.
    fn move_wide(&mut self, rd: u32, value: u64) {
        let mut first = true;
        for shift in [0, 16, 32, 48] {
            let halfword = value >> shift & 0xFFFF;
            if halfword == 0 {
                continue;
            }
            if first {
                self.emit(MOV, "{}, #{}", &[x(rd), immediate(halfword << shift)]);
                first = false;
            } else {
                // The tables spell the shift out; it is not an operand.
                let syntax = match shift {
                    16 => "{}, #{}, LSL #16",
                    32 => "{}, #{}, LSL #32",
                    _ => "{}, #{}, LSL #48",
                };
                self.emit(MOVK, syntax, &[x(rd), immediate(halfword)]);
            }
        }
        if first {
            self.emit(MOV, "{}, #{}", &[x(rd), immediate(0)]);
        }
    }

    /// A load or store of `rt` at `base + offset`.
    fn access(&mut self, insn: Insn, rt: Operand, base: Operand, offset: u64) {
        if offset == 0 {
            self.emit(insn, "{}, [{}]", &[rt, base]);
        } else {
            self.emit(insn, "{}, [{}, #{}]", &[rt, base, immediate(offset)]);
        }
    }

    /// `LDR`/`STR` of a doubleword at `sp + offset`.
    fn stack_access(&mut self, insn: Insn, rt: u32, offset: u64) {
        if offset % 8 == 0 && offset / 8 < 4096 {
            self.access(insn, x(rt), sp(), offset);
        } else {
            self.move_wide(SCRATCH, offset);
            self.emit(ADD, THREE, &[x(SCRATCH), sp(), x(SCRATCH)]);
            self.access(insn, x(rt), x(SCRATCH), 0);
        }
    }

    fn move_stack_pointer(&mut self, insn: Insn, amount: u64) {
        if amount < 4096 {
            self.emit(insn, WITH_IMMEDIATE, &[sp(), sp(), immediate(amount)]);
        } else {
            self.move_wide(SCRATCH, amount);
            self.emit(insn, THREE, &[sp(), sp(), x(SCRATCH)]);
        }
    }
}

impl Assembler for Aarch64 {
    const ELF_MACHINE: u16 = 183;
    const ELF_FLAGS: u32 = 0;
    const RELOC_ABS64: u32 = R_AARCH64_ABS64;

    fn code(&mut self) -> &mut CodeBuffer {
        &mut self.code
    }

    fn constant(&mut self, rd: Reg, value: u64) {
        self.move_wide(number(rd), value);
    }

    fn load_stack(&mut self, rd: Reg, offset: u64) {
        self.stack_access(LDR, number(rd), offset);
    }

    fn store_stack(&mut self, rs: Reg, offset: u64) {
        self.stack_access(STR, number(rs), offset);
    }

    fn stack_address(&mut self, rd: Reg, offset: u64) {
        let rd = number(rd);
        if offset < 4096 {
            self.emit(ADD, WITH_IMMEDIATE, &[x(rd), sp(), immediate(offset)]);
        } else {
            self.move_wide(rd, offset);
            self.emit(ADD, THREE, &[x(rd), sp(), x(rd)]);
        }
    }

    fn load(&mut self, rd: Reg, base: Reg, bytes: u32, signed: bool) {
        let rd = number(rd);
        let (insn, rt) = match (bytes, signed) {
            (1, false) => (LDRB, w(rd)),
            (1, true) => (LDRSB, x(rd)),
            (2, false) => (LDRH, w(rd)),
            (2, true) => (LDRSH, x(rd)),
            (4, false) => (LDR, w(rd)),
            (4, true) => (LDRSW, x(rd)),
            _ => (LDR, x(rd)),
        };
        self.access(insn, rt, x(number(base)), 0);
    }

    fn store(&mut self, rs: Reg, base: Reg, bytes: u32) {
        let rs = number(rs);
        let (insn, rt) = match bytes {
            1 => (STRB, w(rs)),
            2 => (STRH, w(rs)),
            4 => (STR, w(rs)),
            _ => (STR, x(rs)),
        };
        self.access(insn, rt, x(number(base)), 0);
    }

    fn extend(&mut self, rd: Reg, rs: Reg, bits: u32, signed: bool) {
        let (rd, rs) = (number(rd), number(rs));
        match (bits, signed) {
            (64, _) => self.emit(MOV, TWO, &[x(rd), x(rs)]),
            (8, true) => self.emit(SXTB, TWO, &[x(rd), w(rs)]),
            (16, true) => self.emit(SXTH, TWO, &[x(rd), w(rs)]),
            (32, true) => self.emit(SXTW, TWO, &[x(rd), w(rs)]),
            _ => self.emit(
                if signed { SBFX } else { UBFX },
                "{}, {}, #{}, #{}",
                &[x(rd), x(rs), immediate(0), immediate(u64::from(bits))],
            ),
        }
    }

    fn alu(&mut self, op: Alu, rd: Reg, lhs: Reg, rhs: Reg) {
        let insn = match op {
            Alu::Add => ADD,
            Alu::Sub => SUB,
            Alu::And => AND,
            Alu::Or => ORR,
            Alu::Xor => EOR,
            Alu::Shl => LSL,
            Alu::Shr => LSR,
            Alu::Sar => ASR,
        };
        self.emit(
            insn,
            THREE,
            &[x(number(rd)), x(number(lhs)), x(number(rhs))],
        );
    }

    fn multiply(&mut self, rd: Reg, lhs: Reg, rhs: Reg) {
        self.emit(MUL, THREE, &[x(number(rd)), x(number(lhs)), x(number(rhs))]);
    }

    fn multiply_constant(&mut self, rd: Reg, rs: Reg, factor: u64) {
        self.move_wide(SCRATCH, factor);
        self.emit(MUL, THREE, &[x(number(rd)), x(number(rs)), x(SCRATCH)]);
    }

    fn divide(&mut self, rd: Reg, lhs: Reg, rhs: Reg, signed: bool, remainder: bool) {
        let insn = if signed { SDIV } else { UDIV };
        let (rd, lhs, rhs) = (number(rd), number(lhs), number(rhs));
        if remainder {
            self.emit(insn, THREE, &[x(SCRATCH), x(lhs), x(rhs)]);
            // rd = lhs - quotient * rhs
            self.emit(MSUB, "{}, {}, {}, {}", &[x(rd), x(SCRATCH), x(rhs), x(lhs)]);
        } else {
            self.emit(insn, THREE, &[x(rd), x(lhs), x(rhs)]);
        }
    }

    fn compare(&mut self, cmp: Cmp, rd: Reg, lhs: Reg, rhs: Reg) {
        self.emit(CMP, TWO, &[x(number(lhs)), x(number(rhs))]);
        // The condition is part of the syntax, not an operand.
        let syntax = match cmp {
            Cmp::Eq => "{}, eq",
            Cmp::Ne => "{}, ne",
            Cmp::Lt => "{}, lt",
            Cmp::Ltu => "{}, cc",
            Cmp::Le => "{}, le",
            Cmp::Leu => "{}, ls",
        };
        self.emit(CSET, syntax, &[x(number(rd))]);
    }

    fn jump(&mut self, label: Label) {
        let branch = Pending {
            insn: B,
            syntax: "{}",
            operands: Vec::new(),
        };
        self.code.emit_branch(branch, label);
    }

    // `CBZ`/`CBNZ` reach ±1 MiB, so they only ever skip a `B`.
    fn branch_if_zero(&mut self, reg: Reg, label: Label) {
        let next = Operand::Address(self.code.offset() + 8);
        self.emit(CBNZ, TWO, &[x(number(reg)), next]);
        self.jump(label);
    }

    fn branch_if_nonzero(&mut self, reg: Reg, label: Label) {
        let next = Operand::Address(self.code.offset() + 8);
        self.emit(CBZ, TWO, &[x(number(reg)), next]);
        self.jump(label);
    }

    fn trap(&mut self) {
        self.emit(BRK, "#{}", &[immediate(1)]);
    }

    fn call(&mut self, symbol: &str) {
        self.code.relocate(R_AARCH64_CALL26, symbol);
        // A zero displacement, for the linker to fill in.
        let here = Operand::Address(self.code.offset());
        self.emit(BL, "{}", &[here]);
    }

    fn call_register(&mut self, reg: Reg) {
        self.emit(BLR, "{}", &[x(number(reg))]);
    }

    fn symbol_address(&mut self, rd: Reg, symbol: &str) {
        let rd = number(rd);
        // Both fields stay zero for the linker: this page, and `#0`.
        self.code.relocate(R_AARCH64_ADR_PREL_PG_HI21, symbol);
        let page = Operand::Address(self.code.offset() & !0xFFF);
        self.emit(ADRP, TWO, &[x(rd), page]);
        self.code.relocate(R_AARCH64_ADD_ABS_LO12_NC, symbol);
        self.emit(ADD, WITH_IMMEDIATE, &[x(rd), x(rd), immediate(0)]);
    }

    fn prologue(&mut self, frame: u64) {
        self.move_stack_pointer(SUB, frame);
        self.stack_access(STR, LR, frame - 8);
    }

    fn epilogue(&mut self, frame: u64) {
        self.stack_access(LDR, LR, frame - 8);
        self.move_stack_pointer(ADD, frame);
        self.emit(RET, "", &[]);
    }

    fn finish(mut self) -> Result<CodeBuffer, String> {
        let sleigh = self.sleigh;
        self.code
            .resolve(|branch, address, target| sleigh.branch(branch, address, target))?;
        Ok(self.code)
    }
}
