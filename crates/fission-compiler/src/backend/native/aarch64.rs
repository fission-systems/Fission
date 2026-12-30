//! AArch64 (A64) encoder, AAPCS64. An instruction is chosen by its form
//! (`declared/aarch64.rs`), which is one width, one halfword shift and one
//! addressing mode.

use fission_sleigh::runtime::Operand;

use super::asm::{Alu, Assembler, Cmp, CodeBuffer, Label, Pending, Reg};
use super::declared::A64;
use super::target::AARCH64;

const T0: u32 = 9;
const T1: u32 = 10;
const T2: u32 = 11;
/// Address scratch of large stack offsets (`IP1`).
const SCRATCH: u32 = 17;
const LR: u32 = 30;

/// The forms of a doubleword load or store: without an offset, and with one.
const LOAD_DOUBLE: [A64; 2] = [A64::LdrX, A64::LdrXImm];
const STORE_DOUBLE: [A64; 2] = [A64::StrX, A64::StrXImm];
/// The forms that move the stack pointer: by an immediate, and by a register.
const RAISE_STACK: [A64; 2] = [A64::AddImm, A64::AddSpBase];
const LOWER_STACK: [A64; 2] = [A64::SubImm, A64::SubSpBase];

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
    // An operand holds a signed number, and the domains are declared that way.
    Operand::Immediate(value as i64)
}

pub(super) struct Aarch64 {
    code: CodeBuffer,
}

impl Aarch64 {
    pub(super) fn new() -> Self {
        Self {
            code: CodeBuffer::default(),
        }
    }

    fn emit(&mut self, form: A64, operands: &[Operand]) {
        let word = AARCH64.word(form as usize, operands, self.code.offset());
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
                let form = match shift {
                    0 => A64::MovHw0,
                    16 => A64::MovHw1,
                    32 => A64::MovHw2,
                    _ => A64::MovHw3,
                };
                self.emit(form, &[x(rd), immediate(halfword << shift)]);
                first = false;
            } else {
                // A later halfword is never the lowest one.
                let form = match shift {
                    16 => A64::MovkLsl16,
                    32 => A64::MovkLsl32,
                    _ => A64::MovkLsl48,
                };
                self.emit(form, &[x(rd), immediate(halfword)]);
            }
        }
        if first {
            self.emit(A64::MovHw0, &[x(rd), immediate(0)]);
        }
    }

    /// `LDR`/`STR` of a doubleword at `sp + offset`.
    fn stack_access(&mut self, [plain, indexed]: [A64; 2], rt: u32, offset: u64) {
        if offset == 0 {
            self.emit(plain, &[x(rt), sp()]);
        } else if offset % 8 == 0 && offset / 8 < 4096 {
            self.emit(indexed, &[x(rt), sp(), immediate(offset)]);
        } else {
            self.move_wide(SCRATCH, offset);
            self.emit(A64::AddSpBase, &[x(SCRATCH), sp(), x(SCRATCH)]);
            self.emit(plain, &[x(rt), x(SCRATCH)]);
        }
    }

    fn move_stack_pointer(&mut self, [by_immediate, by_register]: [A64; 2], amount: u64) {
        if amount < 4096 {
            self.emit(by_immediate, &[sp(), sp(), immediate(amount)]);
        } else {
            self.move_wide(SCRATCH, amount);
            self.emit(by_register, &[sp(), sp(), x(SCRATCH)]);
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
        self.stack_access(LOAD_DOUBLE, number(rd), offset);
    }

    fn store_stack(&mut self, rs: Reg, offset: u64) {
        self.stack_access(STORE_DOUBLE, number(rs), offset);
    }

    fn stack_address(&mut self, rd: Reg, offset: u64) {
        let rd = number(rd);
        if offset < 4096 {
            self.emit(A64::AddImm, &[x(rd), sp(), immediate(offset)]);
        } else {
            self.move_wide(rd, offset);
            self.emit(A64::AddSpBase, &[x(rd), sp(), x(rd)]);
        }
    }

    fn load(&mut self, rd: Reg, base: Reg, bytes: u32, signed: bool) {
        let rd = number(rd);
        let (form, rt) = match (bytes, signed) {
            (1, false) => (A64::Ldrb, w(rd)),
            (1, true) => (A64::Ldrsb, x(rd)),
            (2, false) => (A64::Ldrh, w(rd)),
            (2, true) => (A64::Ldrsh, x(rd)),
            (4, false) => (A64::LdrW, w(rd)),
            (4, true) => (A64::Ldrsw, x(rd)),
            _ => (A64::LdrX, x(rd)),
        };
        self.emit(form, &[rt, x(number(base))]);
    }

    fn store(&mut self, rs: Reg, base: Reg, bytes: u32) {
        let rs = number(rs);
        let (form, rt) = match bytes {
            1 => (A64::Strb, w(rs)),
            2 => (A64::Strh, w(rs)),
            4 => (A64::StrW, w(rs)),
            _ => (A64::StrX, x(rs)),
        };
        self.emit(form, &[rt, x(number(base))]);
    }

    fn extend(&mut self, rd: Reg, rs: Reg, bits: u32, signed: bool) {
        let (rd, rs) = (number(rd), number(rs));
        match (bits, signed) {
            (64, _) => self.emit(A64::MovReg, &[x(rd), x(rs)]),
            (8, true) => self.emit(A64::Sxtb, &[x(rd), w(rs)]),
            (16, true) => self.emit(A64::Sxth, &[x(rd), w(rs)]),
            (32, true) => self.emit(A64::Sxtw, &[x(rd), w(rs)]),
            _ => self.emit(
                if signed { A64::Sbfx } else { A64::Ubfx },
                &[x(rd), x(rs), immediate(0), immediate(u64::from(bits))],
            ),
        }
    }

    fn alu(&mut self, op: Alu, rd: Reg, lhs: Reg, rhs: Reg) {
        let form = match op {
            Alu::Add => A64::AddShifted,
            Alu::Sub => A64::SubShifted,
            Alu::And => A64::And,
            Alu::Or => A64::Orr,
            Alu::Xor => A64::Eor,
            Alu::Shl => A64::Lsl,
            Alu::Shr => A64::Lsr,
            Alu::Sar => A64::Asr,
        };
        self.emit(form, &[x(number(rd)), x(number(lhs)), x(number(rhs))]);
    }

    fn multiply(&mut self, rd: Reg, lhs: Reg, rhs: Reg) {
        self.emit(A64::Mul, &[x(number(rd)), x(number(lhs)), x(number(rhs))]);
    }

    fn multiply_constant(&mut self, rd: Reg, rs: Reg, factor: u64) {
        self.move_wide(SCRATCH, factor);
        self.emit(A64::Mul, &[x(number(rd)), x(number(rs)), x(SCRATCH)]);
    }

    fn divide(&mut self, rd: Reg, lhs: Reg, rhs: Reg, signed: bool, remainder: bool) {
        let form = if signed { A64::Sdiv } else { A64::Udiv };
        let (rd, lhs, rhs) = (number(rd), number(lhs), number(rhs));
        if remainder {
            self.emit(form, &[x(SCRATCH), x(lhs), x(rhs)]);
            // rd = lhs - quotient * rhs
            self.emit(A64::Msub, &[x(rd), x(SCRATCH), x(rhs), x(lhs)]);
        } else {
            self.emit(form, &[x(rd), x(lhs), x(rhs)]);
        }
    }

    fn compare(&mut self, cmp: Cmp, rd: Reg, lhs: Reg, rhs: Reg) {
        self.emit(A64::Cmp, &[x(number(lhs)), x(number(rhs))]);
        let set = match cmp {
            Cmp::Eq => A64::CsetEq,
            Cmp::Ne => A64::CsetNe,
            Cmp::Lt => A64::CsetLt,
            Cmp::Ltu => A64::CsetCc,
            Cmp::Le => A64::CsetLe,
            Cmp::Leu => A64::CsetLs,
        };
        self.emit(set, &[x(number(rd))]);
    }

    fn jump(&mut self, label: Label) {
        let branch = Pending {
            form: A64::B as usize,
            operands: Vec::new(),
        };
        self.code.emit_branch(branch, label);
    }

    // `CBZ`/`CBNZ` reach ±1 MiB, so they only ever skip a `B`.
    fn branch_if_zero(&mut self, reg: Reg, label: Label) {
        let next = Operand::Address(self.code.offset() + 8);
        self.emit(A64::Cbnz, &[x(number(reg)), next]);
        self.jump(label);
    }

    fn branch_if_nonzero(&mut self, reg: Reg, label: Label) {
        let next = Operand::Address(self.code.offset() + 8);
        self.emit(A64::Cbz, &[x(number(reg)), next]);
        self.jump(label);
    }

    fn trap(&mut self) {
        self.emit(A64::Brk, &[immediate(1)]);
    }

    fn call(&mut self, symbol: &str) {
        self.code.relocate(R_AARCH64_CALL26, symbol);
        // A zero displacement, for the linker to fill in.
        let here = Operand::Address(self.code.offset());
        self.emit(A64::Bl, &[here]);
    }

    fn call_register(&mut self, reg: Reg) {
        self.emit(A64::Blr, &[x(number(reg))]);
    }

    fn symbol_address(&mut self, rd: Reg, symbol: &str) {
        let rd = number(rd);
        // Both fields stay zero for the linker: this page, and `#0`.
        self.code.relocate(R_AARCH64_ADR_PREL_PG_HI21, symbol);
        let page = Operand::Address(self.code.offset() & !0xFFF);
        self.emit(A64::Adrp, &[x(rd), page]);
        self.code.relocate(R_AARCH64_ADD_ABS_LO12_NC, symbol);
        self.emit(A64::AddImm, &[x(rd), x(rd), immediate(0)]);
    }

    fn prologue(&mut self, frame: u64) {
        self.move_stack_pointer(LOWER_STACK, frame);
        self.stack_access(STORE_DOUBLE, LR, frame - 8);
    }

    fn epilogue(&mut self, frame: u64) {
        self.stack_access(LOAD_DOUBLE, LR, frame - 8);
        self.move_stack_pointer(RAISE_STACK, frame);
        self.emit(A64::Ret, &[]);
    }

    fn finish(mut self) -> Result<CodeBuffer, String> {
        self.code
            .resolve(|branch, address, target| AARCH64.branch(branch, address, target))?;
        Ok(self.code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The recorded words (`forms.rs`) hold no value whose lowest set halfword
    /// is the third, so only this emits that form.
    #[test]
    fn a_constant_whose_lowest_halfword_is_the_third_starts_there() {
        let mut asm = Aarch64::new();
        asm.constant(Reg::T0, 0x5678_1234_0000_0000);
        let words = asm.finish().expect("both halfwords encode").words;
        // movz x9, #0x1234, lsl #32; movk x9, #0x5678, lsl #48
        assert_eq!(words, [0xd2c2_4689, 0xf2ea_cf09]);
    }
}
