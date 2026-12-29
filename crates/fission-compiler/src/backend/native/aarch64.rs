//! AArch64 (A64) encoder, AAPCS64.

use super::asm::{Alu, Assembler, Cmp, CodeBuffer, Label, Pending, Reg};

const T0: u32 = 9;
const T1: u32 = 10;
const T2: u32 = 11;
/// Address scratch of large stack offsets (`IP1`).
const SCRATCH: u32 = 17;
const LR: u32 = 30;
/// `SP` as a base register, `XZR` as an operand.
const SP: u32 = 31;
const XZR: u32 = 31;

const B: u32 = 0x1400_0000;
const BL: u32 = 0x9400_0000;
const CBZ: u32 = 0xB400_0000;
const CBNZ: u32 = 0xB500_0000;
const BLR: u32 = 0xD63F_0000;
const RET: u32 = 0xD65F_03C0;
const BRK: u32 = 0xD420_0020;
const ADRP: u32 = 0x9000_0000;
const ADD_IMMEDIATE: u32 = 0x9100_0000;
const SUB_IMMEDIATE: u32 = 0xD100_0000;
/// `ADD`/`SUB` with an extended register operand, which accept `SP`.
const ADD_EXTENDED: u32 = 0x8B20_6000;
const SUB_EXTENDED: u32 = 0xCB20_6000;
const LDR: u32 = 0xF940_0000;
const STR: u32 = 0xF900_0000;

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

fn three(base: u32, rd: u32, rn: u32, rm: u32) -> u32 {
    base | rm << 16 | rn << 5 | rd
}

#[derive(Default)]
pub(super) struct Aarch64 {
    code: CodeBuffer,
}

impl Aarch64 {
    fn emit(&mut self, word: u32) {
        self.code.emit(word);
    }

    fn mov(&mut self, rd: u32, rm: u32) {
        self.emit(three(0xAA00_0000, rd, XZR, rm));
    }

    fn move_wide(&mut self, rd: u32, value: u64) {
        const MOVZ: u32 = 0xD280_0000;
        const MOVK: u32 = 0xF280_0000;
        let mut opcode = MOVZ;
        for half in 0..4 {
            let bits = (value >> (16 * half) & 0xFFFF) as u32;
            if bits != 0 {
                self.emit(opcode | half << 21 | bits << 5 | rd);
                opcode = MOVK;
            }
        }
        if value == 0 {
            self.emit(MOVZ | rd);
        }
    }

    /// `LDR`/`STR` of a doubleword at `sp + offset`.
    fn stack_access(&mut self, opcode: u32, rt: u32, offset: u64) {
        if offset % 8 == 0 && offset / 8 < 4096 {
            self.emit(opcode | (offset as u32 / 8) << 10 | SP << 5 | rt);
        } else {
            self.move_wide(SCRATCH, offset);
            self.emit(three(ADD_EXTENDED, SCRATCH, SP, SCRATCH));
            self.emit(opcode | SCRATCH << 5 | rt);
        }
    }

    fn move_stack_pointer(&mut self, immediate: u32, extended: u32, amount: u64) {
        if amount < 4096 {
            self.emit(immediate | (amount as u32) << 10 | SP << 5 | SP);
        } else {
            self.move_wide(SCRATCH, amount);
            self.emit(three(extended, SP, SP, SCRATCH));
        }
    }

    /// `SBFM`/`UBFM rd, rn, #0, #(bits - 1)`.
    fn extend_field(&mut self, rd: u32, rn: u32, bits: u32, signed: bool) {
        let opcode = if signed { 0x9340_0000 } else { 0xD340_0000 };
        self.emit(opcode | (bits - 1) << 10 | rn << 5 | rd);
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
            self.emit(ADD_IMMEDIATE | (offset as u32) << 10 | SP << 5 | rd);
        } else {
            self.move_wide(rd, offset);
            self.emit(three(ADD_EXTENDED, rd, SP, rd));
        }
    }

    fn load(&mut self, rd: Reg, base: Reg, bytes: u32, signed: bool) {
        let opcode = match (bytes, signed) {
            (1, false) => 0x3940_0000,
            (1, true) => 0x3980_0000,
            (2, false) => 0x7940_0000,
            (2, true) => 0x7980_0000,
            (4, false) => 0xB940_0000,
            (4, true) => 0xB980_0000,
            _ => LDR,
        };
        self.emit(opcode | number(base) << 5 | number(rd));
    }

    fn store(&mut self, rs: Reg, base: Reg, bytes: u32) {
        let opcode = match bytes {
            1 => 0x3900_0000,
            2 => 0x7900_0000,
            4 => 0xB900_0000,
            _ => STR,
        };
        self.emit(opcode | number(base) << 5 | number(rs));
    }

    fn extend(&mut self, rd: Reg, rs: Reg, bits: u32, signed: bool) {
        if bits == 64 {
            self.mov(number(rd), number(rs));
        } else {
            self.extend_field(number(rd), number(rs), bits, signed);
        }
    }

    fn alu(&mut self, op: Alu, rd: Reg, lhs: Reg, rhs: Reg) {
        let base = match op {
            Alu::Add => 0x8B00_0000,
            Alu::Sub => 0xCB00_0000,
            Alu::And => 0x8A00_0000,
            Alu::Or => 0xAA00_0000,
            Alu::Xor => 0xCA00_0000,
            Alu::Shl => 0x9AC0_2000,
            Alu::Shr => 0x9AC0_2400,
            Alu::Sar => 0x9AC0_2800,
        };
        self.emit(three(base, number(rd), number(lhs), number(rhs)));
    }

    fn multiply(&mut self, rd: Reg, lhs: Reg, rhs: Reg) {
        // MADD rd, lhs, rhs, XZR
        self.emit(three(
            0x9B00_0000 | XZR << 10,
            number(rd),
            number(lhs),
            number(rhs),
        ));
    }

    fn multiply_constant(&mut self, rd: Reg, rs: Reg, factor: u64) {
        self.move_wide(SCRATCH, factor);
        self.emit(three(
            0x9B00_0000 | XZR << 10,
            number(rd),
            number(rs),
            SCRATCH,
        ));
    }

    fn divide(&mut self, rd: Reg, lhs: Reg, rhs: Reg, signed: bool, remainder: bool) {
        let opcode = if signed { 0x9AC0_0C00 } else { 0x9AC0_0800 };
        let (rd, lhs, rhs) = (number(rd), number(lhs), number(rhs));
        if remainder {
            self.emit(three(opcode, SCRATCH, lhs, rhs));
            // MSUB rd, quotient, rhs, lhs
            self.emit(three(0x9B00_8000 | lhs << 10, rd, SCRATCH, rhs));
        } else {
            self.emit(three(opcode, rd, lhs, rhs));
        }
    }

    fn compare(&mut self, cmp: Cmp, rd: Reg, lhs: Reg, rhs: Reg) {
        // SUBS XZR, lhs, rhs
        self.emit(three(0xEB00_0000, XZR, number(lhs), number(rhs)));
        let condition: u32 = match cmp {
            Cmp::Eq => 0,
            Cmp::Ne => 1,
            Cmp::Lt => 11,
            Cmp::Ltu => 3,
            Cmp::Le => 13,
            Cmp::Leu => 9,
        };
        // CSET rd, cond is CSINC rd, XZR, XZR, !cond
        self.emit(0x9A9F_07E0 | (condition ^ 1) << 12 | number(rd));
    }

    fn jump(&mut self, label: Label) {
        self.code.emit_branch(Pending::Word(B), label);
    }

    // `CBZ`/`CBNZ` reach ±1 MiB, so they only ever skip a `B`.
    fn branch_if_zero(&mut self, reg: Reg, label: Label) {
        self.emit(CBNZ | 2 << 5 | number(reg));
        self.jump(label);
    }

    fn branch_if_nonzero(&mut self, reg: Reg, label: Label) {
        self.emit(CBZ | 2 << 5 | number(reg));
        self.jump(label);
    }

    fn trap(&mut self) {
        self.emit(BRK);
    }

    fn call(&mut self, symbol: &str) {
        self.code.relocate(R_AARCH64_CALL26, symbol);
        self.emit(BL);
    }

    fn call_register(&mut self, reg: Reg) {
        self.emit(BLR | number(reg) << 5);
    }

    fn symbol_address(&mut self, rd: Reg, symbol: &str) {
        let rd = number(rd);
        self.code.relocate(R_AARCH64_ADR_PREL_PG_HI21, symbol);
        self.emit(ADRP | rd);
        self.code.relocate(R_AARCH64_ADD_ABS_LO12_NC, symbol);
        self.emit(ADD_IMMEDIATE | rd << 5 | rd);
    }

    fn prologue(&mut self, frame: u64) {
        self.move_stack_pointer(SUB_IMMEDIATE, SUB_EXTENDED, frame);
        self.stack_access(STR, LR, frame - 8);
    }

    fn epilogue(&mut self, frame: u64) {
        self.stack_access(LDR, LR, frame - 8);
        self.move_stack_pointer(ADD_IMMEDIATE, ADD_EXTENDED, frame);
        self.emit(RET);
    }

    fn finish(mut self) -> Result<CodeBuffer, String> {
        self.code.resolve(|pending, address, target| {
            let Pending::Word(word) = pending else {
                return Err(format!("no branch word at {address:#x}"));
            };
            let distance = target as i64 - address as i64;
            (-(1 << 27)..1 << 27)
                .contains(&distance)
                .then(|| word | (distance >> 2) as u32 & 0x03FF_FFFF)
                .ok_or_else(|| format!("branch at {address:#x} is out of range"))
        })?;
        Ok(self.code)
    }
}
