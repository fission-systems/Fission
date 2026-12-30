//! RV64I encoder (LP64, no `M`, no compressed instructions). Multiplication by
//! a variable and every division call a helper emitted into the same object.

use super::asm::{Alu, Assembler, Cmp, CodeBuffer, Label, LocalSymbol, Reg};

const ZERO: u32 = 0;
const RA: u32 = 1;
const SP: u32 = 2;
const T0: u32 = 5;
const T1: u32 = 6;
const T2: u32 = 7;
const A0: u32 = 10;
const A1: u32 = 11;
const T3: u32 = 28;
/// Sign scratch of the signed division helper.
const T5: u32 = 30;
/// Address scratch of large stack offsets.
const T6: u32 = 31;

const OP: u32 = 0x33;
const OP_IMM: u32 = 0x13;
const OP_IMM_32: u32 = 0x1B;
const LOAD: u32 = 0x03;
const STORE: u32 = 0x23;
const BRANCH: u32 = 0x63;
const LUI: u32 = 0x37;
const AUIPC: u32 = 0x17;
const JAL: u32 = 0x6F;
const JALR: u32 = 0x67;
const EBREAK: u32 = 0x0010_0073;

const R_RISCV_64: u32 = 2;
const R_RISCV_CALL_PLT: u32 = 19;
const R_RISCV_PCREL_HI20: u32 = 23;
const R_RISCV_PCREL_LO12_I: u32 = 24;

const MULTIPLY: &str = ".Lfission_mul";
const UNSIGNED_DIVIDE: &str = ".Lfission_udivmod";
const SIGNED_DIVIDE: &str = ".Lfission_sdivmod";

fn number(reg: Reg) -> u32 {
    match reg {
        Reg::T0 => T0,
        Reg::T1 => T1,
        Reg::T2 => T2,
        Reg::Arg(index) => A0 + u32::from(index),
    }
}

fn r_type(funct7: u32, rs2: u32, rs1: u32, funct3: u32, rd: u32) -> u32 {
    funct7 << 25 | rs2 << 20 | rs1 << 15 | funct3 << 12 | rd << 7 | OP
}

fn i_type(opcode: u32, funct3: u32, rd: u32, rs1: u32, imm: i64) -> u32 {
    (imm as u32 & 0xFFF) << 20 | rs1 << 15 | funct3 << 12 | rd << 7 | opcode
}

fn s_type(funct3: u32, rs2: u32, rs1: u32, imm: i64) -> u32 {
    let imm = imm as u32;
    (imm >> 5 & 0x7F) << 25 | rs2 << 20 | rs1 << 15 | funct3 << 12 | (imm & 0x1F) << 7 | STORE
}

fn b_type(funct3: u32, rs1: u32, rs2: u32, offset: i64) -> u32 {
    let imm = offset as u32;
    (imm >> 12 & 1) << 31
        | (imm >> 5 & 0x3F) << 25
        | rs2 << 20
        | rs1 << 15
        | funct3 << 12
        | (imm >> 1 & 0xF) << 8
        | (imm >> 11 & 1) << 7
        | BRANCH
}

fn j_offset(offset: i64) -> u32 {
    let imm = offset as u32;
    (imm >> 20 & 1) << 31
        | (imm >> 1 & 0x3FF) << 21
        | (imm >> 11 & 1) << 20
        | (imm >> 12 & 0xFF) << 12
}

const BEQ: u32 = 0;
const BNE: u32 = 1;
const BLTU: u32 = 6;

#[derive(Default)]
pub(super) struct Riscv64 {
    code: CodeBuffer,
    anchors: usize,
    multiplies: bool,
    divides_unsigned: bool,
    divides_signed: bool,
}

impl Riscv64 {
    fn emit(&mut self, word: u32) {
        self.code.emit(word);
    }

    fn addi(&mut self, rd: u32, rs: u32, imm: i64) {
        self.emit(i_type(OP_IMM, 0, rd, rs, imm));
    }

    fn mv(&mut self, rd: u32, rs: u32) {
        self.addi(rd, rs, 0);
    }

    fn add(&mut self, rd: u32, a: u32, b: u32) {
        self.emit(r_type(0, b, a, 0, rd));
    }

    fn sub(&mut self, rd: u32, a: u32, b: u32) {
        self.emit(r_type(0x20, b, a, 0, rd));
    }

    fn xor(&mut self, rd: u32, a: u32, b: u32) {
        self.emit(r_type(0, b, a, 4, rd));
    }

    fn or(&mut self, rd: u32, a: u32, b: u32) {
        self.emit(r_type(0, b, a, 6, rd));
    }

    fn slli(&mut self, rd: u32, rs: u32, amount: u32) {
        self.emit(i_type(OP_IMM, 1, rd, rs, i64::from(amount)));
    }

    fn srli(&mut self, rd: u32, rs: u32, amount: u32) {
        self.emit(i_type(OP_IMM, 5, rd, rs, i64::from(amount)));
    }

    fn srai(&mut self, rd: u32, rs: u32, amount: u32) {
        self.emit(i_type(OP_IMM, 5, rd, rs, i64::from(0x400 | amount)));
    }

    fn load_immediate(&mut self, rd: u32, value: i64) {
        if (-2048..2048).contains(&value) {
            self.addi(rd, ZERO, value);
        } else if let Ok(value) = i32::try_from(value) {
            let high = (value.wrapping_add(0x800) >> 12) as u32;
            self.emit(high << 12 | rd << 7 | LUI);
            let low = value.wrapping_sub((high << 12) as i32);
            if low != 0 {
                self.emit(i_type(OP_IMM_32, 0, rd, rd, i64::from(low)));
            }
        } else {
            let low = value << 52 >> 52;
            self.load_immediate(rd, value.wrapping_sub(low) >> 12);
            self.slli(rd, rd, 12);
            if low != 0 {
                self.addi(rd, rd, low);
            }
        }
    }

    /// `rd = sp + offset` for offsets an immediate cannot hold.
    fn far_stack_address(&mut self, rd: u32, offset: u64) {
        self.load_immediate(rd, offset as i64);
        self.add(rd, rd, SP);
    }

    fn load_double(&mut self, rd: u32, offset: u64) {
        if offset < 2048 {
            self.emit(i_type(LOAD, 3, rd, SP, offset as i64));
        } else {
            self.far_stack_address(T6, offset);
            self.emit(i_type(LOAD, 3, rd, T6, 0));
        }
    }

    fn store_double(&mut self, rs: u32, offset: u64) {
        if offset < 2048 {
            self.emit(s_type(3, rs, SP, offset as i64));
        } else {
            self.far_stack_address(T6, offset);
            self.emit(s_type(3, rs, T6, 0));
        }
    }

    fn move_stack_pointer(&mut self, delta: i64) {
        if (-2048..2048).contains(&delta) {
            self.addi(SP, SP, delta);
        } else {
            self.load_immediate(T6, delta);
            self.add(SP, SP, T6);
        }
    }

    fn jump_to(&mut self, link: u32, label: Label) {
        self.code.emit_branch(link << 7 | JAL, label);
    }

    /// Call a helper in this object; its distance is left to the linker.
    fn call_symbol(&mut self, symbol: &str) {
        self.code.relocate(R_RISCV_CALL_PLT, symbol);
        self.emit(RA << 7 | AUIPC);
        self.emit(i_type(JALR, 0, RA, RA, 0));
    }

    fn define(&mut self, name: &str) {
        self.code.locals.push(LocalSymbol {
            name: name.to_string(),
            offset: self.code.offset(),
        });
    }

    fn ret(&mut self) {
        self.emit(i_type(JALR, 0, ZERO, RA, 0));
    }

    /// `a0 * a1` in `a0` by shift and add.
    fn emit_multiply_helper(&mut self) {
        self.define(MULTIPLY);
        let top = self.code.label();
        self.mv(T0, ZERO);
        self.code.bind(top);
        self.emit(i_type(OP_IMM, 7, T1, A1, 1));
        self.emit(b_type(BEQ, T1, ZERO, 8));
        self.add(T0, T0, A0);
        self.slli(A0, A0, 1);
        self.srli(A1, A1, 1);
        self.emit(b_type(BEQ, A1, ZERO, 8));
        self.jump_to(ZERO, top);
        self.mv(A0, T0);
        self.ret();
    }

    /// Restoring division: quotient in `a0`, remainder in `a1`. Only touches
    /// `t0`..`t3`.
    fn emit_unsigned_divide_helper(&mut self) -> Label {
        let entry = self.code.label();
        self.code.bind(entry);
        self.define(UNSIGNED_DIVIDE);
        let top = self.code.label();
        self.mv(T0, ZERO);
        self.mv(T1, ZERO);
        self.addi(T2, ZERO, 64);
        self.code.bind(top);
        // Before step `i` the remainder is below `2^i`, so this never overflows.
        self.slli(T1, T1, 1);
        self.srli(T3, A0, 63);
        self.or(T1, T1, T3);
        self.slli(A0, A0, 1);
        self.slli(T0, T0, 1);
        self.emit(b_type(BLTU, T1, A1, 12));
        self.sub(T1, T1, A1);
        self.emit(i_type(OP_IMM, 6, T0, T0, 1));
        self.addi(T2, T2, -1);
        self.emit(b_type(BEQ, T2, ZERO, 8));
        self.jump_to(ZERO, top);
        self.mv(A0, T0);
        self.mv(A1, T1);
        self.ret();
        entry
    }

    /// Divide the magnitudes, then restore the signs: the quotient is negative
    /// when the operand signs differ, the remainder follows the dividend.
    fn emit_signed_divide_helper(&mut self, unsigned: Label) {
        self.define(SIGNED_DIVIDE);
        self.addi(SP, SP, -16);
        self.emit(s_type(3, RA, SP, 8));
        self.srai(T5, A0, 63);
        self.srai(T6, A1, 63);
        self.xor(A0, A0, T5);
        self.sub(A0, A0, T5);
        self.xor(A1, A1, T6);
        self.sub(A1, A1, T6);
        self.xor(T6, T6, T5);
        self.jump_to(RA, unsigned);
        self.xor(A0, A0, T6);
        self.sub(A0, A0, T6);
        self.xor(A1, A1, T5);
        self.sub(A1, A1, T5);
        self.emit(i_type(LOAD, 3, RA, SP, 8));
        self.addi(SP, SP, 16);
        self.ret();
    }
}

impl Assembler for Riscv64 {
    const ELF_MACHINE: u16 = 243;
    /// Soft-float LP64, no compressed instructions.
    const ELF_FLAGS: u32 = 0;
    const RELOC_ABS64: u32 = R_RISCV_64;

    fn code(&mut self) -> &mut CodeBuffer {
        &mut self.code
    }

    fn constant(&mut self, rd: Reg, value: u64) {
        self.load_immediate(number(rd), value as i64);
    }

    fn load_stack(&mut self, rd: Reg, offset: u64) {
        self.load_double(number(rd), offset);
    }

    fn store_stack(&mut self, rs: Reg, offset: u64) {
        self.store_double(number(rs), offset);
    }

    fn stack_address(&mut self, rd: Reg, offset: u64) {
        if offset < 2048 {
            self.addi(number(rd), SP, offset as i64);
        } else {
            self.far_stack_address(number(rd), offset);
        }
    }

    fn load(&mut self, rd: Reg, base: Reg, bytes: u32, signed: bool) {
        let funct3 = match (bytes, signed) {
            (1, true) => 0,
            (2, true) => 1,
            (4, true) => 2,
            (8, _) => 3,
            (1, false) => 4,
            (2, false) => 5,
            _ => 6,
        };
        self.emit(i_type(LOAD, funct3, number(rd), number(base), 0));
    }

    fn store(&mut self, rs: Reg, base: Reg, bytes: u32) {
        let funct3 = bytes.trailing_zeros();
        self.emit(s_type(funct3, number(rs), number(base), 0));
    }

    fn extend(&mut self, rd: Reg, rs: Reg, bits: u32, signed: bool) {
        let (rd, rs) = (number(rd), number(rs));
        match (bits, signed) {
            (64, _) => self.mv(rd, rs),
            (32, true) => self.emit(i_type(OP_IMM_32, 0, rd, rs, 0)),
            (_, signed) => {
                self.slli(rd, rs, 64 - bits);
                if signed {
                    self.srai(rd, rd, 64 - bits);
                } else {
                    self.srli(rd, rd, 64 - bits);
                }
            }
        }
    }

    /// LP64 sign-extends every 32-bit value, unsigned ones included.
    fn extend_for_abi(&mut self, reg: Reg, bits: u32) {
        if bits == 32 {
            self.extend(reg, reg, 32, true);
        }
    }

    fn alu(&mut self, op: Alu, rd: Reg, lhs: Reg, rhs: Reg) {
        let (funct7, funct3) = match op {
            Alu::Add => (0, 0),
            Alu::Sub => (0x20, 0),
            Alu::Shl => (0, 1),
            Alu::Xor => (0, 4),
            Alu::Shr => (0, 5),
            Alu::Sar => (0x20, 5),
            Alu::Or => (0, 6),
            Alu::And => (0, 7),
        };
        self.emit(r_type(funct7, number(rhs), number(lhs), funct3, number(rd)));
    }

    fn multiply(&mut self, rd: Reg, lhs: Reg, rhs: Reg) {
        self.multiplies = true;
        self.mv(A0, number(lhs));
        self.mv(A1, number(rhs));
        self.call_symbol(MULTIPLY);
        self.mv(number(rd), A0);
    }

    fn multiply_constant(&mut self, rd: Reg, rs: Reg, factor: u64) {
        let (rd, rs) = (number(rd), number(rs));
        if factor.is_power_of_two() {
            self.slli(rd, rs, factor.trailing_zeros());
            return;
        }
        self.mv(rd, ZERO);
        for bit in (0..64).filter(|bit| factor >> bit & 1 != 0) {
            self.slli(T6, rs, bit);
            self.add(rd, rd, T6);
        }
    }

    fn divide(&mut self, rd: Reg, lhs: Reg, rhs: Reg, signed: bool, remainder: bool) {
        let helper = if signed {
            self.divides_signed = true;
            SIGNED_DIVIDE
        } else {
            self.divides_unsigned = true;
            UNSIGNED_DIVIDE
        };
        self.mv(A0, number(lhs));
        self.mv(A1, number(rhs));
        self.call_symbol(helper);
        self.mv(number(rd), if remainder { A1 } else { A0 });
    }

    fn compare(&mut self, cmp: Cmp, rd: Reg, lhs: Reg, rhs: Reg) {
        let (rd, a, b) = (number(rd), number(lhs), number(rhs));
        const SLT: u32 = 2;
        const SLTU: u32 = 3;
        match cmp {
            Cmp::Eq => {
                self.xor(rd, a, b);
                self.emit(i_type(OP_IMM, SLTU, rd, rd, 1));
            }
            Cmp::Ne => {
                self.xor(rd, a, b);
                self.emit(r_type(0, rd, ZERO, SLTU, rd));
            }
            Cmp::Lt => self.emit(r_type(0, b, a, SLT, rd)),
            Cmp::Ltu => self.emit(r_type(0, b, a, SLTU, rd)),
            Cmp::Le | Cmp::Leu => {
                // a <= b is !(b < a).
                let funct3 = if cmp == Cmp::Le { SLT } else { SLTU };
                self.emit(r_type(0, a, b, funct3, rd));
                self.emit(i_type(OP_IMM, 4, rd, rd, 1));
            }
        }
    }

    fn jump(&mut self, label: Label) {
        self.jump_to(ZERO, label);
    }

    // A conditional branch reaches ±4 KiB, so it only ever skips a `jal`.
    fn branch_if_zero(&mut self, reg: Reg, label: Label) {
        self.emit(b_type(BNE, number(reg), ZERO, 8));
        self.jump_to(ZERO, label);
    }

    fn branch_if_nonzero(&mut self, reg: Reg, label: Label) {
        self.emit(b_type(BEQ, number(reg), ZERO, 8));
        self.jump_to(ZERO, label);
    }

    fn trap(&mut self) {
        self.emit(EBREAK);
    }

    fn call(&mut self, symbol: &str) {
        self.call_symbol(symbol);
    }

    fn call_register(&mut self, reg: Reg) {
        self.emit(i_type(JALR, 0, RA, number(reg), 0));
    }

    fn symbol_address(&mut self, rd: Reg, symbol: &str) {
        // PCREL_LO12 refers to a label on the `auipc` holding the HI20.
        let anchor = format!(".Lpcrel{}", self.anchors);
        self.anchors += 1;
        self.define(&anchor);
        let rd = number(rd);
        self.code.relocate(R_RISCV_PCREL_HI20, symbol);
        self.emit(rd << 7 | AUIPC);
        self.code.relocate(R_RISCV_PCREL_LO12_I, &anchor);
        self.addi(rd, rd, 0);
    }

    fn prologue(&mut self, frame: u64) {
        self.move_stack_pointer(-(frame as i64));
        self.store_double(RA, frame - 8);
    }

    fn epilogue(&mut self, frame: u64) {
        self.load_double(RA, frame - 8);
        self.move_stack_pointer(frame as i64);
        self.ret();
    }

    fn finish(mut self) -> Option<CodeBuffer> {
        if self.multiplies {
            self.emit_multiply_helper();
        }
        if self.divides_unsigned || self.divides_signed {
            let unsigned = self.emit_unsigned_divide_helper();
            if self.divides_signed {
                self.emit_signed_divide_helper(unsigned);
            }
        }
        let reachable = self.code.resolve(|word, distance| {
            (-(1 << 20)..1 << 20)
                .contains(&distance)
                .then(|| word | j_offset(distance))
        });
        reachable.then_some(self.code)
    }
}
