//! RV64I encoder (LP64, no `M`, no compressed instructions). Multiplication by
//! a variable and every division call a helper emitted into the same object.

use fission_sleigh::runtime::Operand;

use super::asm::{Alu, Assembler, Cmp, CodeBuffer, Label, LocalSymbol, Pending, Reg};
use super::declared::Rv64;
use super::target::RISCV64;

/// The ABI names of `x0`..`x31`.
const NAMES: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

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

fn register(number: u32) -> Operand {
    Operand::Register(NAMES[number as usize].to_string())
}

fn immediate(value: i64) -> Operand {
    Operand::Immediate(value)
}

pub(super) struct Riscv64 {
    code: CodeBuffer,
    anchors: usize,
    multiplies: bool,
    divides_unsigned: bool,
    divides_signed: bool,
}

impl Riscv64 {
    pub(super) fn new() -> Self {
        Self {
            code: CodeBuffer::default(),
            anchors: 0,
            multiplies: false,
            divides_unsigned: false,
            divides_signed: false,
        }
    }

    fn emit(&mut self, form: Rv64, operands: &[Operand]) {
        let word = RISCV64.word(form as usize, operands, self.code.offset());
        self.code.emit_encoded(word);
    }

    fn registers(&mut self, form: Rv64, rd: u32, a: u32, b: u32) {
        self.emit(form, &[register(rd), register(a), register(b)]);
    }

    fn with_immediate(&mut self, form: Rv64, rd: u32, rs: u32, imm: i64) {
        self.emit(form, &[register(rd), register(rs), immediate(imm)]);
    }

    /// A load of `reg` or a store from it, at `offset(base)`.
    fn memory(&mut self, form: Rv64, reg: u32, base: u32, offset: i64) {
        self.emit(form, &[register(reg), immediate(offset), register(base)]);
    }

    /// A branch over the next `distance / 4` instructions.
    fn skip_if(&mut self, form: Rv64, a: u32, b: u32, distance: u64) {
        let target = Operand::Address(self.code.offset() + distance);
        self.emit(form, &[register(a), register(b), target]);
    }

    fn addi(&mut self, rd: u32, rs: u32, imm: i64) {
        self.with_immediate(Rv64::Addi, rd, rs, imm);
    }

    fn mv(&mut self, rd: u32, rs: u32) {
        self.addi(rd, rs, 0);
    }

    fn add(&mut self, rd: u32, a: u32, b: u32) {
        self.registers(Rv64::Add, rd, a, b);
    }

    fn sub(&mut self, rd: u32, a: u32, b: u32) {
        self.registers(Rv64::Sub, rd, a, b);
    }

    fn xor(&mut self, rd: u32, a: u32, b: u32) {
        self.registers(Rv64::Xor, rd, a, b);
    }

    fn or(&mut self, rd: u32, a: u32, b: u32) {
        self.registers(Rv64::Or, rd, a, b);
    }

    fn slli(&mut self, rd: u32, rs: u32, amount: u32) {
        self.with_immediate(Rv64::Slli, rd, rs, i64::from(amount));
    }

    fn srli(&mut self, rd: u32, rs: u32, amount: u32) {
        self.with_immediate(Rv64::Srli, rd, rs, i64::from(amount));
    }

    fn srai(&mut self, rd: u32, rs: u32, amount: u32) {
        self.with_immediate(Rv64::Srai, rd, rs, i64::from(amount));
    }

    fn load_immediate(&mut self, rd: u32, value: i64) {
        if (-2048..2048).contains(&value) {
            self.addi(rd, ZERO, value);
        } else if let Ok(value) = i32::try_from(value) {
            let high = (value.wrapping_add(0x800) >> 12) as u32;
            // `lui` prints its 20-bit field.
            self.emit(
                Rv64::Lui,
                &[register(rd), immediate(i64::from(high & 0xF_FFFF))],
            );
            let low = value.wrapping_sub((high << 12) as i32);
            if low != 0 {
                self.with_immediate(Rv64::Addiw, rd, rd, i64::from(low));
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
            self.memory(Rv64::Ld, rd, SP, offset as i64);
        } else {
            self.far_stack_address(T6, offset);
            self.memory(Rv64::Ld, rd, T6, 0);
        }
    }

    fn store_double(&mut self, rs: u32, offset: u64) {
        if offset < 2048 {
            self.memory(Rv64::Sd, rs, SP, offset as i64);
        } else {
            self.far_stack_address(T6, offset);
            self.memory(Rv64::Sd, rs, T6, 0);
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
        let jump = Pending {
            form: Rv64::Jal as usize,
            operands: vec![register(link)],
        };
        self.code.emit_branch(jump, label);
    }

    /// Call a helper in this object; its distance is left to the linker.
    fn call_symbol(&mut self, symbol: &str) {
        self.code.relocate(R_RISCV_CALL_PLT, symbol);
        self.emit(Rv64::Auipc, &[register(RA), immediate(0)]);
        self.with_immediate(Rv64::Jalr, RA, RA, 0);
    }

    fn define(&mut self, name: &str) {
        self.code.locals.push(LocalSymbol {
            name: name.to_string(),
            offset: self.code.offset(),
        });
    }

    fn ret(&mut self) {
        self.with_immediate(Rv64::Jalr, ZERO, RA, 0);
    }

    /// `a0 * a1` in `a0` by shift and add.
    fn emit_multiply_helper(&mut self) {
        self.define(MULTIPLY);
        let top = self.code.label();
        self.mv(T0, ZERO);
        self.code.bind(top);
        self.with_immediate(Rv64::Andi, T1, A1, 1);
        self.skip_if(Rv64::Beq, T1, ZERO, 8);
        self.add(T0, T0, A0);
        self.slli(A0, A0, 1);
        self.srli(A1, A1, 1);
        self.skip_if(Rv64::Beq, A1, ZERO, 8);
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
        self.skip_if(Rv64::Bltu, T1, A1, 12);
        self.sub(T1, T1, A1);
        self.with_immediate(Rv64::Ori, T0, T0, 1);
        self.addi(T2, T2, -1);
        self.skip_if(Rv64::Beq, T2, ZERO, 8);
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
        self.memory(Rv64::Sd, RA, SP, 8);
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
        self.memory(Rv64::Ld, RA, SP, 8);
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
        let form = match (bytes, signed) {
            (1, true) => Rv64::Lb,
            (2, true) => Rv64::Lh,
            (4, true) => Rv64::Lw,
            (8, _) => Rv64::Ld,
            (1, false) => Rv64::Lbu,
            (2, false) => Rv64::Lhu,
            _ => Rv64::Lwu,
        };
        self.memory(form, number(rd), number(base), 0);
    }

    fn store(&mut self, rs: Reg, base: Reg, bytes: u32) {
        let form = match bytes {
            1 => Rv64::Sb,
            2 => Rv64::Sh,
            4 => Rv64::Sw,
            _ => Rv64::Sd,
        };
        self.memory(form, number(rs), number(base), 0);
    }

    fn extend(&mut self, rd: Reg, rs: Reg, bits: u32, signed: bool) {
        let (rd, rs) = (number(rd), number(rs));
        match (bits, signed) {
            (64, _) => self.mv(rd, rs),
            (32, true) => self.with_immediate(Rv64::Addiw, rd, rs, 0),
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
        let form = match op {
            Alu::Add => Rv64::Add,
            Alu::Sub => Rv64::Sub,
            Alu::Shl => Rv64::Sll,
            Alu::Xor => Rv64::Xor,
            Alu::Shr => Rv64::Srl,
            Alu::Sar => Rv64::Sra,
            Alu::Or => Rv64::Or,
            Alu::And => Rv64::And,
        };
        self.registers(form, number(rd), number(lhs), number(rhs));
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
        match cmp {
            Cmp::Eq => {
                self.xor(rd, a, b);
                self.with_immediate(Rv64::Sltiu, rd, rd, 1);
            }
            Cmp::Ne => {
                self.xor(rd, a, b);
                self.registers(Rv64::Sltu, rd, ZERO, rd);
            }
            Cmp::Lt => self.registers(Rv64::Slt, rd, a, b),
            Cmp::Ltu => self.registers(Rv64::Sltu, rd, a, b),
            Cmp::Le | Cmp::Leu => {
                // a <= b is !(b < a).
                let less = if cmp == Cmp::Le {
                    Rv64::Slt
                } else {
                    Rv64::Sltu
                };
                self.registers(less, rd, b, a);
                self.with_immediate(Rv64::Xori, rd, rd, 1);
            }
        }
    }

    fn jump(&mut self, label: Label) {
        self.jump_to(ZERO, label);
    }

    // A conditional branch reaches ±4 KiB, so it only ever skips a `jal`.
    fn branch_if_zero(&mut self, reg: Reg, label: Label) {
        self.skip_if(Rv64::Bne, number(reg), ZERO, 8);
        self.jump_to(ZERO, label);
    }

    fn branch_if_nonzero(&mut self, reg: Reg, label: Label) {
        self.skip_if(Rv64::Beq, number(reg), ZERO, 8);
        self.jump_to(ZERO, label);
    }

    fn trap(&mut self) {
        self.emit(Rv64::Ebreak, &[]);
    }

    fn call(&mut self, symbol: &str) {
        self.call_symbol(symbol);
    }

    fn call_register(&mut self, reg: Reg) {
        self.with_immediate(Rv64::Jalr, RA, number(reg), 0);
    }

    fn symbol_address(&mut self, rd: Reg, symbol: &str) {
        // PCREL_LO12 refers to a label on the `auipc` holding the HI20.
        let anchor = format!(".Lpcrel{}", self.anchors);
        self.anchors += 1;
        self.define(&anchor);
        let rd = number(rd);
        self.code.relocate(R_RISCV_PCREL_HI20, symbol);
        self.emit(Rv64::Auipc, &[register(rd), immediate(0)]);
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

    fn finish(mut self) -> Result<CodeBuffer, String> {
        if self.multiplies {
            self.emit_multiply_helper();
        }
        if self.divides_unsigned || self.divides_signed {
            let unsigned = self.emit_unsigned_divide_helper();
            if self.divides_signed {
                self.emit_signed_divide_helper(unsigned);
            }
        }
        self.code
            .resolve(|branch, address, target| RISCV64.branch(branch, address, target))?;
        Ok(self.code)
    }
}
