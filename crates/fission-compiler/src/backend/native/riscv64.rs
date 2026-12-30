//! RV64I encoder (LP64, no `M`, no compressed instructions). Multiplication by
//! a variable and every division call a helper emitted into the same object.

use std::sync::OnceLock;

use fission_sleigh::runtime::{Alias, Operand, Required};

use super::asm::{Alu, Assembler, Cmp, CodeBuffer, Label, LocalSymbol, Pending, Reg};
use super::sleigh::{Insn, Sleigh};

const LANGUAGE: &str = "RISCV:LE:64:default";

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

/// A pseudo-instruction the tables print for a base instruction.
const fn alias(
    mnemonic: &'static str,
    syntax: &'static str,
    requires: &'static [(usize, Required)],
) -> Alias<'static> {
    Alias {
        mnemonic,
        syntax,
        requires,
    }
}

const IS_ZERO: Required = Required::Register("zero");
const IS_RA: Required = Required::Register("ra");
const NO_IMMEDIATE: Required = Required::Immediate(0);

const ADD: Insn = Insn::new("add");
const SUB: Insn = Insn::new("sub").or_read_as(&[alias("neg", "{0}, {2}", &[(1, IS_ZERO)])]);
const SLL: Insn = Insn::new("sll");
const SLT: Insn = Insn::new("slt");
const SLTU: Insn = Insn::new("sltu");
const XOR: Insn = Insn::new("xor");
const SRL: Insn = Insn::new("srl");
const SRA: Insn = Insn::new("sra");
const OR: Insn = Insn::new("or");
const AND: Insn = Insn::new("and");
const ADDI: Insn = Insn::new("addi").or_read_as(&[
    alias("nop", "", &[(0, IS_ZERO), (1, IS_ZERO), (2, NO_IMMEDIATE)]),
    alias("mv", "{0}, {1}", &[(2, NO_IMMEDIATE)]),
    alias("li", "{0}, {2}", &[(1, IS_ZERO)]),
]);
const ADDIW: Insn =
    Insn::new("addiw").or_read_as(&[alias("sext.w", "{0}, {1}", &[(2, NO_IMMEDIATE)])]);
const ANDI: Insn = Insn::new("andi");
const ORI: Insn = Insn::new("ori");
const XORI: Insn =
    Insn::new("xori").or_read_as(&[alias("not", "{0}, {1}", &[(2, Required::Immediate(-1))])]);
const SLTIU: Insn = Insn::new("sltiu");
const SLLI: Insn = Insn::new("slli");
const SRLI: Insn = Insn::new("srli");
const SRAI: Insn = Insn::new("srai");
const LUI: Insn = Insn::new("lui");
const AUIPC: Insn = Insn::new("auipc");
const JAL: Insn = Insn::new("jal").or_read_as(&[alias("j", "{1}", &[(0, IS_ZERO)])]);
const JALR: Insn = Insn::new("jalr").or_read_as(&[
    alias("ret", "", &[(0, IS_ZERO), (1, IS_RA), (2, NO_IMMEDIATE)]),
    alias("jr", "{1}", &[(0, IS_ZERO), (2, NO_IMMEDIATE)]),
    alias("jr", "{2}({1})", &[(0, IS_ZERO)]),
]);
const EBREAK: Insn = Insn::new("ebreak");
const BEQ: Insn = Insn::new("beq");
const BNE: Insn = Insn::new("bne");
const BLTU: Insn = Insn::new("bltu");
const LB: Insn = Insn::new("lb");
const LH: Insn = Insn::new("lh");
const LW: Insn = Insn::new("lw");
const LD: Insn = Insn::new("ld");
const LBU: Insn = Insn::new("lbu");
const LHU: Insn = Insn::new("lhu");
const LWU: Insn = Insn::new("lwu");
const SB: Insn = Insn::new("sb");
const SH: Insn = Insn::new("sh");
const SW: Insn = Insn::new("sw");
const SD: Insn = Insn::new("sd");

/// `rd, rs1, rs2` and `rd, rs1, imm`.
const THREE: &str = "{}, {}, {}";
/// `rd, imm(rs1)` of a load and `rs2, imm(rs1)` of a store.
const MEMORY: &str = "{}, {}({})";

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
    sleigh: &'static Sleigh,
    code: CodeBuffer,
    anchors: usize,
    multiplies: bool,
    divides_unsigned: bool,
    divides_signed: bool,
}

impl Riscv64 {
    pub(super) fn new() -> Result<Self, String> {
        static SLEIGH: OnceLock<Result<Sleigh, String>> = OnceLock::new();
        Ok(Self {
            sleigh: Sleigh::shared(&SLEIGH, LANGUAGE)?,
            code: CodeBuffer::default(),
            anchors: 0,
            multiplies: false,
            divides_unsigned: false,
            divides_signed: false,
        })
    }

    fn emit(&mut self, insn: Insn, syntax: &str, operands: &[Operand]) {
        let word = self.sleigh.word(insn, syntax, operands, self.code.offset());
        self.code.emit_encoded(word);
    }

    fn registers(&mut self, insn: Insn, rd: u32, a: u32, b: u32) {
        self.emit(insn, THREE, &[register(rd), register(a), register(b)]);
    }

    fn with_immediate(&mut self, insn: Insn, rd: u32, rs: u32, imm: i64) {
        self.emit(insn, THREE, &[register(rd), register(rs), immediate(imm)]);
    }

    /// A load of `reg` or a store from it, at `offset(base)`.
    fn memory(&mut self, insn: Insn, reg: u32, base: u32, offset: i64) {
        self.emit(
            insn,
            MEMORY,
            &[register(reg), immediate(offset), register(base)],
        );
    }

    /// A branch over the next `distance / 4` instructions.
    fn skip_if(&mut self, insn: Insn, a: u32, b: u32, distance: u64) {
        let target = Operand::Address(self.code.offset() + distance);
        self.emit(insn, THREE, &[register(a), register(b), target]);
    }

    fn addi(&mut self, rd: u32, rs: u32, imm: i64) {
        self.with_immediate(ADDI, rd, rs, imm);
    }

    fn mv(&mut self, rd: u32, rs: u32) {
        self.addi(rd, rs, 0);
    }

    fn add(&mut self, rd: u32, a: u32, b: u32) {
        self.registers(ADD, rd, a, b);
    }

    fn sub(&mut self, rd: u32, a: u32, b: u32) {
        self.registers(SUB, rd, a, b);
    }

    fn xor(&mut self, rd: u32, a: u32, b: u32) {
        self.registers(XOR, rd, a, b);
    }

    fn or(&mut self, rd: u32, a: u32, b: u32) {
        self.registers(OR, rd, a, b);
    }

    fn slli(&mut self, rd: u32, rs: u32, amount: u32) {
        self.with_immediate(SLLI, rd, rs, i64::from(amount));
    }

    fn srli(&mut self, rd: u32, rs: u32, amount: u32) {
        self.with_immediate(SRLI, rd, rs, i64::from(amount));
    }

    fn srai(&mut self, rd: u32, rs: u32, amount: u32) {
        self.with_immediate(SRAI, rd, rs, i64::from(amount));
    }

    fn load_immediate(&mut self, rd: u32, value: i64) {
        if (-2048..2048).contains(&value) {
            self.addi(rd, ZERO, value);
        } else if let Ok(value) = i32::try_from(value) {
            let high = (value.wrapping_add(0x800) >> 12) as u32;
            // `lui` prints its 20-bit field.
            self.emit(
                LUI,
                "{}, {}",
                &[register(rd), immediate(i64::from(high & 0xF_FFFF))],
            );
            let low = value.wrapping_sub((high << 12) as i32);
            if low != 0 {
                self.with_immediate(ADDIW, rd, rd, i64::from(low));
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
            self.memory(LD, rd, SP, offset as i64);
        } else {
            self.far_stack_address(T6, offset);
            self.memory(LD, rd, T6, 0);
        }
    }

    fn store_double(&mut self, rs: u32, offset: u64) {
        if offset < 2048 {
            self.memory(SD, rs, SP, offset as i64);
        } else {
            self.far_stack_address(T6, offset);
            self.memory(SD, rs, T6, 0);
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
            insn: JAL,
            syntax: "{}, {}",
            operands: vec![register(link)],
        };
        self.code.emit_branch(jump, label);
    }

    /// Call a helper in this object; its distance is left to the linker.
    fn call_symbol(&mut self, symbol: &str) {
        self.code.relocate(R_RISCV_CALL_PLT, symbol);
        self.emit(AUIPC, "{}, {}", &[register(RA), immediate(0)]);
        self.with_immediate(JALR, RA, RA, 0);
    }

    fn define(&mut self, name: &str) {
        self.code.locals.push(LocalSymbol {
            name: name.to_string(),
            offset: self.code.offset(),
        });
    }

    fn ret(&mut self) {
        self.with_immediate(JALR, ZERO, RA, 0);
    }

    /// `a0 * a1` in `a0` by shift and add.
    fn emit_multiply_helper(&mut self) {
        self.define(MULTIPLY);
        let top = self.code.label();
        self.mv(T0, ZERO);
        self.code.bind(top);
        self.with_immediate(ANDI, T1, A1, 1);
        self.skip_if(BEQ, T1, ZERO, 8);
        self.add(T0, T0, A0);
        self.slli(A0, A0, 1);
        self.srli(A1, A1, 1);
        self.skip_if(BEQ, A1, ZERO, 8);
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
        self.skip_if(BLTU, T1, A1, 12);
        self.sub(T1, T1, A1);
        self.with_immediate(ORI, T0, T0, 1);
        self.addi(T2, T2, -1);
        self.skip_if(BEQ, T2, ZERO, 8);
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
        self.memory(SD, RA, SP, 8);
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
        self.memory(LD, RA, SP, 8);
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
        let insn = match (bytes, signed) {
            (1, true) => LB,
            (2, true) => LH,
            (4, true) => LW,
            (8, _) => LD,
            (1, false) => LBU,
            (2, false) => LHU,
            _ => LWU,
        };
        self.memory(insn, number(rd), number(base), 0);
    }

    fn store(&mut self, rs: Reg, base: Reg, bytes: u32) {
        let insn = match bytes {
            1 => SB,
            2 => SH,
            4 => SW,
            _ => SD,
        };
        self.memory(insn, number(rs), number(base), 0);
    }

    fn extend(&mut self, rd: Reg, rs: Reg, bits: u32, signed: bool) {
        let (rd, rs) = (number(rd), number(rs));
        match (bits, signed) {
            (64, _) => self.mv(rd, rs),
            (32, true) => self.with_immediate(ADDIW, rd, rs, 0),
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
        let insn = match op {
            Alu::Add => ADD,
            Alu::Sub => SUB,
            Alu::Shl => SLL,
            Alu::Xor => XOR,
            Alu::Shr => SRL,
            Alu::Sar => SRA,
            Alu::Or => OR,
            Alu::And => AND,
        };
        self.registers(insn, number(rd), number(lhs), number(rhs));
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
                self.with_immediate(SLTIU, rd, rd, 1);
            }
            Cmp::Ne => {
                self.xor(rd, a, b);
                self.registers(SLTU, rd, ZERO, rd);
            }
            Cmp::Lt => self.registers(SLT, rd, a, b),
            Cmp::Ltu => self.registers(SLTU, rd, a, b),
            Cmp::Le | Cmp::Leu => {
                // a <= b is !(b < a).
                let less = if cmp == Cmp::Le { SLT } else { SLTU };
                self.registers(less, rd, b, a);
                self.with_immediate(XORI, rd, rd, 1);
            }
        }
    }

    fn jump(&mut self, label: Label) {
        self.jump_to(ZERO, label);
    }

    // A conditional branch reaches ±4 KiB, so it only ever skips a `jal`.
    fn branch_if_zero(&mut self, reg: Reg, label: Label) {
        self.skip_if(BNE, number(reg), ZERO, 8);
        self.jump_to(ZERO, label);
    }

    fn branch_if_nonzero(&mut self, reg: Reg, label: Label) {
        self.skip_if(BEQ, number(reg), ZERO, 8);
        self.jump_to(ZERO, label);
    }

    fn trap(&mut self) {
        self.emit(EBREAK, "", &[]);
    }

    fn call(&mut self, symbol: &str) {
        self.call_symbol(symbol);
    }

    fn call_register(&mut self, reg: Reg) {
        self.with_immediate(JALR, RA, number(reg), 0);
    }

    fn symbol_address(&mut self, rd: Reg, symbol: &str) {
        // PCREL_LO12 refers to a label on the `auipc` holding the HI20.
        let anchor = format!(".Lpcrel{}", self.anchors);
        self.anchors += 1;
        self.define(&anchor);
        let rd = number(rd);
        self.code.relocate(R_RISCV_PCREL_HI20, symbol);
        self.emit(AUIPC, "{}, {}", &[register(rd), immediate(0)]);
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
        let sleigh = self.sleigh;
        self.code
            .resolve(|branch, address, target| sleigh.branch(branch, address, target))?;
        Ok(self.code)
    }
}
