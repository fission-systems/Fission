//! RV64I. Mnemonics and syntax are the way the SLEIGH tables print each
//! instruction.

use fission_sleigh::instruction_form::{Domain, Form, Range};
use fission_sleigh::runtime::{Alias, Base, Required};

/// The ABI names of `x0`..`x31`, as the tables print them.
const R: Domain = Domain::Registers(&[
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
]);

const fn range(min: i64, max: i64, stride: u64) -> Range {
    Range { min, max, stride }
}

const IMM12: Domain = Domain::Integers(&[range(-2048, 2047, 1)]);
const SHIFT: Domain = Domain::Integers(&[range(0, 63, 1)]);
/// `lui` and `auipc` print their 20-bit field.
const IMM20: Domain = Domain::Integers(&[range(0, 0xF_FFFF, 1)]);
/// `auipc` is left for the linker.
const ZERO: Domain = Domain::Integers(&[range(0, 0, 1)]);

const fn relative(displacements: &'static [Range]) -> Domain {
    Domain::Address {
        base: Base::Instruction,
        displacements,
    }
}

const JUMP: Domain = relative(&[range(-(1 << 20), (1 << 20) - 2, 2)]);
const BRANCH: Domain = relative(&[range(-4096, 4094, 2)]);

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

const NEG: &[Alias<'static>] = &[alias("neg", "{0}, {2}", &[(1, IS_ZERO)])];
const ADDI: &[Alias<'static>] = &[
    alias("nop", "", &[(0, IS_ZERO), (1, IS_ZERO), (2, NO_IMMEDIATE)]),
    alias("mv", "{0}, {1}", &[(2, NO_IMMEDIATE)]),
    alias("li", "{0}, {2}", &[(1, IS_ZERO)]),
];
const SEXT_W: &[Alias<'static>] = &[alias("sext.w", "{0}, {1}", &[(2, NO_IMMEDIATE)])];
const NOT: &[Alias<'static>] = &[alias("not", "{0}, {1}", &[(2, Required::Immediate(-1))])];
const J: &[Alias<'static>] = &[alias("j", "{1}", &[(0, IS_ZERO)])];
const JUMP_REGISTER: &[Alias<'static>] = &[
    alias("ret", "", &[(0, IS_ZERO), (1, IS_RA), (2, NO_IMMEDIATE)]),
    alias("jr", "{1}", &[(0, IS_ZERO), (2, NO_IMMEDIATE)]),
    alias("jr", "{2}({1})", &[(0, IS_ZERO)]),
];

forms! {
    Rv64, RV64_FORMS {
        Add: "add", "{}, {}, {}", [R, R, R];
        Sub: "sub", "{}, {}, {}", [R, R, R], NEG;
        Sll: "sll", "{}, {}, {}", [R, R, R];
        Slt: "slt", "{}, {}, {}", [R, R, R];
        Sltu: "sltu", "{}, {}, {}", [R, R, R];
        Xor: "xor", "{}, {}, {}", [R, R, R];
        Srl: "srl", "{}, {}, {}", [R, R, R];
        Sra: "sra", "{}, {}, {}", [R, R, R];
        Or: "or", "{}, {}, {}", [R, R, R];
        And: "and", "{}, {}, {}", [R, R, R];

        Addi: "addi", "{}, {}, {}", [R, R, IMM12], ADDI;
        Addiw: "addiw", "{}, {}, {}", [R, R, IMM12], SEXT_W;
        Andi: "andi", "{}, {}, {}", [R, R, IMM12];
        Ori: "ori", "{}, {}, {}", [R, R, IMM12];
        Xori: "xori", "{}, {}, {}", [R, R, IMM12], NOT;
        Sltiu: "sltiu", "{}, {}, {}", [R, R, IMM12];
        Jalr: "jalr", "{}, {}, {}", [R, R, IMM12], JUMP_REGISTER;

        Slli: "slli", "{}, {}, {}", [R, R, SHIFT];
        Srli: "srli", "{}, {}, {}", [R, R, SHIFT];
        Srai: "srai", "{}, {}, {}", [R, R, SHIFT];

        // `rd, offset(rs1)` of a load and `rs2, offset(rs1)` of a store.
        Lb: "lb", "{}, {}({})", [R, IMM12, R];
        Lh: "lh", "{}, {}({})", [R, IMM12, R];
        Lw: "lw", "{}, {}({})", [R, IMM12, R];
        Ld: "ld", "{}, {}({})", [R, IMM12, R];
        Lbu: "lbu", "{}, {}({})", [R, IMM12, R];
        Lhu: "lhu", "{}, {}({})", [R, IMM12, R];
        Lwu: "lwu", "{}, {}({})", [R, IMM12, R];
        Sb: "sb", "{}, {}({})", [R, IMM12, R];
        Sh: "sh", "{}, {}({})", [R, IMM12, R];
        Sw: "sw", "{}, {}({})", [R, IMM12, R];
        Sd: "sd", "{}, {}({})", [R, IMM12, R];

        Lui: "lui", "{}, {}", [R, IMM20];
        Auipc: "auipc", "{}, {}", [R, ZERO];
        Jal: "jal", "{}, {}", [R, JUMP], J;
        Beq: "beq", "{}, {}, {}", [R, R, BRANCH];
        Bne: "bne", "{}, {}, {}", [R, R, BRANCH];
        Bltu: "bltu", "{}, {}, {}", [R, R, BRANCH];
        Ebreak: "ebreak", "", [];
    }
}
