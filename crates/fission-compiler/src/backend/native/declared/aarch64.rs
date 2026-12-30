//! AArch64. Mnemonics and syntax are the way the SLEIGH tables print each
//! instruction.

use fission_sleigh::instruction_form::{Domain, Form, Range};
use fission_sleigh::runtime::{Alias, Base, Required};

/// `x0`..`x30` and the zero register.
const X: Domain = Domain::Registers(&[
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
    "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
    "x28", "x29", "x30", "xzr",
]);
/// `X` without the zero register, for operands where it reads as another
/// instruction.
const X_NOT_ZERO: Domain = Domain::Registers(&[
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
    "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
    "x28", "x29", "x30",
]);
/// `x0`..`x30` and the stack pointer.
const XSP: Domain = Domain::Registers(&[
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
    "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
    "x28", "x29", "x30", "sp",
]);
const SP: Domain = Domain::Registers(&["sp"]);
/// `w0`..`w30` and the zero register.
const W: Domain = Domain::Registers(&[
    "w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7", "w8", "w9", "w10", "w11", "w12", "w13", "w14",
    "w15", "w16", "w17", "w18", "w19", "w20", "w21", "w22", "w23", "w24", "w25", "w26", "w27",
    "w28", "w29", "w30", "wzr",
]);

const fn range(min: i64, max: i64, stride: u64) -> Range {
    Range { min, max, stride }
}

const IMM16: Domain = Domain::Integers(&[range(0, 0xFFFF, 1)]);
/// What `movz` writes at each shift. Zero is written at no shift only.
const HALFWORD1: Domain = Domain::Integers(&[range(1 << 16, 0xFFFF << 16, 1 << 16)]);
const HALFWORD2: Domain = Domain::Integers(&[range(1 << 32, 0xFFFF << 32, 1 << 32)]);
/// The top halfword, in the signed numbers an operand holds.
const HALFWORD3: Domain = Domain::Integers(&[
    range(1 << 48, 0x7FFF << 48, 1 << 48),
    range(i64::MIN, -(1 << 48), 1 << 48),
]);
const IMM12: Domain = Domain::Integers(&[range(0, 4095, 1)]);
const DOUBLEWORD_OFFSET: Domain = Domain::Integers(&[range(0, 32760, 8)]);
/// `lsb` of `sbfx` and `ubfx`. Their `imms` field holds `lsb + width - 1`, one
/// field for two operands, which a template cannot express (and the search
/// encoder refuses a nonzero `lsb`).
const ZERO: Domain = Domain::Integers(&[range(0, 0, 1)]);
/// Widths of `sbfx` from bit 0. Widths 8, 16 and 32 read as `sxtb`, `sxth`
/// and `sxtw`.
const SBFX_WIDTH: Domain = Domain::Integers(&[
    range(1, 7, 1),
    range(9, 15, 1),
    range(17, 31, 1),
    range(33, 63, 1),
]);
const UBFX_WIDTH: Domain = Domain::Integers(&[range(1, 63, 1)]);

const fn relative(displacements: &'static [Range]) -> Domain {
    Domain::Address {
        base: Base::Instruction,
        displacements,
    }
}

/// `adrp` reaches pages; the backend asks for its own, for the linker.
const THIS_PAGE: Domain = Domain::Address {
    base: Base::Page,
    displacements: &[range(0, 0, 1)],
};
const BRANCH26: Domain = relative(&[range(-(1 << 27), (1 << 27) - 4, 4)]);
const BRANCH19: Domain = relative(&[range(-(1 << 20), (1 << 20) - 4, 4)]);
/// A call is left for the linker, with no displacement.
const HERE: Domain = relative(&[range(0, 0, 1)]);

/// An `add` of `#0` to or from `sp` reads as `mov`.
const MOV_FROM_ADD: &[Alias<'static>] = &[Alias {
    mnemonic: "mov",
    syntax: "{0}, {1}",
    requires: &[(2, Required::Immediate(0))],
}];
/// The tables do not print an offset of zero.
const fn bare(mnemonic: &'static str) -> Alias<'static> {
    Alias {
        mnemonic,
        syntax: "{0}, [{1}]",
        requires: &[(2, Required::Immediate(0))],
    }
}
const BARE_LDR: &[Alias<'static>] = &[bare("ldr")];
const BARE_STR: &[Alias<'static>] = &[bare("str")];

forms! {
    A64, A64_FORMS {
        MovHw0: "mov", "{}, #{}", [X, IMM16];
        MovHw1: "mov", "{}, #{}", [X, HALFWORD1];
        MovHw2: "mov", "{}, #{}", [X, HALFWORD2];
        MovHw3: "mov", "{}, #{}", [X, HALFWORD3];
        MovkLsl16: "movk", "{}, #{}, LSL #16", [X, IMM16];
        MovkLsl32: "movk", "{}, #{}, LSL #32", [X, IMM16];
        MovkLsl48: "movk", "{}, #{}, LSL #48", [X, IMM16];

        AddShifted: "add", "{}, {}, {}", [X, X, X];
        // `sub xd, xzr, xm` reads as `neg`.
        SubShifted: "sub", "{}, {}, {}", [X, X_NOT_ZERO, X];
        AddSpBase: "add", "{}, {}, {}", [XSP, SP, X];
        SubSpBase: "sub", "{}, {}, {}", [XSP, SP, X];
        AddImm: "add", "{}, {}, #{}", [XSP, XSP, IMM12], MOV_FROM_ADD;
        SubImm: "sub", "{}, {}, #{}", [XSP, XSP, IMM12];
        And: "and", "{}, {}, {}", [X, X, X];
        Eor: "eor", "{}, {}, {}", [X, X, X];
        Lsl: "lsl", "{}, {}, {}", [X, X, X];
        Lsr: "lsr", "{}, {}, {}", [X, X, X];
        Asr: "asr", "{}, {}, {}", [X, X, X];
        Mul: "mul", "{}, {}, {}", [X, X, X];
        Sdiv: "sdiv", "{}, {}, {}", [X, X, X];
        Udiv: "udiv", "{}, {}, {}", [X, X, X];
        // `orr xd, xzr, xm` reads as `mov`.
        Orr: "orr", "{}, {}, {}", [X, X_NOT_ZERO, X];
        // `msub xd, xn, xm, xzr` reads as `mneg`.
        Msub: "msub", "{}, {}, {}, {}", [X, X, X, X_NOT_ZERO];
        MovReg: "mov", "{}, {}", [X, X];

        Sxtb: "sxtb", "{}, {}", [X, W];
        Sxth: "sxth", "{}, {}", [X, W];
        Sxtw: "sxtw", "{}, {}", [X, W];
        Sbfx: "sbfx", "{}, {}, #{}, #{}", [X, X, ZERO, SBFX_WIDTH];
        Ubfx: "ubfx", "{}, {}, #{}, #{}", [X, X, ZERO, UBFX_WIDTH];

        // `subs xzr, xzr, xm` reads as `negs`.
        Cmp: "cmp", "{}, {}", [X_NOT_ZERO, X];
        // The condition is part of the syntax, not an operand.
        CsetEq: "cset", "{}, eq", [X];
        CsetNe: "cset", "{}, ne", [X];
        CsetLt: "cset", "{}, lt", [X];
        CsetCc: "cset", "{}, cc", [X];
        CsetLe: "cset", "{}, le", [X];
        CsetLs: "cset", "{}, ls", [X];

        LdrX: "ldr", "{}, [{}]", [X, XSP];
        LdrW: "ldr", "{}, [{}]", [W, XSP];
        Ldrb: "ldrb", "{}, [{}]", [W, XSP];
        Ldrsb: "ldrsb", "{}, [{}]", [X, XSP];
        Ldrh: "ldrh", "{}, [{}]", [W, XSP];
        Ldrsh: "ldrsh", "{}, [{}]", [X, XSP];
        Ldrsw: "ldrsw", "{}, [{}]", [X, XSP];
        StrX: "str", "{}, [{}]", [X, XSP];
        StrW: "str", "{}, [{}]", [W, XSP];
        Strb: "strb", "{}, [{}]", [W, XSP];
        Strh: "strh", "{}, [{}]", [W, XSP];
        LdrXImm: "ldr", "{}, [{}, #{}]", [X, XSP, DOUBLEWORD_OFFSET], BARE_LDR;
        StrXImm: "str", "{}, [{}, #{}]", [X, XSP, DOUBLEWORD_OFFSET], BARE_STR;

        Adrp: "adrp", "{}, {}", [X, THIS_PAGE];
        B: "b", "{}", [BRANCH26];
        Bl: "bl", "{}", [HERE];
        Cbz: "cbz", "{}, {}", [X, BRANCH19];
        Cbnz: "cbnz", "{}, {}", [X, BRANCH19];
        Blr: "blr", "{}", [X];
        Brk: "brk", "#{}", [IMM16];
        Ret: "ret", "", [];
    }
}
