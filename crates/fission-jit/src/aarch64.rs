//! AArch64 instructions, as the Arm ARM (section C6.2) encodes them.
//!
//! Compiled code calls nothing and keeps nothing on the stack: the context
//! stays in `X0`, where the C ABI passes it, the values are in `X9` and
//! `X10`, and `X11` and `V0` are scratch. A callee may change all of them.

use crate::block::Slot;
use crate::context::{JitExitReason, offset};
use crate::lower::{Arith, Assembler, Condition, Fixup, Overflow, Reg, Shift};

const CONTEXT: u32 = 0;
const A: u32 = 9;
const B: u32 = 10;
const SCRATCH: u32 = 11;
const ZERO: u32 = 31;

const EQ: u32 = 0x0;
const NE: u32 = 0x1;
const HS: u32 = 0x2;
const LO: u32 = 0x3;
const VS: u32 = 0x6;
const LS: u32 = 0x9;
const LT: u32 = 0xB;
const LE: u32 = 0xD;

#[derive(Default)]
pub(crate) struct A64 {
    code: Vec<u8>,
}

fn gpr(reg: Reg) -> u32 {
    match reg {
        Reg::A => A,
        Reg::B => B,
    }
}

impl A64 {
    fn word(&mut self, word: u32) {
        self.code.extend_from_slice(&word.to_le_bytes());
    }

    /// `op rd, rn, rm`.
    fn rrr(&mut self, opcode: u32, rd: u32, rn: u32, rm: u32) {
        self.word(opcode | (rm << 16) | (rn << 5) | rd);
    }

    /// `ldr` or `str` of `size` bytes at `[x0 + disp]`; the offset is
    /// encoded in units of the size.
    fn context(&mut self, store: bool, size: u8, reg: u32, disp: u16) {
        let log2 = size.trailing_zeros();
        let load = if store { 0 } else { 1 << 22 };
        let scaled = u32::from(disp) >> log2;
        self.word(0x3900_0000 | (log2 << 30) | load | (scaled << 10) | (CONTEXT << 5) | reg);
    }

    fn mov_imm(&mut self, reg: u32, value: u64) {
        self.word(0xD280_0000 | (((value & 0xFFFF) as u32) << 5) | reg); // movz
        for part in 1..4u32 {
            let bits = ((value >> (16 * part)) & 0xFFFF) as u32;
            if bits != 0 {
                self.word(0xF280_0000 | (part << 21) | (bits << 5) | reg); // movk
            }
        }
    }

    /// `cmp reg, #imm`, for an immediate below 4096.
    fn cmp_imm(&mut self, reg: u32, imm: u32) {
        self.word(0xF100_0000 | (imm << 10) | (reg << 5) | ZERO);
    }

    fn csel(&mut self, rd: u32, then: u32, otherwise: u32, condition: u32) {
        self.rrr(0x9A80_0000 | (condition << 12), rd, then, otherwise);
    }

    fn cset(&mut self, rd: u32, condition: u32) {
        // csinc rd, xzr, xzr, !condition
        self.word(0x9A9F_07E0 | ((condition ^ 1) << 12) | rd);
    }

    /// A branch with a 19-bit offset still to be filled in.
    fn branch19(&mut self, word: u32) -> Fixup {
        self.word(word);
        Fixup(self.code.len() - 4)
    }
}

impl Assembler for A64 {
    fn position(&self) -> usize {
        self.code.len()
    }

    fn finish(self) -> Vec<u8> {
        self.code
    }

    fn prologue(&mut self) {}

    fn charge(&mut self, instructions: u32) -> Fixup {
        const { assert!(crate::block::MAX_BLOCK_INSTRUCTIONS < 4096) };
        self.context(false, 8, SCRATCH, offset::REMAINING);
        // subs scratch, scratch, #instructions
        self.word(0xF100_0000 | (instructions << 10) | (SCRATCH << 5) | SCRATCH);
        let over_budget = self.branch19(0x5400_0000 | LT);
        self.context(true, 8, SCRATCH, offset::REMAINING);
        over_budget
    }

    fn leave(&mut self, pc: u64, reason: JitExitReason) {
        self.mov_imm(SCRATCH, pc);
        self.context(true, 8, SCRATCH, offset::EXIT_PC);
        self.mov_imm(SCRATCH, u64::from(reason.code()));
        self.context(true, 4, SCRATCH, offset::EXIT_REASON);
        self.word(0xD65F_03C0); // ret
    }

    fn link_site(&mut self) -> usize {
        let site = self.code.len();
        self.code
            .extend_from_slice(&Self::link_bytes(site, site + 4));
        site
    }

    fn link_bytes(site: usize, target: usize) -> [u8; 4] {
        let words = (target as i64 - site as i64) >> 2;
        (0x1400_0000 | (words as u32 & 0x03FF_FFFF)).to_le_bytes() // b
    }

    fn jump_if_nonzero(&mut self) -> Fixup {
        self.branch19(0xB500_0000 | A) // cbnz
    }

    fn bind(&mut self, fixup: Fixup) {
        let words = ((self.code.len() - fixup.0) >> 2) as u32;
        debug_assert!(words < 1 << 18, "a block's code is within a branch's reach");
        let site = &mut self.code[fixup.0..fixup.0 + 4];
        let word = u32::from_le_bytes([site[0], site[1], site[2], site[3]]);
        site.copy_from_slice(&(word | (words << 5)).to_le_bytes());
    }

    fn load(&mut self, reg: Reg, from: Slot) {
        self.context(false, from.size, gpr(reg), from.disp);
    }

    fn load_const(&mut self, reg: Reg, value: u64) {
        self.mov_imm(gpr(reg), value);
    }

    fn store(&mut self, to: Slot) {
        self.context(true, to.size, A, to.disp);
    }

    fn arith(&mut self, op: Arith) {
        let opcode = match op {
            Arith::Add => 0x8B00_0000,
            Arith::Sub => 0xCB00_0000,
            Arith::And => 0x8A00_0000,
            Arith::Or => 0xAA00_0000,
            Arith::Xor => 0xCA00_0000,
            Arith::Mul => 0x9B00_7C00, // madd rd, rn, rm, xzr
        };
        self.rrr(opcode, A, A, B);
    }

    fn not(&mut self) {
        self.rrr(0xAA20_0000, A, ZERO, A); // orn
    }

    fn negate(&mut self) {
        self.rrr(0xCB00_0000, A, ZERO, A);
    }

    fn sign_extend(&mut self, reg: Reg, bytes: u8) {
        let reg = gpr(reg);
        let top_bit = 8 * u32::from(bytes) - 1;
        self.word(0x9340_0000 | (top_bit << 10) | (reg << 5) | reg); // sbfm
    }

    fn shift_const(&mut self, reg: Reg, kind: Shift, count: u32) {
        let reg = gpr(reg);
        let count = count & 63;
        let fields = match kind {
            // ubfm rd, rn, #(-count mod 64), #(63 - count)
            Shift::Left => 0xD340_0000 | (((64 - count) & 63) << 16) | ((63 - count) << 10),
            Shift::Right => 0xD340_0000 | (count << 16) | (63 << 10),
            Shift::RightSigned => 0x9340_0000 | (count << 16) | (63 << 10),
        };
        self.word(fields | (reg << 5) | reg);
    }

    fn shift(&mut self, kind: Shift, width: u32) {
        // The host takes the count modulo 64.
        let opcode = match kind {
            Shift::Left => 0x9AC0_2000,
            Shift::Right => 0x9AC0_2400,
            Shift::RightSigned => {
                self.mov_imm(SCRATCH, 63);
                self.cmp_imm(B, 63);
                self.csel(B, B, SCRATCH, LS);
                return self.rrr(0x9AC0_2800, A, A, B);
            }
        };
        self.rrr(opcode, A, A, B);
        self.cmp_imm(B, width);
        self.csel(A, A, ZERO, LO);
    }

    fn compare(&mut self, condition: Condition) {
        self.rrr(0xEB00_0000, ZERO, A, B); // cmp
        let condition = match condition {
            Condition::Equal => EQ,
            Condition::NotEqual => NE,
            Condition::Less => LO,
            Condition::LessEqual => LS,
            Condition::LessSigned => LT,
            Condition::LessEqualSigned => LE,
        };
        self.cset(A, condition);
    }

    fn to_bool(&mut self, reg: Reg) {
        self.cmp_imm(gpr(reg), 0);
        self.cset(gpr(reg), NE);
    }

    fn overflow(&mut self, kind: Overflow) {
        let (opcode, condition) = match kind {
            Overflow::Carry => (0xAB00_0000, HS),     // adds
            Overflow::SignedAdd => (0xAB00_0000, VS), // adds
            Overflow::SignedSub => (0xEB00_0000, VS), // subs
        };
        self.rrr(opcode, ZERO, A, B);
        self.cset(A, condition);
    }

    fn pop_count(&mut self) {
        self.word(0x9E67_0000 | (A << 5)); // fmov d0, x9
        self.word(0x0E20_5800); // cnt v0.8b, v0.8b
        self.word(0x0E31_B800); // addv b0, v0.8b
        self.word(0x0E01_3C00 | A); // umov w9, v0.b[0]
    }

    fn leading_zeros(&mut self) {
        self.word(0xDAC0_1000 | (A << 5) | A); // clz
    }
}
