//! x86-64 instructions, as the Intel SDM (volume 2) encodes them.
//!
//! Compiled code calls nothing and keeps nothing on the stack, so it uses
//! only registers both the System V and the Windows ABI leave to the callee:
//! the values in `RAX` and `RCX`, `RDX` as scratch, the context in `R8`.

use crate::block::Slot;
use crate::context::{JitExitReason, offset};
use crate::lower::{Arith, Assembler, Condition, Fixup, Overflow, Reg, Shift};

const RAX: u8 = 0;
const RCX: u8 = 1;
const RDX: u8 = 2;

const REX_W: u8 = 0x48;

#[derive(Default)]
pub(crate) struct X64 {
    code: Vec<u8>,
}

fn gpr(reg: Reg) -> u8 {
    match reg {
        Reg::A => RAX,
        Reg::B => RCX,
    }
}

impl X64 {
    fn bytes(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    /// A 64-bit instruction on two registers (or one and an opcode
    /// extension in `reg`).
    fn rr(&mut self, opcode: &[u8], reg: u8, rm: u8) {
        self.code.push(REX_W);
        self.bytes(opcode);
        self.code.push(0xC0 | (reg << 3) | rm);
    }

    /// An instruction on `reg` and `[r8 + disp32]`.
    fn context(&mut self, opcode: &[u8], wide: bool, reg: u8, disp: u16) {
        // REX.B selects R8 as the base.
        self.code.push(0x41 | (u8::from(wide) << 3));
        self.bytes(opcode);
        self.code.push(0x80 | (reg << 3));
        self.bytes(&u32::from(disp).to_le_bytes());
    }

    fn mov_imm(&mut self, reg: u8, value: u64) {
        match u32::try_from(value) {
            // Zero-extends.
            Ok(value) => {
                self.code.push(0xB8 + reg);
                self.bytes(&value.to_le_bytes());
            }
            Err(_) => {
                self.bytes(&[REX_W, 0xB8 + reg]);
                self.bytes(&value.to_le_bytes());
            }
        }
    }

    /// `reg = condition ? 1 : 0`, for the low four registers.
    fn setcc(&mut self, cc: u8, reg: u8) {
        self.bytes(&[0x0F, 0x90 | cc, 0xC0 | reg]);
        // movzx reg32, reg8
        self.bytes(&[0x0F, 0xB6, 0xC0 | (reg << 3) | reg]);
    }

    /// `jcc rel32`.
    fn jcc(&mut self, cc: u8) -> Fixup {
        self.bytes(&[0x0F, 0x80 | cc, 0, 0, 0, 0]);
        Fixup(self.code.len() - 4)
    }
}

impl Assembler for X64 {
    fn position(&self) -> usize {
        self.code.len()
    }

    fn finish(self) -> Vec<u8> {
        self.code
    }

    fn prologue(&mut self) {
        if cfg!(windows) {
            self.bytes(&[0x49, 0x89, 0xC8]); // mov r8, rcx
        } else {
            self.bytes(&[0x49, 0x89, 0xF8]); // mov r8, rdi
        }
    }

    fn charge(&mut self, instructions: u32) -> Fixup {
        self.context(&[0x8B], true, RDX, offset::REMAINING);
        self.rr(&[0x81], 5, RDX); // sub rdx, imm32
        self.bytes(&instructions.to_le_bytes());
        let over_budget = self.jcc(0xC); // l
        self.context(&[0x89], true, RDX, offset::REMAINING);
        over_budget
    }

    fn leave(&mut self, pc: u64, reason: JitExitReason) {
        self.mov_imm(RDX, pc);
        self.context(&[0x89], true, RDX, offset::EXIT_PC);
        self.context(&[0xC7], false, 0, offset::EXIT_REASON); // mov m32, imm32
        self.bytes(&reason.code().to_le_bytes());
        self.code.push(0xC3); // ret
    }

    fn link_site(&mut self) -> usize {
        self.bytes(&[0xE9, 0, 0, 0, 0]); // jmp rel32
        self.code.len() - 4
    }

    fn link_bytes(site: usize, target: usize) -> [u8; 4] {
        ((target as i64 - (site as i64 + 4)) as i32).to_le_bytes()
    }

    fn jump_if_nonzero(&mut self) -> Fixup {
        self.rr(&[0x85], RAX, RAX); // test rax, rax
        self.jcc(0x5) // ne
    }

    fn bind(&mut self, fixup: Fixup) {
        let bytes = Self::link_bytes(fixup.0, self.code.len());
        self.code[fixup.0..fixup.0 + 4].copy_from_slice(&bytes);
    }

    fn load(&mut self, reg: Reg, from: Slot) {
        let (opcode, wide): (&[u8], bool) = match from.size {
            1 => (&[0x0F, 0xB6], false), // movzx r32, m8
            2 => (&[0x0F, 0xB7], false), // movzx r32, m16
            4 => (&[0x8B], false),       // mov r32, m32
            _ => (&[0x8B], true),        // mov r64, m64
        };
        self.context(opcode, wide, gpr(reg), from.disp);
    }

    fn load_const(&mut self, reg: Reg, value: u64) {
        self.mov_imm(gpr(reg), value);
    }

    fn store(&mut self, to: Slot) {
        match to.size {
            1 => self.context(&[0x88], false, RAX, to.disp),
            2 => {
                self.code.push(0x66);
                self.context(&[0x89], false, RAX, to.disp);
            }
            4 => self.context(&[0x89], false, RAX, to.disp),
            _ => self.context(&[0x89], true, RAX, to.disp),
        }
    }

    fn arith(&mut self, op: Arith) {
        let opcode = match op {
            Arith::Add => 0x01,
            Arith::Or => 0x09,
            Arith::And => 0x21,
            Arith::Sub => 0x29,
            Arith::Xor => 0x31,
            // imul r64, r/m64: the destination is the `reg` operand.
            Arith::Mul => return self.rr(&[0x0F, 0xAF], RAX, RCX),
        };
        self.rr(&[opcode], RCX, RAX);
    }

    fn not(&mut self) {
        self.rr(&[0xF7], 2, RAX);
    }

    fn negate(&mut self) {
        self.rr(&[0xF7], 3, RAX);
    }

    fn sign_extend(&mut self, reg: Reg, bytes: u8) {
        let opcode: &[u8] = match bytes {
            1 => &[0x0F, 0xBE],
            2 => &[0x0F, 0xBF],
            _ => &[0x63],
        };
        self.rr(opcode, gpr(reg), gpr(reg));
    }

    fn shift_const(&mut self, reg: Reg, kind: Shift, count: u32) {
        self.rr(&[0xC1], shift_extension(kind), gpr(reg));
        self.code.push((count & 63) as u8);
    }

    fn shift(&mut self, kind: Shift, width: u32) {
        // The host takes the count modulo 64.
        if kind == Shift::RightSigned {
            self.mov_imm(RDX, 63);
            self.rr(&[0x81], 7, RCX); // cmp rcx, imm32
            self.bytes(&63u32.to_le_bytes());
            self.rr(&[0x0F, 0x47], RCX, RDX); // cmova rcx, rdx
            self.rr(&[0xD3], shift_extension(kind), RAX);
        } else {
            self.rr(&[0xD3], shift_extension(kind), RAX);
            self.mov_imm(RDX, 0);
            self.rr(&[0x81], 7, RCX); // cmp rcx, imm32
            self.bytes(&width.to_le_bytes());
            self.rr(&[0x0F, 0x43], RAX, RDX); // cmovae rax, rdx
        }
    }

    fn compare(&mut self, condition: Condition) {
        self.rr(&[0x39], RCX, RAX); // cmp rax, rcx
        let cc = match condition {
            Condition::Less => 0x2,
            Condition::Equal => 0x4,
            Condition::NotEqual => 0x5,
            Condition::LessEqual => 0x6,
            Condition::LessSigned => 0xC,
            Condition::LessEqualSigned => 0xE,
        };
        self.setcc(cc, RAX);
    }

    fn to_bool(&mut self, reg: Reg) {
        let reg = gpr(reg);
        self.rr(&[0x85], reg, reg); // test reg, reg
        self.setcc(0x5, reg);
    }

    fn overflow(&mut self, kind: Overflow) {
        let (opcode, cc) = match kind {
            Overflow::Carry => (0x01, 0x2),
            Overflow::SignedAdd => (0x01, 0x0),
            Overflow::SignedSub => (0x29, 0x0),
        };
        self.rr(&[opcode], RCX, RAX);
        self.setcc(cc, RAX);
    }

    fn pop_count(&mut self) {
        self.code.push(0xF3);
        self.rr(&[0x0F, 0xB8], RAX, RAX);
    }

    fn leading_zeros(&mut self) {
        self.code.push(0xF3);
        self.rr(&[0x0F, 0xBD], RAX, RAX);
    }
}

fn shift_extension(kind: Shift) -> u8 {
    match kind {
        Shift::Left => 4,
        Shift::Right => 5,
        Shift::RightSigned => 7,
    }
}
