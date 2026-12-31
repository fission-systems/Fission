//! Single-pass x86-64 machine-code emitter (Intel SDM Vol. 2, zero dependencies).
//!
//! Designed for microsecond-class translation-block compilation: appends bytes
//! straight into a reusable `Vec<u8>` buffer with O(1) label/rel32 fixups.

/// 64-bit general-purpose x86-64 registers ordered by architectural encoding.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gpr {
    Rax = 0,
    Rcx = 1,
    Rdx = 2,
    Rbx = 3,
    Rsp = 4,
    Rbp = 5,
    Rsi = 6,
    Rdi = 7,
    R8 = 8,
    R9 = 9,
    R10 = 10,
    R11 = 11,
    R12 = 12,
    R13 = 13,
    R14 = 14,
    R15 = 15,
}

impl Gpr {
    #[inline]
    pub const fn enc(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn low(self) -> u8 {
        (self as u8) & 7
    }

    #[inline]
    pub const fn hi(self) -> u8 {
        ((self as u8) >> 3) & 1
    }
}

/// x86-64 condition code encoding (`0x0..=0xF`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    O = 0x0,
    No = 0x1,
    B = 0x2,  // unsigned <  (CF=1)
    Ae = 0x3, // unsigned >= (CF=0)
    E = 0x4,  // == (ZF=1)
    Ne = 0x5, // != (ZF=0)
    Be = 0x6, // unsigned <=
    A = 0x7,  // unsigned >
    L = 0xC,  // signed <
    Ge = 0xD, // signed >=
    Le = 0xE, // signed <=
    G = 0xF,  // signed >
}

/// Byte offset of a 32-bit relative displacement waiting to be patched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PatchOffset(pub usize);

/// Compact, zero-dependency x86-64 instruction encoder.
#[derive(Clone, Debug, Default)]
pub struct X64Emitter {
    buf: Vec<u8>,
}

impl X64Emitter {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(512),
        }
    }

    pub fn clear(&mut self) {
        self.buf.clear();
    }

    pub fn truncate(&mut self, len: usize) {
        self.buf.truncate(len);
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn position(&self) -> usize {
        self.buf.len()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    #[inline]
    fn emit_u8(&mut self, b: u8) {
        self.buf.push(b);
    }

    #[inline]
    fn emit_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    fn emit_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    fn emit_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    fn rex(&mut self, w: bool, r: u8, x: u8, b: u8) {
        let byte = 0x40 | if w { 0x08 } else { 0 } | ((r & 1) << 2) | ((x & 1) << 1) | (b & 1);
        if byte != 0x40 {
            self.emit_u8(byte);
        }
    }

    #[inline]
    fn rex_force(&mut self, w: bool, r: u8, x: u8, b: u8) {
        let byte = 0x40 | if w { 0x08 } else { 0 } | ((r & 1) << 2) | ((x & 1) << 1) | (b & 1);
        self.emit_u8(byte);
    }

    #[inline]
    fn modrm(&mut self, mode: u8, reg: u8, rm: u8) {
        self.emit_u8(((mode & 3) << 6) | ((reg & 7) << 3) | (rm & 7));
    }

    #[inline]
    fn sib(&mut self, scale: u8, index: u8, base: u8) {
        self.emit_u8(((scale & 3) << 6) | ((index & 7) << 3) | (base & 7));
    }

    fn emit_mem_disp(&mut self, reg_field: u8, base: Gpr, disp: i32) {
        let need_sib = base.low() == 4; // RSP/R12
        if disp == 0 && base.low() != 5 {
            self.modrm(0, reg_field, base.low());
            if need_sib {
                self.sib(0, 4, base.low());
            }
        } else if (-128..=127).contains(&disp) {
            self.modrm(1, reg_field, base.low());
            if need_sib {
                self.sib(0, 4, base.low());
            }
            self.emit_u8(disp as i8 as u8);
        } else {
            self.modrm(2, reg_field, base.low());
            if need_sib {
                self.sib(0, 4, base.low());
            }
            self.emit_i32(disp);
        }
    }

    fn emit_mem_base_index(&mut self, reg_field: u8, base: Gpr, index: Gpr, disp: i32) {
        debug_assert_ne!(index, Gpr::Rsp, "RSP cannot be an x86-64 index register");
        if disp == 0 && base.low() != 5 {
            self.modrm(0, reg_field, 4);
            self.sib(0, index.low(), base.low());
        } else if (-128..=127).contains(&disp) {
            self.modrm(1, reg_field, 4);
            self.sib(0, index.low(), base.low());
            self.emit_u8(disp as i8 as u8);
        } else {
            self.modrm(2, reg_field, 4);
            self.sib(0, index.low(), base.low());
            self.emit_i32(disp);
        }
    }

    // ── Stack & misc ─────────────────────────────────────────────────────────

    pub fn nop(&mut self) {
        self.emit_u8(0x90);
    }

    pub fn ret(&mut self) {
        self.emit_u8(0xC3);
    }

    pub fn push_r64(&mut self, reg: Gpr) {
        self.rex(false, 0, 0, reg.hi());
        self.emit_u8(0x50 + reg.low());
    }

    pub fn pop_r64(&mut self, reg: Gpr) {
        self.rex(false, 0, 0, reg.hi());
        self.emit_u8(0x58 + reg.low());
    }

    pub fn call_r64(&mut self, target: Gpr) {
        self.rex(false, 0, 0, target.hi());
        self.emit_u8(0xFF);
        self.modrm(3, 2, target.low());
    }

    pub fn jmp_r64(&mut self, target: Gpr) {
        self.rex(false, 0, 0, target.hi());
        self.emit_u8(0xFF);
        self.modrm(3, 4, target.low());
    }

    /// Emit `jmp rel32` with a zero placeholder, returning its patch offset.
    pub fn jmp_rel32_patchable(&mut self) -> PatchOffset {
        self.emit_u8(0xE9);
        let pos = self.buf.len();
        self.emit_i32(0);
        PatchOffset(pos)
    }

    /// Emit `jcc rel32` with a zero placeholder, returning its patch offset.
    pub fn jcc_rel32_patchable(&mut self, cond: Cond) -> PatchOffset {
        self.emit_u8(0x0F);
        self.emit_u8(0x80 + cond as u8);
        let pos = self.buf.len();
        self.emit_i32(0);
        PatchOffset(pos)
    }

    /// Patch a previously emitted `rel32` placeholder to jump to byte offset `target`.
    pub fn patch_rel32(&mut self, patch: PatchOffset, target: usize) {
        let next = (patch.0 + 4) as i64;
        let rel = (target as i64 - next) as i32;
        self.buf[patch.0..patch.0 + 4].copy_from_slice(&rel.to_le_bytes());
    }

    // ── MOV & immediates ─────────────────────────────────────────────────────

    pub fn mov_r64_r64(&mut self, dst: Gpr, src: Gpr) {
        if dst == src {
            return;
        }
        self.rex_force(true, src.hi(), 0, dst.hi());
        self.emit_u8(0x89);
        self.modrm(3, src.low(), dst.low());
    }

    /// Emit `mov dst32, src32` (automatically zero-extends into 64-bit `dst`).
    pub fn mov_r32_r32(&mut self, dst: Gpr, src: Gpr) {
        self.rex(false, src.hi(), 0, dst.hi());
        self.emit_u8(0x89);
        self.modrm(3, src.low(), dst.low());
    }

    pub fn mov_r64_imm64(&mut self, dst: Gpr, imm: u64) {
        if imm == 0 {
            self.xor_r32_r32(dst, dst);
        } else if imm <= u64::from(u32::MAX) {
            self.mov_r32_imm32(dst, imm as u32);
        } else if (imm as i64) >= i64::from(i32::MIN) && (imm as i64) <= i64::from(i32::MAX) {
            self.rex_force(true, 0, 0, dst.hi());
            self.emit_u8(0xC7);
            self.modrm(3, 0, dst.low());
            self.emit_i32(imm as i32);
        } else {
            self.rex_force(true, 0, 0, dst.hi());
            self.emit_u8(0xB8 + dst.low());
            self.emit_u64(imm);
        }
    }

    pub fn mov_r32_imm32(&mut self, dst: Gpr, imm: u32) {
        if imm == 0 {
            self.xor_r32_r32(dst, dst);
            return;
        }
        self.rex(false, 0, 0, dst.hi());
        self.emit_u8(0xB8 + dst.low());
        self.emit_u32(imm);
    }

    // ── Memory loads & stores (`[base + disp]`) ──────────────────────────────

    pub fn mov_r64_mem(&mut self, dst: Gpr, base: Gpr, disp: i32) {
        self.rex_force(true, dst.hi(), 0, base.hi());
        self.emit_u8(0x8B);
        self.emit_mem_disp(dst.low(), base, disp);
    }

    pub fn mov_r32_mem(&mut self, dst: Gpr, base: Gpr, disp: i32) {
        self.rex(false, dst.hi(), 0, base.hi());
        self.emit_u8(0x8B);
        self.emit_mem_disp(dst.low(), base, disp);
    }

    pub fn movzx_r64_mem16(&mut self, dst: Gpr, base: Gpr, disp: i32) {
        self.rex(false, dst.hi(), 0, base.hi());
        self.emit_u8(0x0F);
        self.emit_u8(0xB7);
        self.emit_mem_disp(dst.low(), base, disp);
    }

    pub fn movzx_r64_mem8(&mut self, dst: Gpr, base: Gpr, disp: i32) {
        self.rex(false, dst.hi(), 0, base.hi());
        self.emit_u8(0x0F);
        self.emit_u8(0xB6);
        self.emit_mem_disp(dst.low(), base, disp);
    }

    pub fn mov_mem_r64(&mut self, base: Gpr, disp: i32, src: Gpr) {
        self.rex_force(true, src.hi(), 0, base.hi());
        self.emit_u8(0x89);
        self.emit_mem_disp(src.low(), base, disp);
    }

    pub fn mov_mem_r32(&mut self, base: Gpr, disp: i32, src: Gpr) {
        self.rex(false, src.hi(), 0, base.hi());
        self.emit_u8(0x89);
        self.emit_mem_disp(src.low(), base, disp);
    }

    pub fn mov_mem_r16(&mut self, base: Gpr, disp: i32, src: Gpr) {
        self.emit_u8(0x66);
        self.rex(false, src.hi(), 0, base.hi());
        self.emit_u8(0x89);
        self.emit_mem_disp(src.low(), base, disp);
    }

    pub fn mov_mem_r8(&mut self, base: Gpr, disp: i32, src: Gpr) {
        // Force REX when using SPL/BPL/SIL/DIL or R8B-R15B.
        if src.enc() >= 4 || base.hi() != 0 {
            self.rex_force(false, src.hi(), 0, base.hi());
        }
        self.emit_u8(0x88);
        self.emit_mem_disp(src.low(), base, disp);
    }

    pub fn mov_mem32_imm32(&mut self, base: Gpr, disp: i32, imm: u32) {
        self.rex(false, 0, 0, base.hi());
        self.emit_u8(0xC7);
        self.emit_mem_disp(0, base, disp);
        self.emit_u32(imm);
    }

    // ── Indexed SIB memory ops (`[base + index + disp]`, SoftTLB fast path) ──

    pub fn mov_r64_mem_bi(&mut self, dst: Gpr, base: Gpr, index: Gpr, disp: i32) {
        self.rex_force(true, dst.hi(), index.hi(), base.hi());
        self.emit_u8(0x8B);
        self.emit_mem_base_index(dst.low(), base, index, disp);
    }

    pub fn mov_r32_mem_bi(&mut self, dst: Gpr, base: Gpr, index: Gpr, disp: i32) {
        self.rex(false, dst.hi(), index.hi(), base.hi());
        self.emit_u8(0x8B);
        self.emit_mem_base_index(dst.low(), base, index, disp);
    }

    pub fn movzx_r64_mem16_bi(&mut self, dst: Gpr, base: Gpr, index: Gpr, disp: i32) {
        self.rex(false, dst.hi(), index.hi(), base.hi());
        self.emit_u8(0x0F);
        self.emit_u8(0xB7);
        self.emit_mem_base_index(dst.low(), base, index, disp);
    }

    pub fn movzx_r64_mem8_bi(&mut self, dst: Gpr, base: Gpr, index: Gpr, disp: i32) {
        self.rex(false, dst.hi(), index.hi(), base.hi());
        self.emit_u8(0x0F);
        self.emit_u8(0xB6);
        self.emit_mem_base_index(dst.low(), base, index, disp);
    }

    pub fn mov_mem_bi_r64(&mut self, base: Gpr, index: Gpr, disp: i32, src: Gpr) {
        self.rex_force(true, src.hi(), index.hi(), base.hi());
        self.emit_u8(0x89);
        self.emit_mem_base_index(src.low(), base, index, disp);
    }

    pub fn cmp_mem64_bi_r64(&mut self, base: Gpr, index: Gpr, disp: i32, src: Gpr) {
        self.rex_force(true, src.hi(), index.hi(), base.hi());
        self.emit_u8(0x39);
        self.emit_mem_base_index(src.low(), base, index, disp);
    }

    // ── ALU ──────────────────────────────────────────────────────────────────

    fn alu_r64_r64(&mut self, opcode: u8, dst: Gpr, src: Gpr) {
        self.rex_force(true, src.hi(), 0, dst.hi());
        self.emit_u8(opcode);
        self.modrm(3, src.low(), dst.low());
    }

    fn alu_r64_imm32(&mut self, ext: u8, dst: Gpr, imm: i32) {
        self.rex_force(true, 0, 0, dst.hi());
        if (-128..=127).contains(&imm) {
            self.emit_u8(0x83);
            self.modrm(3, ext, dst.low());
            self.emit_u8(imm as i8 as u8);
        } else {
            self.emit_u8(0x81);
            self.modrm(3, ext, dst.low());
            self.emit_i32(imm);
        }
    }

    pub fn add_r64_r64(&mut self, dst: Gpr, src: Gpr) {
        self.alu_r64_r64(0x01, dst, src);
    }
    pub fn add_r32_r32(&mut self, dst: Gpr, src: Gpr) {
        self.rex(false, src.hi(), 0, dst.hi());
        self.emit_u8(0x01);
        self.modrm(3, src.low(), dst.low());
    }
    pub fn or_r64_r64(&mut self, dst: Gpr, src: Gpr) {
        self.alu_r64_r64(0x09, dst, src);
    }
    pub fn and_r64_r64(&mut self, dst: Gpr, src: Gpr) {
        self.alu_r64_r64(0x21, dst, src);
    }
    pub fn sub_r64_r64(&mut self, dst: Gpr, src: Gpr) {
        self.alu_r64_r64(0x29, dst, src);
    }
    pub fn sub_r32_r32(&mut self, dst: Gpr, src: Gpr) {
        self.rex(false, src.hi(), 0, dst.hi());
        self.emit_u8(0x29);
        self.modrm(3, src.low(), dst.low());
    }
    pub fn xor_r64_r64(&mut self, dst: Gpr, src: Gpr) {
        self.alu_r64_r64(0x31, dst, src);
    }
    pub fn cmp_r64_r64(&mut self, a: Gpr, b: Gpr) {
        self.alu_r64_r64(0x39, a, b);
    }
    pub fn test_r64_r64(&mut self, a: Gpr, b: Gpr) {
        self.alu_r64_r64(0x85, a, b);
    }

    pub fn xor_r32_r32(&mut self, dst: Gpr, src: Gpr) {
        self.rex(false, src.hi(), 0, dst.hi());
        self.emit_u8(0x31);
        self.modrm(3, src.low(), dst.low());
    }

    pub fn add_r64_imm32(&mut self, dst: Gpr, imm: i32) {
        self.alu_r64_imm32(0, dst, imm);
    }
    pub fn or_r64_imm32(&mut self, dst: Gpr, imm: i32) {
        self.alu_r64_imm32(1, dst, imm);
    }
    pub fn and_r64_imm32(&mut self, dst: Gpr, imm: i32) {
        self.alu_r64_imm32(4, dst, imm);
    }
    pub fn sub_r64_imm32(&mut self, dst: Gpr, imm: i32) {
        self.alu_r64_imm32(5, dst, imm);
    }
    pub fn xor_r64_imm32(&mut self, dst: Gpr, imm: i32) {
        self.alu_r64_imm32(6, dst, imm);
    }
    pub fn cmp_r64_imm32(&mut self, dst: Gpr, imm: i32) {
        self.alu_r64_imm32(7, dst, imm);
    }

    pub fn test_r64_imm32(&mut self, dst: Gpr, imm: i32) {
        self.rex_force(true, 0, 0, dst.hi());
        self.emit_u8(0xF7);
        self.modrm(3, 0, dst.low());
        self.emit_i32(imm);
    }

    pub fn sub_mem64_imm32(&mut self, base: Gpr, disp: i32, imm: i32) {
        self.rex_force(true, 0, 0, base.hi());
        if (-128..=127).contains(&imm) {
            self.emit_u8(0x83);
            self.emit_mem_disp(5, base, disp);
            self.emit_u8(imm as i8 as u8);
        } else {
            self.emit_u8(0x81);
            self.emit_mem_disp(5, base, disp);
            self.emit_i32(imm);
        }
    }

    pub fn add_mem64_imm32(&mut self, base: Gpr, disp: i32, imm: i32) {
        self.rex_force(true, 0, 0, base.hi());
        if (-128..=127).contains(&imm) {
            self.emit_u8(0x83);
            self.emit_mem_disp(0, base, disp);
            self.emit_u8(imm as i8 as u8);
        } else {
            self.emit_u8(0x81);
            self.emit_mem_disp(0, base, disp);
            self.emit_i32(imm);
        }
    }

    pub fn imul_r64_r64(&mut self, dst: Gpr, src: Gpr) {
        self.rex_force(true, dst.hi(), 0, src.hi());
        self.emit_u8(0x0F);
        self.emit_u8(0xAF);
        self.modrm(3, dst.low(), src.low());
    }

    pub fn neg_r64(&mut self, dst: Gpr) {
        self.rex_force(true, 0, 0, dst.hi());
        self.emit_u8(0xF7);
        self.modrm(3, 3, dst.low());
    }

    pub fn not_r64(&mut self, dst: Gpr) {
        self.rex_force(true, 0, 0, dst.hi());
        self.emit_u8(0xF7);
        self.modrm(3, 2, dst.low());
    }

    // ── Shifts ───────────────────────────────────────────────────────────────

    pub fn shl_r64_imm8(&mut self, dst: Gpr, imm: u8) {
        self.rex_force(true, 0, 0, dst.hi());
        self.emit_u8(0xC1);
        self.modrm(3, 4, dst.low());
        self.emit_u8(imm);
    }

    pub fn shr_r64_imm8(&mut self, dst: Gpr, imm: u8) {
        self.rex_force(true, 0, 0, dst.hi());
        self.emit_u8(0xC1);
        self.modrm(3, 5, dst.low());
        self.emit_u8(imm);
    }

    pub fn sar_r64_imm8(&mut self, dst: Gpr, imm: u8) {
        self.rex_force(true, 0, 0, dst.hi());
        self.emit_u8(0xC1);
        self.modrm(3, 7, dst.low());
        self.emit_u8(imm);
    }

    pub fn shl_r64_cl(&mut self, dst: Gpr) {
        self.rex_force(true, 0, 0, dst.hi());
        self.emit_u8(0xD3);
        self.modrm(3, 4, dst.low());
    }

    pub fn shr_r64_cl(&mut self, dst: Gpr) {
        self.rex_force(true, 0, 0, dst.hi());
        self.emit_u8(0xD3);
        self.modrm(3, 5, dst.low());
    }

    pub fn sar_r64_cl(&mut self, dst: Gpr) {
        self.rex_force(true, 0, 0, dst.hi());
        self.emit_u8(0xD3);
        self.modrm(3, 7, dst.low());
    }

    // ── Sign/zero extension & SETcc ──────────────────────────────────────────

    pub fn movzx_r64_r8(&mut self, dst: Gpr, src: Gpr) {
        self.rex_force(false, dst.hi(), 0, src.hi());
        self.emit_u8(0x0F);
        self.emit_u8(0xB6);
        self.modrm(3, dst.low(), src.low());
    }

    pub fn movzx_r64_r16(&mut self, dst: Gpr, src: Gpr) {
        self.rex(false, dst.hi(), 0, src.hi());
        self.emit_u8(0x0F);
        self.emit_u8(0xB7);
        self.modrm(3, dst.low(), src.low());
    }

    pub fn movsx_r64_r8(&mut self, dst: Gpr, src: Gpr) {
        self.rex_force(true, dst.hi(), 0, src.hi());
        self.emit_u8(0x0F);
        self.emit_u8(0xBE);
        self.modrm(3, dst.low(), src.low());
    }

    pub fn movsx_r64_r16(&mut self, dst: Gpr, src: Gpr) {
        self.rex_force(true, dst.hi(), 0, src.hi());
        self.emit_u8(0x0F);
        self.emit_u8(0xBF);
        self.modrm(3, dst.low(), src.low());
    }

    pub fn movsxd_r64_r32(&mut self, dst: Gpr, src: Gpr) {
        self.rex_force(true, dst.hi(), 0, src.hi());
        self.emit_u8(0x63);
        self.modrm(3, dst.low(), src.low());
    }

    /// Emit `setcc dst8; movzx dst32, dst8` leaving boolean `0` or `1` in `dst`.
    pub fn setcc_bool_r64(&mut self, cond: Cond, dst: Gpr) {
        if dst.enc() >= 4 {
            self.rex_force(false, 0, 0, dst.hi());
        }
        self.emit_u8(0x0F);
        self.emit_u8(0x90 + cond as u8);
        self.modrm(3, 0, dst.low());
        self.movzx_r64_r8(dst, dst);
    }

    pub fn cqo(&mut self) {
        self.emit_u8(0x48);
        self.emit_u8(0x99);
    }

    /// Unsigned 128/64 divide `RDX:RAX / src` → `RAX` (quot), `RDX` (rem).
    pub fn div_r64(&mut self, src: Gpr) {
        self.rex_force(true, 0, 0, src.hi());
        self.emit_u8(0xF7);
        self.modrm(3, 6, src.low());
    }

    /// Signed 128/64 divide `RDX:RAX / src` → `RAX` (quot), `RDX` (rem).
    pub fn idiv_r64(&mut self, src: Gpr) {
        self.rex_force(true, 0, 0, src.hi());
        self.emit_u8(0xF7);
        self.modrm(3, 7, src.low());
    }

    pub fn popcnt_r64_r64(&mut self, dst: Gpr, src: Gpr) {
        self.emit_u8(0xF3);
        self.rex_force(true, dst.hi(), 0, src.hi());
        self.emit_u8(0x0F);
        self.emit_u8(0xB8);
        self.modrm(3, dst.low(), src.low());
    }

    pub fn lzcnt_r64_r64(&mut self, dst: Gpr, src: Gpr) {
        self.emit_u8(0xF3);
        self.rex_force(true, dst.hi(), 0, src.hi());
        self.emit_u8(0x0F);
        self.emit_u8(0xBD);
        self.modrm(3, dst.low(), src.low());
    }

    pub fn cmovcc_r64_r64(&mut self, cond: Cond, dst: Gpr, src: Gpr) {
        self.rex_force(true, dst.hi(), 0, src.hi());
        self.emit_u8(0x0F);
        self.emit_u8(0x40 + cond as u8);
        self.modrm(3, dst.low(), src.low());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoder_produces_valid_x86_64_sequences() {
        let mut e = X64Emitter::new();
        // Win64 prologue snippet + SoftTLB check + budget decrement + exit.
        e.push_r64(Gpr::R15);
        e.push_r64(Gpr::R14);
        e.sub_r64_imm32(Gpr::Rsp, 40);
        e.mov_r64_r64(Gpr::R15, Gpr::Rcx);
        e.mov_r64_r64(Gpr::R14, Gpr::Rdx);
        e.sub_mem64_imm32(Gpr::R15, 1024, 4);
        let exit_j = e.jcc_rel32_patchable(Cond::Le);
        e.mov_r64_mem(Gpr::Rax, Gpr::R15, 0);
        e.add_r64_imm32(Gpr::Rax, 42);
        e.mov_mem_r64(Gpr::R15, 0, Gpr::Rax);
        // Inline SoftTLB lookup: [R14 + R8 + 0]
        e.shr_r64_imm8(Gpr::R8, 12);
        e.and_r64_imm32(Gpr::R8, 0x0FFF);
        e.shl_r64_imm8(Gpr::R8, 5);
        e.cmp_mem64_bi_r64(Gpr::R14, Gpr::R8, 0, Gpr::R9);
        let slow = e.jcc_rel32_patchable(Cond::Ne);
        e.mov_r64_mem_bi(Gpr::Rax, Gpr::R14, Gpr::R8, 16);
        let done = e.position();
        e.patch_rel32(exit_j, done);
        e.patch_rel32(slow, done);
        e.add_r64_imm32(Gpr::Rsp, 40);
        e.pop_r64(Gpr::R14);
        e.pop_r64(Gpr::R15);
        e.ret();

        // Check exact Win64 encodings for first bytes.
        let b = e.as_bytes();
        assert_eq!(&b[0..4], &[0x41, 0x57, 0x41, 0x56]); // push r15; push r14
        assert_eq!(&b[4..8], &[0x48, 0x83, 0xEC, 0x28]); // sub rsp, 40
        assert_eq!(b[b.len() - 1], 0xC3); // ret

        // Optionally verify every emitted byte via llvm-mc if installed.
        if let Ok(output) = std::process::Command::new("llvm-mc")
            .args(["-disassemble", "-triple=x86_64-pc-windows-msvc"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                let hex: Vec<String> = b.iter().map(|x| format!("0x{x:02x}")).collect();
                child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(hex.join(" ").as_bytes())?;
                child.wait_with_output()
            })
        {
            assert!(
                output.status.success(),
                "llvm-mc rejected emitted bytes:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let asm = String::from_utf8_lossy(&output.stdout);
            assert!(
                asm.contains("pushq\t%r15") || asm.contains("push\tr15"),
                "{asm}"
            );
            assert!(asm.contains("retq") || asm.contains("ret"), "{asm}");
        }
    }
}
