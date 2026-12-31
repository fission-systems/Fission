//! Single-pass AArch64 (ARMv8-A) fixed-width instruction encoder (zero dependencies).

/// 64-bit AArch64 general-purpose registers (`0..=30`, plus `Xzr = 31`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum A64Reg {
    X0 = 0,
    X1 = 1,
    X2 = 2,
    X3 = 3,
    X9 = 9,
    X10 = 10,
    X11 = 11,
    X12 = 12,
    X13 = 13,
    X14 = 14,
    X19 = 19,
    X20 = 20,
    X21 = 21,
    X22 = 22,
    X29 = 29,
    X30 = 30,
    Sp = 31,
}

impl A64Reg {
    #[inline]
    pub const fn enc(self) -> u32 {
        self as u32
    }
}

/// ARMv8-A condition codes.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum A64Cond {
    Eq = 0x0,
    Ne = 0x1,
    Hs = 0x2, // unsigned >= (C=1)
    Lo = 0x3, // unsigned <  (C=0)
    Vs = 0x6, // overflow    (V=1)
    Hi = 0x8, // unsigned >
    Ls = 0x9, // unsigned <=
    Ge = 0xA, // signed >=
    Lt = 0xB, // signed <
    Gt = 0xC, // signed >
    Le = 0xD, // signed <=
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct A64Patch(pub usize);

/// Compact little-endian ARMv8-A instruction emitter.
#[derive(Clone, Debug, Default)]
pub struct A64Emitter {
    buf: Vec<u8>,
}

impl A64Emitter {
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

    pub fn position(&self) -> usize {
        self.buf.len()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    fn emit(&mut self, insn: u32) {
        self.buf.extend_from_slice(&insn.to_le_bytes());
    }

    pub fn nop(&mut self) {
        self.emit(0xD503_201F);
    }

    pub fn ret(&mut self) {
        self.emit(0xD65F_03C0);
    }

    pub fn br(&mut self, rn: A64Reg) {
        self.emit(0xD61F_0000 | (rn.enc() << 5));
    }

    pub fn blr(&mut self, rn: A64Reg) {
        self.emit(0xD63F_0000 | (rn.enc() << 5));
    }

    pub fn stp_pre(&mut self, rt: A64Reg, rt2: A64Reg, rn: A64Reg, imm_bytes: i32) {
        debug_assert_eq!(imm_bytes % 8, 0);
        let imm7 = ((imm_bytes / 8) as u32) & 0x7F;
        self.emit(0xA980_0000 | (imm7 << 15) | (rt2.enc() << 10) | (rn.enc() << 5) | rt.enc());
    }

    pub fn stp_off(&mut self, rt: A64Reg, rt2: A64Reg, rn: A64Reg, imm_bytes: i32) {
        debug_assert_eq!(imm_bytes % 8, 0);
        let imm7 = ((imm_bytes / 8) as u32) & 0x7F;
        self.emit(0xA900_0000 | (imm7 << 15) | (rt2.enc() << 10) | (rn.enc() << 5) | rt.enc());
    }

    pub fn ldp_off(&mut self, rt: A64Reg, rt2: A64Reg, rn: A64Reg, imm_bytes: i32) {
        debug_assert_eq!(imm_bytes % 8, 0);
        let imm7 = ((imm_bytes / 8) as u32) & 0x7F;
        self.emit(0xA940_0000 | (imm7 << 15) | (rt2.enc() << 10) | (rn.enc() << 5) | rt.enc());
    }

    pub fn ldp_post(&mut self, rt: A64Reg, rt2: A64Reg, rn: A64Reg, imm_bytes: i32) {
        debug_assert_eq!(imm_bytes % 8, 0);
        let imm7 = ((imm_bytes / 8) as u32) & 0x7F;
        self.emit(0xA8C0_0000 | (imm7 << 15) | (rt2.enc() << 10) | (rn.enc() << 5) | rt.enc());
    }

    pub fn mov_r64_r64(&mut self, rd: A64Reg, rm: A64Reg) {
        if rd != rm {
            self.emit(0xAA00_03E0 | (rm.enc() << 16) | rd.enc());
        }
    }

    pub fn mov_r64_imm64(&mut self, rd: A64Reg, imm: u64) {
        if imm == 0 {
            self.emit(0xD280_0000 | rd.enc());
            return;
        }
        let mut first = true;
        for shift in 0..4u32 {
            let chunk = ((imm >> (shift * 16)) & 0xFFFF) as u32;
            if chunk != 0 {
                let op = if first { 0xD280_0000 } else { 0xF280_0000 };
                self.emit(op | (shift << 21) | (chunk << 5) | rd.enc());
                first = false;
            }
        }
    }

    pub fn ldr_u64(&mut self, rt: A64Reg, rn: A64Reg, off: u32) {
        debug_assert_eq!(off % 8, 0);
        self.emit(0xF940_0000 | ((off / 8) << 10) | (rn.enc() << 5) | rt.enc());
    }

    pub fn ldr_u32(&mut self, rt: A64Reg, rn: A64Reg, off: u32) {
        debug_assert_eq!(off % 4, 0);
        self.emit(0xB940_0000 | ((off / 4) << 10) | (rn.enc() << 5) | rt.enc());
    }

    pub fn ldr_u16(&mut self, rt: A64Reg, rn: A64Reg, off: u32) {
        debug_assert_eq!(off % 2, 0);
        self.emit(0x7940_0000 | ((off / 2) << 10) | (rn.enc() << 5) | rt.enc());
    }

    pub fn ldr_u8(&mut self, rt: A64Reg, rn: A64Reg, off: u32) {
        self.emit(0x3940_0000 | (off << 10) | (rn.enc() << 5) | rt.enc());
    }

    pub fn str_u64(&mut self, rt: A64Reg, rn: A64Reg, off: u32) {
        debug_assert_eq!(off % 8, 0);
        self.emit(0xF900_0000 | ((off / 8) << 10) | (rn.enc() << 5) | rt.enc());
    }

    pub fn str_u32(&mut self, rt: A64Reg, rn: A64Reg, off: u32) {
        debug_assert_eq!(off % 4, 0);
        self.emit(0xB900_0000 | ((off / 4) << 10) | (rn.enc() << 5) | rt.enc());
    }

    pub fn str_u16(&mut self, rt: A64Reg, rn: A64Reg, off: u32) {
        debug_assert_eq!(off % 2, 0);
        self.emit(0x7900_0000 | ((off / 2) << 10) | (rn.enc() << 5) | rt.enc());
    }

    pub fn str_u8(&mut self, rt: A64Reg, rn: A64Reg, off: u32) {
        self.emit(0x3900_0000 | (off << 10) | (rn.enc() << 5) | rt.enc());
    }

    pub fn add_r64(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) {
        self.emit(0x8B00_0000 | (rm.enc() << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn adds_r64(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) {
        self.emit(0xAB00_0000 | (rm.enc() << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn adds_r32(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) {
        self.emit(0x2B00_0000 | (rm.enc() << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn sub_r64(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) {
        self.emit(0xCB00_0000 | (rm.enc() << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn subs_r64(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) {
        self.emit(0xEB00_0000 | (rm.enc() << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn subs_r32(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) {
        self.emit(0x6B00_0000 | (rm.enc() << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn subs_imm12(&mut self, rd: A64Reg, rn: A64Reg, imm12: u32) {
        self.emit(0xF100_0000 | ((imm12 & 0xFFF) << 10) | (rn.enc() << 5) | rd.enc());
    }

    pub fn cmp_r64(&mut self, rn: A64Reg, rm: A64Reg) {
        self.emit(0xEB00_001F | (rm.enc() << 16) | (rn.enc() << 5));
    }

    pub fn and_r64(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) {
        self.emit(0x8A00_0000 | (rm.enc() << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn orr_r64(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) {
        self.emit(0xAA00_0000 | (rm.enc() << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn eor_r64(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) {
        self.emit(0xCA00_0000 | (rm.enc() << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn mvn_r64(&mut self, rd: A64Reg, rm: A64Reg) {
        self.emit(0xAA20_03E0 | (rm.enc() << 16) | rd.enc());
    }

    pub fn mul_r64(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) {
        self.emit(0x9B00_7C00 | (rm.enc() << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn udiv_r64(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) {
        self.emit(0x9AC0_0800 | (rm.enc() << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn sdiv_r64(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) {
        self.emit(0x9AC0_0C00 | (rm.enc() << 16) | (rn.enc() << 5) | rd.enc());
    }

    /// `rd = ra - rn * rm` (pairs with `udiv`/`sdiv` for exact zero-trap remainder).
    pub fn msub_r64(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg, ra: A64Reg) {
        self.emit(0x9B00_8000 | (rm.enc() << 16) | (ra.enc() << 10) | (rn.enc() << 5) | rd.enc());
    }

    pub fn lsl_imm(&mut self, rd: A64Reg, rn: A64Reg, shift: u32) {
        let s = shift & 63;
        if s == 0 {
            self.mov_r64_r64(rd, rn);
        } else {
            let immr = (64 - s) & 63;
            let imms = 63 - s;
            self.emit(0xD340_0000 | (immr << 16) | (imms << 10) | (rn.enc() << 5) | rd.enc());
        }
    }

    pub fn lsr_imm(&mut self, rd: A64Reg, rn: A64Reg, shift: u32) {
        let s = shift & 63;
        self.emit(0xD340_FC00 | (s << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn asr_imm(&mut self, rd: A64Reg, rn: A64Reg, shift: u32) {
        let s = shift & 63;
        self.emit(0x9340_FC00 | (s << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn lslv(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) {
        self.emit(0x9AC0_2000 | (rm.enc() << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn lsrv(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) {
        self.emit(0x9AC0_2400 | (rm.enc() << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn asrv(&mut self, rd: A64Reg, rn: A64Reg, rm: A64Reg) {
        self.emit(0x9AC0_2800 | (rm.enc() << 16) | (rn.enc() << 5) | rd.enc());
    }

    pub fn clz_r64(&mut self, rd: A64Reg, rn: A64Reg) {
        self.emit(0xDAC0_1000 | (rn.enc() << 5) | rd.enc());
    }

    /// Exact 64-bit `POPCOUNT` via ARMv8-A NEON (`fmov d0, rn; cnt v0.8b, v0.8b; addv b0, v0.8b; umov rd, v0.b[0]`).
    pub fn popcnt_r64(&mut self, rd: A64Reg, rn: A64Reg) {
        self.emit(0x9E67_0000 | (rn.enc() << 5)); // fmov d0, rn
        self.emit(0x0E20_5800); // cnt v0.8b, v0.8b
        self.emit(0x0E31_B800); // addv b0, v0.8b
        self.emit(0x0E01_3C00 | rd.enc()); // umov wd, v0.b[0] (zero-extends into Xd)
    }

    pub fn uxtb(&mut self, rd: A64Reg, rn: A64Reg) {
        self.emit(0xD340_1C00 | (rn.enc() << 5) | rd.enc());
    }

    pub fn uxth(&mut self, rd: A64Reg, rn: A64Reg) {
        self.emit(0xD340_3C00 | (rn.enc() << 5) | rd.enc());
    }

    pub fn sxtb(&mut self, rd: A64Reg, rn: A64Reg) {
        self.emit(0x9340_1C00 | (rn.enc() << 5) | rd.enc());
    }

    pub fn sxth(&mut self, rd: A64Reg, rn: A64Reg) {
        self.emit(0x9340_3C00 | (rn.enc() << 5) | rd.enc());
    }

    pub fn sxtw(&mut self, rd: A64Reg, rn: A64Reg) {
        self.emit(0x9340_7C00 | (rn.enc() << 5) | rd.enc());
    }

    pub fn mov_r32_r32(&mut self, rd: A64Reg, rm: A64Reg) {
        self.emit(0x2A00_03E0 | (rm.enc() << 16) | rd.enc());
    }

    pub fn cset(&mut self, rd: A64Reg, cond: A64Cond) {
        let inv = ((cond as u32) ^ 1) & 0xF;
        self.emit(0x9A9F_07E0 | (inv << 12) | rd.enc());
    }

    pub fn b_patchable(&mut self) -> A64Patch {
        let pos = self.buf.len();
        self.emit(0x1400_0000);
        A64Patch(pos)
    }

    pub fn b_cond_patchable(&mut self, cond: A64Cond) -> A64Patch {
        let pos = self.buf.len();
        self.emit(0x5400_0000 | (cond as u32));
        A64Patch(pos)
    }

    pub fn cbz_patchable(&mut self, rt: A64Reg) -> A64Patch {
        let pos = self.buf.len();
        self.emit(0xB400_0000 | rt.enc());
        A64Patch(pos)
    }

    pub fn cbnz_patchable(&mut self, rt: A64Reg) -> A64Patch {
        let pos = self.buf.len();
        self.emit(0xB500_0000 | rt.enc());
        A64Patch(pos)
    }

    pub fn patch_b(&mut self, patch: A64Patch, target: usize) {
        let diff = (target as i64 - patch.0 as i64) >> 2;
        let word = 0x1400_0000u32 | ((diff as u32) & 0x03FF_FFFF);
        self.buf[patch.0..patch.0 + 4].copy_from_slice(&word.to_le_bytes());
    }

    pub fn patch_cond_or_cbz(&mut self, patch: A64Patch, target: usize) {
        let cur = u32::from_le_bytes(self.buf[patch.0..patch.0 + 4].try_into().unwrap());
        let diff = (target as i64 - patch.0 as i64) >> 2;
        let imm19 = ((diff as u32) & 0x7_FFFF) << 5;
        let patched = (cur & !(0x7_FFFF << 5)) | imm19;
        self.buf[patch.0..patch.0 + 4].copy_from_slice(&patched.to_le_bytes());
    }
}
