//! Concrete legacy x87/SSE save area. SLEIGH owns instruction decoding and
//! supplies the effective address through the four FXSAVE/FXRSTOR userops.
use anyhow::{Result, ensure};

use crate::{Emulator, GuestTrap};

// Model the SSE exception, rounding, DAZ and FTZ bits, not vendor extensions.
const MXCSR_MASK: u32 = 0xffff;

/// Exact modeled legacy FP state, including bytes in empty x87 slots.
/// Unlike the ABI-preserved snapshot, this has no callee-save filtering.
/// AVX upper halves, opmasks, XSAVE components and memory are outside this view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyFpState {
    pub control: u16,
    pub status: u16,
    pub tags: u16,
    pub opcode: u16,
    pub instruction_pointer: u64,
    pub data_pointer: u64,
    pub instruction_selector: u16,
    pub data_selector: u16,
    pub mxcsr: u32,
    pub st: [[u8; 10]; 8],
    pub xmm: Vec<[u8; 16]>,
}

fn word(area: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(area[i..i + 2].try_into().unwrap())
}

fn dword(area: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(area[i..i + 4].try_into().unwrap())
}

fn full_tag(st: &[u8; 10]) -> u16 {
    let sig = u64::from_le_bytes(st[..8].try_into().unwrap());
    let exp = u16::from_le_bytes(st[8..].try_into().unwrap()) & 0x7fff;
    if exp == 0 && sig == 0 {
        1
    } else if exp != 0 && exp != 0x7fff && sig >> 63 != 0 {
        0
    } else {
        2
    }
}

impl Emulator {
    fn fx_read<const N: usize>(&mut self, name: &str) -> Result<[u8; N]> {
        let (space, offset, size) = self.register_location(name)?;
        ensure!(size as usize == N, "unexpected width for {name}");
        Ok(self.state.read_space(space, offset, N)?.try_into().unwrap())
    }

    fn fx_write(&mut self, name: &str, data: &[u8]) -> Result<()> {
        let (space, offset, size) = self.register_location(name)?;
        ensure!(size as usize == data.len(), "unexpected width for {name}");
        self.state.write_space(space, offset, data)
    }

    /// Capture the modeled x87 and SSE register state without narrowing.
    pub fn snapshot_legacy_fp(&mut self) -> Result<LegacyFpState> {
        ensure!(self.arch.name.starts_with("x86:"), "not an x86 target");
        let mut st = [[0; 10]; 8];
        for (i, slot) in st.iter_mut().enumerate() {
            *slot = self.fx_read(&format!("ST{i}"))?;
        }
        let count = if self.arch.pointer_size == 8 { 16 } else { 8 };
        let mut xmm = Vec::with_capacity(count);
        for i in 0..count {
            xmm.push(self.fx_read(&format!("XMM{i}"))?);
        }
        Ok(LegacyFpState {
            control: self.read_register_u64("FPUControlWord")? as u16,
            status: self.read_register_u64("FPUStatusWord")? as u16,
            tags: self.read_register_u64("FPUTagWord")? as u16,
            opcode: self.read_register_u64("FPULastInstructionOpcode")? as u16,
            instruction_pointer: self.read_register_u64("FPUInstructionPointer")?,
            data_pointer: self.read_register_u64("FPUDataPointer")?,
            instruction_selector: self.read_register_u64("FPUPointerSelector")? as u16,
            data_selector: self.read_register_u64("FPUDataSelector")? as u16,
            mxcsr: self.read_register_u64("MXCSR")? as u32,
            st,
            xmm,
        })
    }

    pub(crate) fn fx_state_userop(&mut self, addr: u64, restore: bool, wide: bool) -> Result<()> {
        ensure!(
            self.arch.name.starts_with("x86:") && (!wide || self.arch.pointer_size == 8),
            "invalid FXSAVE/FXRSTOR architecture"
        );
        ensure!(
            !self.shadow_mode.is_on(),
            "FXSAVE/FXRSTOR shadow semantics not modeled"
        );
        let trap = GuestTrap::X86GeneralProtection {
            pc: self.current_instruction_pc(),
        };
        if addr & 15 != 0 {
            return Err(trap.into());
        }
        let count = if self.arch.pointer_size == 8 { 16 } else { 8 };
        let len = 160 + 16 * count;
        let ram = self.state.ram_space();
        if restore {
            // Validate every memory access and MXCSR before touching registers.
            let image = self.state.read_space(ram, addr, len)?;
            let mxcsr = dword(&image, 24);
            if mxcsr & !MXCSR_MASK != 0 {
                return Err(trap.into());
            }
            // Validate register locations/widths before modifying any state.
            let _ = self.snapshot_legacy_fp()?;
            let status = word(&image, 2);
            let top = (status >> 11) & 7;
            let mut tags = 0;
            for i in 0..8 {
                let st: &[u8; 10] = image[32 + 16 * i..42 + 16 * i].try_into().unwrap();
                let physical = (top as usize + i) & 7;
                let tag = if image[4] & (1 << physical) == 0 {
                    3
                } else {
                    full_tag(st)
                };
                tags |= tag << (2 * physical);
                self.fx_write(&format!("ST{i}"), st)?;
            }
            for i in 0..count {
                self.fx_write(&format!("XMM{i}"), &image[160 + 16 * i..176 + 16 * i])?;
            }
            let (ip, dp) = if wide {
                (
                    u64::from_le_bytes(image[8..16].try_into().unwrap()),
                    u64::from_le_bytes(image[16..24].try_into().unwrap()),
                )
            } else {
                (u64::from(dword(&image, 8)), u64::from(dword(&image, 16)))
            };
            for (name, val) in [
                ("FPUControlWord", u64::from(word(&image, 0))),
                ("FPUStatusWord", u64::from(status)),
                ("FPUTagWord", u64::from(tags)),
                (
                    "FPULastInstructionOpcode",
                    u64::from(word(&image, 6) & 0x7ff),
                ),
                ("FPUInstructionPointer", ip),
                ("FPUDataPointer", dp),
                (
                    "FPUPointerSelector",
                    if wide { 0 } else { u64::from(word(&image, 12)) },
                ),
                (
                    "FPUDataSelector",
                    if wide { 0 } else { u64::from(word(&image, 20)) },
                ),
                ("MXCSR", u64::from(mxcsr)),
                ("C0", u64::from((status >> 8) & 1)),
                ("C1", u64::from((status >> 9) & 1)),
                ("C2", u64::from((status >> 10) & 1)),
                ("C3", u64::from((status >> 14) & 1)),
            ] {
                self.write_register_u64(name, val)?;
            }
            self.notify_mem(
                addr,
                len as u32,
                false,
                u64::from_le_bytes(image[..8].try_into().unwrap()),
            );
        } else {
            let state = self.snapshot_legacy_fp()?;
            let mut image = vec![0; len];
            image[..2].copy_from_slice(&state.control.to_le_bytes());
            image[2..4].copy_from_slice(&state.status.to_le_bytes());
            for i in 0..8 {
                if (state.tags >> (2 * i)) & 3 != 3 {
                    image[4] |= 1 << i;
                }
            }
            image[6..8].copy_from_slice(&(state.opcode & 0x7ff).to_le_bytes());
            if wide {
                image[8..16].copy_from_slice(&state.instruction_pointer.to_le_bytes());
                image[16..24].copy_from_slice(&state.data_pointer.to_le_bytes());
            } else {
                image[8..12].copy_from_slice(&(state.instruction_pointer as u32).to_le_bytes());
                image[12..14].copy_from_slice(&state.instruction_selector.to_le_bytes());
                image[16..20].copy_from_slice(&(state.data_pointer as u32).to_le_bytes());
                image[20..22].copy_from_slice(&state.data_selector.to_le_bytes());
            }
            image[24..28].copy_from_slice(&state.mxcsr.to_le_bytes());
            image[28..32].copy_from_slice(&MXCSR_MASK.to_le_bytes());
            for (i, st) in state.st.iter().enumerate() {
                image[32 + 16 * i..42 + 16 * i].copy_from_slice(st);
            }
            for (i, xmm) in state.xmm.iter().enumerate() {
                image[160 + 16 * i..176 + 16 * i].copy_from_slice(xmm);
            }
            self.state.write_space(ram, addr, &image)?;
            for page in self.state.exec_pages_written(addr, len) {
                self.block_cache.note_exec_write(page & !0xfff);
            }
            self.notify_mem(
                addr,
                len as u32,
                true,
                u64::from_le_bytes(image[..8].try_into().unwrap()),
            );
        }
        Ok(())
    }
}
