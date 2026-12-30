//! x86 / x86-64 privileged control registers, MSRs, segment descriptors, and modes.

use crate::system::bus::SystemBus;

pub mod cr0 {
    pub const PE: u64 = 1 << 0;
    pub const MP: u64 = 1 << 1;
    pub const EM: u64 = 1 << 2;
    pub const TS: u64 = 1 << 3;
    pub const ET: u64 = 1 << 4;
    pub const NE: u64 = 1 << 5;
    pub const WP: u64 = 1 << 16;
    pub const AM: u64 = 1 << 18;
    pub const NW: u64 = 1 << 29;
    pub const CD: u64 = 1 << 30;
    pub const PG: u64 = 1 << 31;
}

pub mod cr4 {
    pub const VME: u64 = 1 << 0;
    pub const PVI: u64 = 1 << 1;
    pub const TSD: u64 = 1 << 2;
    pub const DE: u64 = 1 << 3;
    pub const PSE: u64 = 1 << 4;
    pub const PAE: u64 = 1 << 5;
    pub const MCE: u64 = 1 << 6;
    pub const PGE: u64 = 1 << 7;
    pub const PCE: u64 = 1 << 8;
    pub const OSFXSR: u64 = 1 << 9;
    pub const OSXMMEXCPT: u64 = 1 << 10;
    pub const UMIP: u64 = 1 << 11;
    pub const LA57: u64 = 1 << 12;
    pub const FSGSBASE: u64 = 1 << 16;
    pub const PCIDE: u64 = 1 << 17;
    pub const OSXSAVE: u64 = 1 << 18;
    pub const SMEP: u64 = 1 << 20;
    pub const SMAP: u64 = 1 << 21;
    pub const PKE: u64 = 1 << 22;
}

pub mod efer {
    pub const SCE: u64 = 1 << 0;
    pub const LME: u64 = 1 << 8;
    pub const LMA: u64 = 1 << 10;
    pub const NXE: u64 = 1 << 11;
    pub const SVME: u64 = 1 << 12;
    pub const FFXSR: u64 = 1 << 14;
}

pub mod rflags {
    pub const CF: u64 = 1 << 0;
    pub const RESERVED1: u64 = 1 << 1;
    pub const TF: u64 = 1 << 8;
    pub const IF: u64 = 1 << 9;
    pub const IOPL_MASK: u64 = 3 << 12;
    pub const NT: u64 = 1 << 14;
    pub const RF: u64 = 1 << 16;
    pub const VM: u64 = 1 << 17;
    pub const AC: u64 = 1 << 18;
}

pub mod msr {
    pub const IA32_TSC: u32 = 0x0000_0010;
    pub const IA32_PLATFORM_ID: u32 = 0x0000_0017;
    pub const IA32_APIC_BASE: u32 = 0x0000_001B;
    pub const IA32_FEATURE_CONTROL: u32 = 0x0000_003A;
    pub const IA32_BIOS_SIGN_ID: u32 = 0x0000_008B;
    pub const IA32_MTRRCAP: u32 = 0x0000_00FE;
    pub const IA32_SYSENTER_CS: u32 = 0x0000_0174;
    pub const IA32_SYSENTER_ESP: u32 = 0x0000_0175;
    pub const IA32_SYSENTER_EIP: u32 = 0x0000_0176;
    pub const IA32_MCG_CAP: u32 = 0x0000_0179;
    pub const IA32_MCG_STATUS: u32 = 0x0000_017A;
    pub const IA32_MISC_ENABLE: u32 = 0x0000_01A0;
    pub const IA32_DEBUGCTL: u32 = 0x0000_01D9;
    pub const IA32_MTRR_FIX64K_00000: u32 = 0x0000_0250;
    pub const IA32_MTRR_FIX16K_80000: u32 = 0x0000_0258;
    pub const IA32_MTRR_FIX16K_A0000: u32 = 0x0000_0259;
    pub const IA32_MTRR_FIX4K_C0000: u32 = 0x0000_0268;
    pub const IA32_MTRR_FIX4K_F8000: u32 = 0x0000_026F;
    pub const IA32_PAT: u32 = 0x0000_0277;
    pub const IA32_MTRR_DEF_TYPE: u32 = 0x0000_02FF;
    pub const IA32_TSC_DEADLINE: u32 = 0x0000_06E0;
    pub const IA32_X2APIC_BASE: u32 = 0x0000_0800;
    pub const IA32_X2APIC_END: u32 = 0x0000_083F;
    pub const IA32_XSS: u32 = 0x0000_0DA0;
    pub const IA32_EFER: u32 = 0xC000_0080;
    pub const IA32_STAR: u32 = 0xC000_0081;
    pub const IA32_LSTAR: u32 = 0xC000_0082;
    pub const IA32_CSTAR: u32 = 0xC000_0083;
    pub const IA32_SFMASK: u32 = 0xC000_0084;
    pub const IA32_FS_BASE: u32 = 0xC000_0100;
    pub const IA32_GS_BASE: u32 = 0xC000_0101;
    pub const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;
    pub const IA32_TSC_AUX: u32 = 0xC000_0103;
}

/// Architectural execution mode derived from `CR0.PE`, `EFER.LMA`, `CS.L`, `CS.D`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum X86Mode {
    Real,
    Protected16,
    Protected32,
    Compatibility,
    Long64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentReg {
    Es,
    Cs,
    Ss,
    Ds,
    Fs,
    Gs,
}

/// GDTR / IDTR pseudo-descriptor register.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DescriptorTableReg {
    pub base: u64,
    pub limit: u16,
}

/// Hidden + visible state of an x86 segment register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentCache {
    pub selector: u16,
    pub base: u64,
    pub limit: u32,
    /// Access bytes packed as `(byte6_hi << 8) | byte5` (G/D/B/L/AVL in high nibble).
    pub access: u16,
}

impl SegmentCache {
    pub fn real_mode(selector: u16) -> Self {
        Self {
            selector,
            base: u64::from(selector) << 4,
            limit: 0xFFFF,
            access: 0x0093,
        }
    }

    pub fn real_mode_cs(selector: u16) -> Self {
        Self {
            selector,
            base: u64::from(selector) << 4,
            limit: 0xFFFF,
            access: 0x009B,
        }
    }

    pub fn flat_64_code(selector: u16, dpl: u8) -> Self {
        Self {
            selector,
            base: 0,
            limit: 0xFFFF_FFFF,
            // Present=1, S=1, Type=0xA (code rx), L=1, D=0, G=1.
            access: 0xA09A | (u16::from(dpl & 3) << 5),
        }
    }

    pub fn flat_64_data(selector: u16, dpl: u8) -> Self {
        Self {
            selector,
            base: 0,
            limit: 0xFFFF_FFFF,
            // Present=1, S=1, Type=0x2 (data rw), D/B=1, G=1.
            access: 0xC092 | (u16::from(dpl & 3) << 5),
        }
    }

    pub fn dpl(&self) -> u8 {
        ((self.access >> 5) & 0x3) as u8
    }

    pub fn present(&self) -> bool {
        (self.access & 0x0080) != 0
    }

    pub fn is_code(&self) -> bool {
        (self.access & 0x0008) != 0
    }

    pub fn long_mode(&self) -> bool {
        (self.access & 0x2000) != 0
    }

    pub fn default_big(&self) -> bool {
        (self.access & 0x4000) != 0
    }

    pub fn granularity(&self) -> bool {
        (self.access & 0x8000) != 0
    }
}

/// Parsed 8-byte GDT/LDT segment descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentDescriptor {
    pub base: u64,
    pub limit: u32,
    pub access: u16,
}

impl SegmentDescriptor {
    pub fn parse_entry(raw: u64) -> Self {
        let limit_lo = raw & 0xFFFF;
        let limit_hi = (raw >> 48) & 0xF;
        let base_lo = (raw >> 16) & 0xFFFF;
        let base_mid = (raw >> 32) & 0xFF;
        let base_hi = (raw >> 56) & 0xFF;
        let byte5 = ((raw >> 40) & 0xFF) as u16;
        let flags = ((raw >> 52) & 0x0F) as u16;
        let access = byte5 | (flags << 12);
        let raw_limit = (limit_lo | (limit_hi << 16)) as u32;
        let limit = if (flags & 0x8) != 0 {
            (raw_limit << 12) | 0xFFF
        } else {
            raw_limit
        };
        let base = base_lo | (base_mid << 16) | (base_hi << 24);
        Self {
            base,
            limit,
            access,
        }
    }

    pub fn into_cache(self, selector: u16) -> SegmentCache {
        SegmentCache {
            selector,
            base: self.base,
            limit: self.limit,
            access: self.access,
        }
    }
}

/// Fault raised by an invalid or unsupported MSR access.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MsrFault {
    #[error("general protection fault accessing MSR 0x{0:X}")]
    GeneralProtection(u32),
}

/// Architectural MSR bank.
#[derive(Clone, Debug)]
pub struct MsrState {
    pub apic_base: u64,
    pub tsc_aux: u64,
    pub sysenter_cs: u64,
    pub sysenter_esp: u64,
    pub sysenter_eip: u64,
    pub misc_enable: u64,
    pub feature_control: u64,
    pub debugctl: u64,
    pub mcg_status: u64,
    pub pat: u64,
    pub mtrr_fixed: [u64; 11],
    pub mtrr_def_type: u64,
    pub tsc_deadline: u64,
    pub efer: u64,
    pub star: u64,
    pub lstar: u64,
    pub cstar: u64,
    pub sfmask: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub kernel_gs_base: u64,
}

impl Default for MsrState {
    fn default() -> Self {
        Self {
            // Default xAPIC base 0xFEE0_0000, BSP bit (8), global enable bit (11).
            apic_base: 0xFEE0_0900,
            tsc_aux: 0,
            sysenter_cs: 0,
            sysenter_esp: 0,
            sysenter_eip: 0,
            misc_enable: 0x0000_0001,
            // Lock bit set (bit 0) with VMX/SMX disabled — matches non-VMX firmware.
            feature_control: 0x0000_0001,
            debugctl: 0,
            mcg_status: 0,
            // Power-on PAT value per Intel SDM Vol. 3A 11.12.4.
            pat: 0x0007_0406_0007_0406,
            mtrr_fixed: [0; 11],
            mtrr_def_type: 0,
            tsc_deadline: 0,
            efer: 0,
            star: 0,
            lstar: 0,
            cstar: 0,
            sfmask: 0,
            fs_base: 0,
            gs_base: 0,
            kernel_gs_base: 0,
        }
    }
}

impl MsrState {
    pub fn read(&self, index: u32, tsc: u64) -> Result<u64, MsrFault> {
        Ok(match index {
            msr::IA32_TSC => tsc,
            msr::IA32_PLATFORM_ID => 0,
            msr::IA32_APIC_BASE => self.apic_base,
            msr::IA32_FEATURE_CONTROL => self.feature_control,
            msr::IA32_BIOS_SIGN_ID => 0,
            msr::IA32_MTRRCAP => 0x0500, // WC + SMRR absent, 0 variable ranges.
            msr::IA32_SYSENTER_CS => self.sysenter_cs,
            msr::IA32_SYSENTER_ESP => self.sysenter_esp,
            msr::IA32_SYSENTER_EIP => self.sysenter_eip,
            msr::IA32_MCG_CAP => 0, // 0 MCA banks (consistent with CPUID MCE/MCA).
            msr::IA32_MCG_STATUS => self.mcg_status,
            msr::IA32_MISC_ENABLE => self.misc_enable,
            msr::IA32_DEBUGCTL => self.debugctl,
            msr::IA32_PAT => self.pat,
            msr::IA32_MTRR_FIX64K_00000
            | msr::IA32_MTRR_FIX16K_80000..=msr::IA32_MTRR_FIX16K_A0000
            | msr::IA32_MTRR_FIX4K_C0000..=msr::IA32_MTRR_FIX4K_F8000 => {
                self.mtrr_fixed[fixed_mtrr_index(index)]
            }
            msr::IA32_MTRR_DEF_TYPE => self.mtrr_def_type,
            msr::IA32_TSC_DEADLINE => self.tsc_deadline,
            msr::IA32_XSS => 0, // No supervisor XSAVE states advertised (CPUID.0DH:01H:ECX == 0).
            msr::IA32_EFER => self.efer,
            msr::IA32_STAR => self.star,
            msr::IA32_LSTAR => self.lstar,
            msr::IA32_CSTAR => self.cstar,
            msr::IA32_SFMASK => self.sfmask,
            msr::IA32_FS_BASE => self.fs_base,
            msr::IA32_GS_BASE => self.gs_base,
            msr::IA32_KERNEL_GS_BASE => self.kernel_gs_base,
            msr::IA32_TSC_AUX => self.tsc_aux,
            _ => return Err(MsrFault::GeneralProtection(index)),
        })
    }

    pub fn write(&mut self, index: u32, value: u64) -> Result<(), MsrFault> {
        match index {
            msr::IA32_APIC_BASE => self.apic_base = value,
            msr::IA32_FEATURE_CONTROL => {
                // Architectural lock bit (bit 0) raises #GP on subsequent writes.
                if (self.feature_control & 1) != 0 {
                    return Err(MsrFault::GeneralProtection(index));
                }
                self.feature_control = value;
            }
            msr::IA32_BIOS_SIGN_ID => {}
            msr::IA32_SYSENTER_CS => self.sysenter_cs = value & 0xFFFF,
            msr::IA32_SYSENTER_ESP => self.sysenter_esp = value,
            msr::IA32_SYSENTER_EIP => self.sysenter_eip = value,
            msr::IA32_MCG_STATUS => self.mcg_status = value,
            msr::IA32_MISC_ENABLE => self.misc_enable = value,
            msr::IA32_DEBUGCTL => self.debugctl = value,
            msr::IA32_PAT => self.pat = value,
            msr::IA32_MTRR_FIX64K_00000
            | msr::IA32_MTRR_FIX16K_80000..=msr::IA32_MTRR_FIX16K_A0000
            | msr::IA32_MTRR_FIX4K_C0000..=msr::IA32_MTRR_FIX4K_F8000 => {
                self.mtrr_fixed[fixed_mtrr_index(index)] = value;
            }
            msr::IA32_MTRR_DEF_TYPE => self.mtrr_def_type = value,
            msr::IA32_TSC_DEADLINE => self.tsc_deadline = value,
            msr::IA32_XSS => {
                // Only bit mask 0 is valid when CPUID.0DH:01H:ECX == 0 (Intel SDM Vol. 3A 13.12).
                if value != 0 {
                    return Err(MsrFault::GeneralProtection(index));
                }
            }
            msr::IA32_EFER => {
                // LMA (bit 10) is read-only hardware state.
                self.efer = (self.efer & efer::LMA) | (value & !efer::LMA);
            }
            msr::IA32_STAR => self.star = value,
            msr::IA32_LSTAR => self.lstar = value,
            msr::IA32_CSTAR => self.cstar = value,
            msr::IA32_SFMASK => self.sfmask = value,
            msr::IA32_FS_BASE => self.fs_base = value,
            msr::IA32_GS_BASE => self.gs_base = value,
            msr::IA32_KERNEL_GS_BASE => self.kernel_gs_base = value,
            msr::IA32_TSC_AUX => self.tsc_aux = value & 0xFFFF_FFFF,
            _ => return Err(MsrFault::GeneralProtection(index)),
        }
        Ok(())
    }
}

fn fixed_mtrr_index(index: u32) -> usize {
    match index {
        msr::IA32_MTRR_FIX64K_00000 => 0,
        msr::IA32_MTRR_FIX16K_80000 => 1,
        msr::IA32_MTRR_FIX16K_A0000 => 2,
        other => 3 + (other - msr::IA32_MTRR_FIX4K_C0000) as usize,
    }
}

/// Privileged CPU state for x86 / x86-64 full-system emulation.
#[derive(Clone, Debug)]
pub struct X86SystemState {
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub dr: [u64; 8],
    pub xcr0: u64,
    pub gdtr: DescriptorTableReg,
    pub idtr: DescriptorTableReg,
    pub ldtr: SegmentCache,
    pub tr: SegmentCache,
    pub es: SegmentCache,
    pub cs: SegmentCache,
    pub ss: SegmentCache,
    pub ds: SegmentCache,
    pub fs: SegmentCache,
    pub gs: SegmentCache,
    pub msrs: MsrState,
    pub a20_enabled: bool,
    pub halted: bool,
    pub interrupt_shadow: bool,
    /// Tracks active exception delivery depth for `#DF` / triple-fault detection.
    pub exception_depth: u8,
    pub triple_faulted: bool,
}

impl Default for X86SystemState {
    fn default() -> Self {
        Self::reset_real_mode()
    }
}

impl X86SystemState {
    /// Power-on reset state matching Intel SDM Vol. 3A 9.1 (Real Mode at `F000:FFF0`).
    pub fn reset_real_mode() -> Self {
        let mut cs = SegmentCache::real_mode_cs(0xF000);
        cs.base = 0xFFFF_0000;
        Self {
            cr0: 0x6000_0010, // CD | NW | ET
            cr2: 0,
            cr3: 0,
            cr4: 0,
            cr8: 0,
            dr: [0, 0, 0, 0, 0, 0, 0xFFFF_0FF0, 0x0000_0400],
            xcr0: 0x1, // x87 bit always set.
            gdtr: DescriptorTableReg {
                base: 0,
                limit: 0xFFFF,
            },
            idtr: DescriptorTableReg {
                base: 0,
                limit: 0x03FF,
            },
            ldtr: SegmentCache::real_mode(0),
            tr: SegmentCache::real_mode(0),
            es: SegmentCache::real_mode(0),
            cs,
            ss: SegmentCache::real_mode(0),
            ds: SegmentCache::real_mode(0),
            fs: SegmentCache::real_mode(0),
            gs: SegmentCache::real_mode(0),
            msrs: MsrState::default(),
            a20_enabled: true,
            halted: false,
            interrupt_shadow: false,
            exception_depth: 0,
            triple_faulted: false,
        }
    }

    /// Flat 64-bit long-mode kernel entry state (for direct bzImage / unit tests).
    pub fn long_mode_flat(cr3: u64) -> Self {
        let mut s = Self::reset_real_mode();
        s.cr0 = cr0::PE | cr0::MP | cr0::ET | cr0::NE | cr0::WP | cr0::PG;
        s.cr3 = cr3;
        s.cr4 = cr4::PAE | cr4::PGE | cr4::OSFXSR | cr4::OSXMMEXCPT;
        s.msrs.efer = efer::SCE | efer::LME | efer::LMA | efer::NXE;
        s.cs = SegmentCache::flat_64_code(0x10, 0);
        let data = SegmentCache::flat_64_data(0x18, 0);
        s.ds = data;
        s.es = data;
        s.ss = data;
        s.fs = data;
        s.gs = data;
        s.idtr = DescriptorTableReg { base: 0, limit: 0 };
        s
    }

    pub fn mode(&self) -> X86Mode {
        if (self.cr0 & cr0::PE) == 0 {
            return X86Mode::Real;
        }
        if (self.msrs.efer & efer::LMA) != 0 {
            return if self.cs.long_mode() {
                X86Mode::Long64
            } else {
                X86Mode::Compatibility
            };
        }
        if self.cs.default_big() {
            X86Mode::Protected32
        } else {
            X86Mode::Protected16
        }
    }

    pub fn cpl(&self) -> u8 {
        if (self.cr0 & cr0::PE) == 0 {
            0
        } else {
            self.cs.dpl()
        }
    }

    /// Write `CR0` and update `EFER.LMA` automatically per Intel SDM Vol. 3A 9.8.5.
    pub fn write_cr0(&mut self, value: u64) {
        self.cr0 = value | cr0::ET;
        self.sync_lma();
    }

    /// Write `IA32_EFER` via MSR interface and update `EFER.LMA` accordingly.
    pub fn write_efer(&mut self, value: u64) {
        let _ = self.msrs.write(msr::IA32_EFER, value);
        self.sync_lma();
    }

    fn sync_lma(&mut self) {
        let active = (self.cr0 & cr0::PG) != 0 && (self.msrs.efer & efer::LME) != 0;
        if active {
            self.msrs.efer |= efer::LMA;
        } else {
            self.msrs.efer &= !efer::LMA;
        }
    }

    /// Execute `SWAPGS`: swap `IA32_GS_BASE` and `IA32_KERNEL_GS_BASE`.
    pub fn swapgs(&mut self) {
        std::mem::swap(&mut self.msrs.gs_base, &mut self.msrs.kernel_gs_base);
        self.gs.base = self.msrs.gs_base;
    }

    /// Load a segment register from `GDTR` (or `LDTR` if TI=1), or compute real-mode base.
    pub fn load_segment(&mut self, bus: &mut SystemBus, reg: SegmentReg, selector: u16) -> bool {
        let cache = if (self.cr0 & cr0::PE) == 0 {
            if reg == SegmentReg::Cs {
                SegmentCache::real_mode_cs(selector)
            } else {
                SegmentCache::real_mode(selector)
            }
        } else {
            let table_ti = (selector & 0x04) != 0;
            let (base, limit) = if table_ti {
                (self.ldtr.base, self.ldtr.limit as u64)
            } else {
                (self.gdtr.base, u64::from(self.gdtr.limit))
            };
            let idx = u64::from(selector & !0x07);
            if idx == 0 && reg != SegmentReg::Cs {
                SegmentCache {
                    selector,
                    base: 0,
                    limit: 0,
                    access: 0,
                }
            } else if idx + 7 > limit {
                return false;
            } else {
                let raw = bus.read_phys_u64(base + idx);
                let mut c = SegmentDescriptor::parse_entry(raw).into_cache(selector);
                if matches!(reg, SegmentReg::Fs | SegmentReg::Gs)
                    && (self.msrs.efer & efer::LMA) != 0
                {
                    c.base = if reg == SegmentReg::Fs {
                        self.msrs.fs_base
                    } else {
                        self.msrs.gs_base
                    };
                }
                c
            }
        };
        match reg {
            SegmentReg::Es => self.es = cache,
            SegmentReg::Cs => self.cs = cache,
            SegmentReg::Ss => self.ss = cache,
            SegmentReg::Ds => self.ds = cache,
            SegmentReg::Fs => self.fs = cache,
            SegmentReg::Gs => self.gs = cache,
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_transitions_and_descriptor_decoding() {
        let mut cpu = X86SystemState::reset_real_mode();
        assert_eq!(cpu.mode(), X86Mode::Real);

        // Enable protected mode + 32-bit CS descriptor (base=0, limit=4GiB, G=1, D=1, P=1, code).
        let raw_cs32: u64 = 0x00CF_9A00_0000_FFFF;
        let desc = SegmentDescriptor::parse_entry(raw_cs32);
        assert_eq!(desc.base, 0);
        assert_eq!(desc.limit, 0xFFFF_FFFF);
        assert!(desc.into_cache(0x08).default_big());
        assert!(desc.into_cache(0x08).is_code());
        assert!(desc.into_cache(0x08).present());

        cpu.write_cr0(cpu.cr0 | cr0::PE);
        cpu.cs = desc.into_cache(0x08);
        assert_eq!(cpu.mode(), X86Mode::Protected32);

        // Enable LME + PG -> LMA becomes 1; with L=1 CS -> Long64.
        cpu.write_efer(efer::LME | efer::NXE);
        assert_eq!(cpu.msrs.efer & efer::LMA, 0);
        cpu.write_cr0(cpu.cr0 | cr0::PG);
        assert_ne!(cpu.msrs.efer & efer::LMA, 0);
        assert_eq!(cpu.mode(), X86Mode::Compatibility);

        cpu.cs = SegmentCache::flat_64_code(0x10, 0);
        assert_eq!(cpu.mode(), X86Mode::Long64);

        // SWAPGS swaps GS_BASE and KERNEL_GS_BASE.
        cpu.msrs.write(msr::IA32_GS_BASE, 0x1111).unwrap();
        cpu.msrs.write(msr::IA32_KERNEL_GS_BASE, 0x2222).unwrap();
        cpu.swapgs();
        assert_eq!(cpu.msrs.gs_base, 0x2222);
        assert_eq!(cpu.msrs.kernel_gs_base, 0x1111);
        assert_eq!(cpu.gs.base, 0x2222);

        // Locked IA32_FEATURE_CONTROL rejects writes with #GP; DEBUGCTL is RW; PLATFORM_ID is 0.
        assert_eq!(cpu.msrs.read(msr::IA32_FEATURE_CONTROL, 0).unwrap(), 1);
        assert!(matches!(
            cpu.msrs.write(msr::IA32_FEATURE_CONTROL, 0),
            Err(MsrFault::GeneralProtection(msr::IA32_FEATURE_CONTROL))
        ));
        assert_eq!(cpu.msrs.read(msr::IA32_PLATFORM_ID, 0).unwrap(), 0);
        cpu.msrs.write(msr::IA32_DEBUGCTL, 0x03).unwrap();
        assert_eq!(cpu.msrs.read(msr::IA32_DEBUGCTL, 0).unwrap(), 0x03);

        // MCA and fixed-range MTRRs match advertised CPUID MCE/MCA and MTRRCAP.FIX=1.
        assert_eq!(cpu.msrs.read(msr::IA32_MCG_CAP, 0).unwrap(), 0);
        assert!(matches!(
            cpu.msrs.write(msr::IA32_MCG_CAP, 1),
            Err(MsrFault::GeneralProtection(msr::IA32_MCG_CAP))
        ));
        cpu.msrs.write(msr::IA32_MCG_STATUS, 0x04).unwrap();
        assert_eq!(cpu.msrs.read(msr::IA32_MCG_STATUS, 0).unwrap(), 0x04);
        assert_eq!(
            cpu.msrs.read(msr::IA32_MTRRCAP, 0).unwrap() & (1 << 8),
            1 << 8
        );
        for (slot, m) in [
            msr::IA32_MTRR_FIX64K_00000,
            msr::IA32_MTRR_FIX16K_80000,
            msr::IA32_MTRR_FIX16K_A0000,
            msr::IA32_MTRR_FIX4K_C0000,
            msr::IA32_MTRR_FIX4K_F8000,
        ]
        .into_iter()
        .enumerate()
        {
            let val = 0x0606_0606_0606_0600u64 | (slot as u64);
            cpu.msrs.write(m, val).unwrap();
            assert_eq!(cpu.msrs.read(m, 0).unwrap(), val);
        }

        // IA32_XSS matches CPUID.0DH:01H (XSAVES=1, supported supervisor states=0).
        assert_eq!(cpu.msrs.read(msr::IA32_XSS, 0).unwrap(), 0);
        cpu.msrs.write(msr::IA32_XSS, 0).unwrap();
        assert!(matches!(
            cpu.msrs.write(msr::IA32_XSS, 1),
            Err(MsrFault::GeneralProtection(msr::IA32_XSS))
        ));

        // Unknown MSR raises #GP.
        assert!(matches!(
            cpu.msrs.read(0xDEAD_BEEF, 0),
            Err(MsrFault::GeneralProtection(0xDEAD_BEEF))
        ));
    }
}
