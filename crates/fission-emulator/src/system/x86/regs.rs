//! x86 / x86-64 privileged control registers, MSRs, segment descriptors, and modes.
//!
//! A write that the architecture refuses is a [`StateFault::GeneralProtection`]
//! and changes nothing. A write that is legal but asks for something this
//! machine does not model is a [`StateFault::Unsupported`], which stops the run
//! instead of being stored and ignored.

use crate::system::x86::mmu::{PHYS_ADDR_BITS, is_canonical};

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

    /// The architecturally defined bits; writes to the others are ignored.
    pub const DEFINED: u64 = PE | MP | EM | TS | ET | NE | WP | AM | NW | CD | PG;
}

pub mod cr4 {
    pub const TSD: u64 = 1 << 2;
    pub const DE: u64 = 1 << 3;
    pub const PSE: u64 = 1 << 4;
    pub const PAE: u64 = 1 << 5;
    pub const MCE: u64 = 1 << 6;
    pub const PGE: u64 = 1 << 7;
    pub const PCE: u64 = 1 << 8;
    pub const OSFXSR: u64 = 1 << 9;
    pub const OSXMMEXCPT: u64 = 1 << 10;
    pub const OSXSAVE: u64 = 1 << 18;
    pub const SMEP: u64 = 1 << 20;
    pub const SMAP: u64 = 1 << 21;

    /// The bits a guest may set: those whose feature `CPUID` advertises. Every
    /// other bit is reserved on this processor and raises `#GP(0)`.
    pub const SUPPORTED: u64 =
        TSD | DE | PSE | PAE | MCE | PGE | PCE | OSFXSR | OSXMMEXCPT | SMEP | SMAP;
}

pub mod efer {
    pub const SCE: u64 = 1 << 0;
    pub const LME: u64 = 1 << 8;
    pub const LMA: u64 = 1 << 10;
    pub const NXE: u64 = 1 << 11;
}

pub mod rflags {
    pub const CF: u64 = 1 << 0;
    pub const RESERVED1: u64 = 1 << 1;
    pub const ZF: u64 = 1 << 6;
    pub const TF: u64 = 1 << 8;
    pub const IF: u64 = 1 << 9;
    pub const IOPL_MASK: u64 = 3 << 12;
    pub const NT: u64 = 1 << 14;
    pub const RF: u64 = 1 << 16;
    pub const VM: u64 = 1 << 17;
    pub const AC: u64 = 1 << 18;
    pub const VIF: u64 = 1 << 19;
    pub const VIP: u64 = 1 << 20;
    pub const ID: u64 = 1 << 21;
    /// The flags `POPF` and `IRET` load whatever the privilege level.
    pub const ALWAYS_LOADED: u64 = 0xDD5 | TF | NT | AC | ID;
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
    /// The fixed-range MTRRs: 64 KiB pieces from 0, 16 KiB pieces from
    /// 0x80000, 4 KiB pieces from 0xC0000 to 1 MiB.
    pub const IA32_MTRR_FIXED: [u32; 11] = [
        0x250, 0x258, 0x259, 0x268, 0x269, 0x26A, 0x26B, 0x26C, 0x26D, 0x26E, 0x26F,
    ];
    pub const IA32_PAT: u32 = 0x0000_0277;
    pub const IA32_MTRR_DEF_TYPE: u32 = 0x0000_02FF;
    pub const IA32_X2APIC_BASE: u32 = 0x0000_0800;
    pub const IA32_X2APIC_END: u32 = 0x0000_083F;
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

    /// A 32-bit code segment from 0 to 4 GiB for ring 0.
    pub fn flat_32_code(selector: u16) -> Self {
        Self {
            // D=1, L=0.
            access: 0xC09A,
            ..Self::flat_64_code(selector, 0)
        }
    }

    pub fn dpl(&self) -> u8 {
        ((self.access >> 5) & 0x3) as u8
    }

    pub fn present(&self) -> bool {
        (self.access & 0x0080) != 0
    }

    /// The null selector a segment register holds when it has no segment.
    pub fn null(selector: u16) -> Self {
        Self {
            selector,
            base: 0,
            limit: 0,
            access: 0,
        }
    }

    /// A code segment, as opposed to a data or a system segment.
    pub fn is_code(&self) -> bool {
        (self.access & 0x0018) == 0x0018
    }

    /// A system segment or a gate: an LDT, a TSS, a call gate.
    pub fn is_system(&self) -> bool {
        (self.access & 0x0010) == 0
    }

    /// The four type bits.
    pub fn segment_type(&self) -> u8 {
        (self.access & 0x000F) as u8
    }

    /// A code segment whose callers keep their privilege level.
    pub fn conforming(&self) -> bool {
        self.is_code() && (self.access & 0x0004) != 0
    }

    pub fn writable_data(&self) -> bool {
        (self.access & 0x001A) == 0x0012
    }

    pub fn readable(&self) -> bool {
        !self.is_system() && (!self.is_code() || (self.access & 0x0002) != 0)
    }

    pub fn accessed(&self) -> bool {
        (self.access & 0x0001) != 0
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

/// Why a write to a control register or an MSR did not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StateFault {
    #[error("general protection fault")]
    GeneralProtection,
    #[error("{0}")]
    Unsupported(&'static str),
}

/// Architectural MSR bank. Read and written through
/// [`X86SystemState::read_msr`] and [`X86SystemState::write_msr`].
#[derive(Clone, Debug)]
pub struct MsrState {
    pub apic_base: u64,
    /// What a write to `IA32_TIME_STAMP_COUNTER` added to the counter.
    pub tsc_offset: u64,
    pub tsc_aux: u64,
    pub sysenter_cs: u64,
    pub sysenter_esp: u64,
    pub sysenter_eip: u64,
    pub misc_enable: u64,
    pub feature_control: u64,
    pub pat: u64,
    /// In the order of [`msr::IA32_MTRR_FIXED`]. The memory types change no
    /// result: the machine has no caches.
    pub mtrr_fixed: [u64; 11],
    pub mtrr_def_type: u64,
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
            apic_base: apic_base::RESET,
            tsc_offset: 0,
            tsc_aux: 0,
            sysenter_cs: 0,
            sysenter_esp: 0,
            sysenter_eip: 0,
            misc_enable: 0x0000_0001,
            // Lock bit set (bit 0) with VMX/SMX disabled — matches non-VMX firmware.
            feature_control: 0x0000_0001,
            // Power-on PAT value per Intel SDM Vol. 3A 11.12.4.
            pat: 0x0007_0406_0007_0406,
            mtrr_fixed: [0; 11],
            mtrr_def_type: 0,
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

/// Fields of `IA32_APIC_BASE`.
mod apic_base {
    /// xAPIC at `0xFEE0_0000`, bootstrap processor, enabled.
    pub const RESET: u64 = 0xFEE0_0900;
    pub const BSP: u64 = 1 << 8;
    pub const X2APIC: u64 = 1 << 10;
    pub const ENABLE: u64 = 1 << 11;
    pub const ADDRESS: u64 = 0x0000_FFFF_FFFF_F000;
}

/// `PAT` and `MTRR` memory types: UC, WC, WT, WP, WB, and for `PAT` also UC-.
fn valid_memory_type(value: u64, pat: bool) -> bool {
    matches!(value, 0 | 1 | 4 | 5 | 6) || (pat && value == 7)
}

/// Whether each of the eight bytes of `value` is a memory type.
fn valid_memory_types(value: u64, pat: bool) -> bool {
    let types = value.to_le_bytes();
    types.iter().all(|&t| valid_memory_type(u64::from(t), pat))
}

fn fixed_mtrr(index: u32) -> Option<usize> {
    msr::IA32_MTRR_FIXED.iter().position(|&msr| msr == index)
}

/// Privileged CPU state for x86 / x86-64 full-system emulation.
#[derive(Clone, Debug)]
pub struct X86SystemState {
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    /// `DR0`-`DR3`, `DR6` and `DR7`; `DR4` and `DR5` are aliases. No breakpoint
    /// ever fires, so enabling one in `DR7` stops the run.
    pub dr: [u64; 8],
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
    /// The one instruction after `STI` or a load of `SS`, before which no
    /// external interrupt is taken.
    pub interrupt_shadow: bool,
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
            dr: [0, 0, 0, 0, 0, 0, 0xFFFF_0FF0, 0x0000_0400],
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
            triple_faulted: false,
        }
    }

    /// Flat 64-bit long-mode kernel entry state (for direct bzImage / unit tests).
    ///
    /// The segment registers are loaded, as a boot loader leaves them, but no
    /// descriptor table is: a guest that takes interrupts or reloads a segment
    /// brings its own `GDT`, `IDT` and `TSS`.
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
        s.gdtr = DescriptorTableReg { base: 0, limit: 0 };
        s.idtr = DescriptorTableReg { base: 0, limit: 0 };
        s.ldtr = SegmentCache::null(0);
        s.tr = SegmentCache::null(0);
        s
    }

    /// Flat 32-bit protected mode without paging, as the Multiboot
    /// specification (0.6.96, 3.2) has a loader enter a kernel. There is no
    /// descriptor table, as in [`Self::long_mode_flat`].
    pub fn protected_flat() -> Self {
        let mut s = Self::long_mode_flat(0);
        s.cr0 = cr0::PE | cr0::ET;
        s.cr4 = 0;
        s.msrs.efer = 0;
        s.cs = SegmentCache::flat_32_code(0x10);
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

    /// The current privilege level: the RPL of `CS`, which is also right in a
    /// conforming code segment, whose DPL is not the CPL.
    pub fn cpl(&self) -> u8 {
        if (self.cr0 & cr0::PE) == 0 {
            0
        } else {
            (self.cs.selector & 3) as u8
        }
    }

    /// `MOV CR0` in 64-bit mode (Intel SDM Vol. 2B "MOV—Move to/from Control
    /// Registers", Vol. 3A 2.5).
    pub fn write_cr0(&mut self, value: u64) -> Result<(), StateFault> {
        if (value >> 32) != 0
            || ((value & cr0::PG) != 0 && (value & cr0::PE) == 0)
            || ((value & cr0::NW) != 0 && (value & cr0::CD) == 0)
            || ((self.cr0 & cr0::PG) != 0 && (value & cr0::PG) == 0)
        {
            return Err(StateFault::GeneralProtection);
        }
        if (value & cr0::PE) == 0 {
            return Err(StateFault::Unsupported("leaving protected mode"));
        }
        if (value & (cr0::TS | cr0::EM)) != 0 {
            return Err(StateFault::Unsupported(
                "CR0.TS or CR0.EM (no instruction raises #NM)",
            ));
        }
        self.cr0 = (value & cr0::DEFINED) | cr0::ET;
        Ok(())
    }

    /// `MOV CR3`: the bits above the physical address width are reserved.
    pub fn write_cr3(&mut self, value: u64) -> Result<(), StateFault> {
        if (value >> PHYS_ADDR_BITS) != 0 {
            return Err(StateFault::GeneralProtection);
        }
        self.cr3 = value;
        Ok(())
    }

    /// `MOV CR4` in 64-bit mode, where `CR4.PAE` cannot be cleared.
    pub fn write_cr4(&mut self, value: u64) -> Result<(), StateFault> {
        if (value & !cr4::SUPPORTED) != 0 || (value & cr4::PAE) == 0 {
            return Err(StateFault::GeneralProtection);
        }
        self.cr4 = value;
        Ok(())
    }

    /// `RDMSR`, except the x2APIC range, which the local APIC answers. `tsc` is
    /// the time-stamp counter's value now.
    pub fn read_msr(&self, index: u32, tsc: u64) -> Result<u64, StateFault> {
        let msrs = &self.msrs;
        Ok(match index {
            msr::IA32_TSC => tsc,
            msr::IA32_PLATFORM_ID | msr::IA32_BIOS_SIGN_ID | msr::IA32_DEBUGCTL => 0,
            msr::IA32_APIC_BASE => msrs.apic_base,
            msr::IA32_FEATURE_CONTROL => msrs.feature_control,
            // Write combining (bit 10) and fixed ranges (bit 8); no SMRR
            // (bit 11), no variable ranges.
            msr::IA32_MTRRCAP => (1 << 10) | (1 << 8),
            // Machine checks with no bank to report one, and none ever happens.
            msr::IA32_MCG_CAP | msr::IA32_MCG_STATUS => 0,
            msr::IA32_SYSENTER_CS => msrs.sysenter_cs,
            msr::IA32_SYSENTER_ESP => msrs.sysenter_esp,
            msr::IA32_SYSENTER_EIP => msrs.sysenter_eip,
            msr::IA32_MISC_ENABLE => msrs.misc_enable,
            msr::IA32_PAT => msrs.pat,
            msr::IA32_MTRR_DEF_TYPE => msrs.mtrr_def_type,
            msr::IA32_EFER => msrs.efer,
            msr::IA32_STAR => msrs.star,
            msr::IA32_LSTAR => msrs.lstar,
            msr::IA32_CSTAR => msrs.cstar,
            msr::IA32_SFMASK => msrs.sfmask,
            msr::IA32_FS_BASE => msrs.fs_base,
            msr::IA32_GS_BASE => msrs.gs_base,
            msr::IA32_KERNEL_GS_BASE => msrs.kernel_gs_base,
            msr::IA32_TSC_AUX => msrs.tsc_aux,
            _ => match fixed_mtrr(index) {
                Some(range) => msrs.mtrr_fixed[range],
                None => return Err(StateFault::GeneralProtection),
            },
        })
    }

    /// `WRMSR`, except the x2APIC range. `tsc` as in [`Self::read_msr`].
    pub fn write_msr(&mut self, index: u32, value: u64, tsc: u64) -> Result<(), StateFault> {
        let address = || {
            if is_canonical(value) {
                Ok(value)
            } else {
                Err(StateFault::GeneralProtection)
            }
        };
        match index {
            msr::IA32_TSC => {
                let raw = tsc.wrapping_sub(self.msrs.tsc_offset);
                self.msrs.tsc_offset = value.wrapping_sub(raw);
            }
            msr::IA32_APIC_BASE => self.write_apic_base(value)?,
            // The lock bit is set from reset, so every write is refused.
            msr::IA32_FEATURE_CONTROL => return Err(StateFault::GeneralProtection),
            // Microcode revision: software writes 0 before it asks CPUID.
            msr::IA32_BIOS_SIGN_ID => {}
            msr::IA32_SYSENTER_CS => self.msrs.sysenter_cs = value & 0xFFFF_FFFF,
            msr::IA32_SYSENTER_ESP => self.msrs.sysenter_esp = address()?,
            msr::IA32_SYSENTER_EIP => self.msrs.sysenter_eip = address()?,
            // Only fast strings (bit 0) can be switched, and it has no effect.
            msr::IA32_MISC_ENABLE => {
                if ((value ^ self.msrs.misc_enable) & !1) != 0 {
                    return Err(StateFault::GeneralProtection);
                }
                self.msrs.misc_enable = value;
            }
            // No branch records, no branch stepping. IA32_MCG_STATUS takes
            // nothing but 0 (Vol. 3B 15.3.1.2).
            msr::IA32_DEBUGCTL | msr::IA32_MCG_STATUS => {
                if value != 0 {
                    return Err(StateFault::GeneralProtection);
                }
            }
            msr::IA32_PAT => {
                if !valid_memory_types(value, true) {
                    return Err(StateFault::GeneralProtection);
                }
                self.msrs.pat = value;
            }
            msr::IA32_MTRR_DEF_TYPE => {
                if (value & !0xCFF) != 0 || !valid_memory_type(value & 0xFF, false) {
                    return Err(StateFault::GeneralProtection);
                }
                self.msrs.mtrr_def_type = value;
            }
            msr::IA32_EFER => {
                let writable = efer::SCE | efer::LME | efer::NXE;
                let paging = (self.cr0 & cr0::PG) != 0;
                if (value & !(writable | efer::LMA)) != 0
                    || (paging && ((value ^ self.msrs.efer) & efer::LME) != 0)
                {
                    return Err(StateFault::GeneralProtection);
                }
                self.msrs.efer = (value & writable) | (self.msrs.efer & efer::LMA);
            }
            msr::IA32_STAR => self.msrs.star = value,
            msr::IA32_LSTAR => self.msrs.lstar = address()?,
            msr::IA32_CSTAR => self.msrs.cstar = address()?,
            msr::IA32_SFMASK => {
                if (value >> 32) != 0 {
                    return Err(StateFault::GeneralProtection);
                }
                self.msrs.sfmask = value;
            }
            msr::IA32_FS_BASE => self.set_fs_base(address()?),
            msr::IA32_GS_BASE => self.set_gs_base(address()?),
            msr::IA32_KERNEL_GS_BASE => self.msrs.kernel_gs_base = address()?,
            msr::IA32_TSC_AUX => {
                if (value >> 32) != 0 {
                    return Err(StateFault::GeneralProtection);
                }
                self.msrs.tsc_aux = value;
            }
            _ => match fixed_mtrr(index) {
                Some(range) if valid_memory_types(value, false) => {
                    self.msrs.mtrr_fixed[range] = value;
                }
                _ => return Err(StateFault::GeneralProtection),
            },
        }
        Ok(())
    }

    /// `IA32_APIC_BASE` (Intel SDM Vol. 3A 10.4.4 and 10.12.5). The local APIC
    /// is wired to one address and is always on.
    fn write_apic_base(&mut self, value: u64) -> Result<(), StateFault> {
        use apic_base::{ADDRESS, BSP, ENABLE, X2APIC};
        let old = self.msrs.apic_base;
        let leaves_x2apic = (old & X2APIC) != 0 && (value & (X2APIC | ENABLE)) == ENABLE;
        let invalid_mode = (value & (X2APIC | ENABLE)) == X2APIC;
        if (value & !(ADDRESS | BSP | X2APIC | ENABLE)) != 0 || leaves_x2apic || invalid_mode {
            return Err(StateFault::GeneralProtection);
        }
        if (value & ENABLE) == 0 {
            return Err(StateFault::Unsupported("switching the local APIC off"));
        }
        if (value & ADDRESS) != (old & ADDRESS) {
            return Err(StateFault::Unsupported("moving the local APIC"));
        }
        self.msrs.apic_base = (value & !BSP) | (old & BSP);
        Ok(())
    }

    /// Whether the local APIC answers at MSRs `0x800..=0x83F`.
    pub fn x2apic_enabled(&self) -> bool {
        (self.msrs.apic_base & apic_base::X2APIC) != 0
    }

    /// A segment register by name.
    pub fn segment_mut(&mut self, register: SegmentReg) -> &mut SegmentCache {
        match register {
            SegmentReg::Es => &mut self.es,
            SegmentReg::Cs => &mut self.cs,
            SegmentReg::Ss => &mut self.ss,
            SegmentReg::Ds => &mut self.ds,
            SegmentReg::Fs => &mut self.fs,
            SegmentReg::Gs => &mut self.gs,
        }
    }

    pub fn set_fs_base(&mut self, base: u64) {
        self.msrs.fs_base = base;
        self.fs.base = base;
    }

    pub fn set_gs_base(&mut self, base: u64) {
        self.msrs.gs_base = base;
        self.gs.base = base;
    }

    /// Execute `SWAPGS`: swap `IA32_GS_BASE` and `IA32_KERNEL_GS_BASE`.
    pub fn swapgs(&mut self) {
        std::mem::swap(&mut self.msrs.gs_base, &mut self.msrs.kernel_gs_base);
        self.gs.base = self.msrs.gs_base;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_and_descriptor_decoding() {
        let mut cpu = X86SystemState::reset_real_mode();
        assert_eq!(cpu.mode(), X86Mode::Real);

        // 32-bit code segment: base 0, limit 4 GiB, present, execute/read.
        let cs32 = SegmentDescriptor::parse_entry(0x00CF_9A00_0000_FFFF).into_cache(0x08);
        assert_eq!((cs32.base, cs32.limit), (0, 0xFFFF_FFFF));
        assert!(cs32.default_big() && cs32.is_code() && cs32.present());
        assert!(!cs32.conforming() && !cs32.writable_data() && !cs32.is_system());

        cpu.cr0 |= cr0::PE;
        cpu.cs = cs32;
        assert_eq!(cpu.mode(), X86Mode::Protected32);
        cpu.msrs.efer |= efer::LME | efer::LMA;
        assert_eq!(cpu.mode(), X86Mode::Compatibility);
        cpu.cs = SegmentCache::flat_64_code(0x10, 0);
        assert_eq!(cpu.mode(), X86Mode::Long64);

        // An available 64-bit TSS is a system segment, not code.
        let tss = SegmentDescriptor::parse_entry(0x0000_8900_9000_0067).into_cache(0x40);
        assert!(tss.is_system() && !tss.is_code() && !tss.writable_data());
        assert_eq!((tss.base, tss.limit, tss.segment_type()), (0x9000, 0x67, 9));
    }

    #[test]
    fn fixed_mtrrs_hold_memory_types_and_there_is_no_machine_check_bank() {
        let mut cpu = X86SystemState::long_mode_flat(0x1000);
        assert_eq!(cpu.read_msr(msr::IA32_MTRRCAP, 0), Ok(0x500));
        // Every type there is: UC, WC, WT, WP and WB.
        let types = 0x0605_0401_0006_0504u64;
        for (i, index) in msr::IA32_MTRR_FIXED.into_iter().enumerate() {
            assert_eq!(
                cpu.write_msr(index, types.rotate_left(8 * i as u32), 0),
                Ok(())
            );
            for reserved in [2u64, 3, 7, 8] {
                let write = cpu.write_msr(index, reserved << (8 * (i % 8)), 0);
                assert_eq!(write, Err(StateFault::GeneralProtection));
            }
        }
        for (i, index) in msr::IA32_MTRR_FIXED.into_iter().enumerate() {
            assert_eq!(cpu.read_msr(index, 0), Ok(types.rotate_left(8 * i as u32)));
        }
        assert!(cpu.read_msr(0x251, 0).is_err());
        // Enabled, with the fixed ranges.
        assert_eq!(cpu.write_msr(msr::IA32_MTRR_DEF_TYPE, 0xC06, 0), Ok(()));

        assert_eq!(cpu.read_msr(msr::IA32_MCG_CAP, 0), Ok(0));
        assert!(cpu.write_msr(msr::IA32_MCG_CAP, 0, 0).is_err());
        assert_eq!(cpu.write_msr(msr::IA32_MCG_STATUS, 0, 0), Ok(()));
        assert!(cpu.write_msr(msr::IA32_MCG_STATUS, 4, 0).is_err());
        assert_eq!(cpu.read_msr(msr::IA32_MCG_STATUS, 0), Ok(0));
        assert_eq!(cpu.write_cr4(cpu.cr4 | cr4::MCE), Ok(()));
    }

    #[test]
    fn control_register_and_msr_writes_the_architecture_refuses_change_nothing() {
        let mut cpu = X86SystemState::long_mode_flat(0x1000);
        let before = (cpu.cr0, cpu.cr3, cpu.cr4, cpu.msrs.efer);
        let gp = Err(StateFault::GeneralProtection);
        assert_eq!(cpu.write_cr0(cpu.cr0 & !cr0::PG), gp);
        assert_eq!(cpu.write_cr0(cpu.cr0 | cr0::NW), gp);
        assert_eq!(cpu.write_cr0(cpu.cr0 | 1 << 32), gp);
        assert_eq!(cpu.write_cr3(1 << PHYS_ADDR_BITS), gp);
        assert_eq!(cpu.write_cr4(cpu.cr4 & !cr4::PAE), gp);
        assert_eq!(cpu.write_cr4(cpu.cr4 | cr4::OSXSAVE), gp);
        for (index, value) in [
            (msr::IA32_EFER, cpu.msrs.efer & !efer::LME),
            (msr::IA32_EFER, cpu.msrs.efer | 1 << 12),
            (msr::IA32_LSTAR, 1 << 47),
            (msr::IA32_PAT, 2),
            (msr::IA32_FEATURE_CONTROL, 0),
            (msr::IA32_DEBUGCTL, 1),
            (msr::IA32_APIC_BASE, 0xFEE0_0400),
            (0xDEAD_BEEF, 0),
        ] {
            assert_eq!(cpu.write_msr(index, value, 0), gp, "MSR 0x{index:X}");
        }
        assert_eq!(cpu.read_msr(0xDEAD_BEEF, 0), gp.map(|()| 0));
        assert_eq!((cpu.cr0, cpu.cr3, cpu.cr4, cpu.msrs.efer), before);

        // Legal, but nothing here models them.
        for value in [cpu.cr0 | cr0::TS, cpu.cr0 | cr0::EM] {
            assert!(matches!(
                cpu.write_cr0(value),
                Err(StateFault::Unsupported(_))
            ));
        }
        assert!(matches!(
            cpu.write_msr(msr::IA32_APIC_BASE, 0xFED0_0800, 0),
            Err(StateFault::Unsupported(_))
        ));

        // The counter goes on from the value written.
        cpu.write_msr(msr::IA32_TSC, 1000, 40).unwrap();
        assert_eq!(cpu.msrs.tsc_offset, 960);
    }
}
