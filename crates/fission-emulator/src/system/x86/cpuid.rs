//! CPUID of the emulated processor.
//!
//! A feature is reported only when a guest that uses it gets the architectural
//! result. Left out on purpose, although a processor with this feature set has
//! them: `XSAVE` and everything above SSE (no extended state is saved or
//! restored), `VME`, `MONITOR`, `PCID`, `INVPCID`, `FSGSBASE`, `UMIP`, 5-level
//! paging, the TSC deadline timer, and an invariant TSC (the counter stands
//! still while the processor is halted). `MCE` and `MCA` are reported with no
//! bank, as no machine check ever happens. There is one logical processor.
//!
//! **SSE stops at SSE2.** Of the later sets some instructions are missing
//! (`LDDQU` of SSE3; `BLENDVPS`, `BLENDVPD`, `PBLENDVB` and `PCMPxSTRx` of
//! SSE4), so none of the sets is reported.
//!
//! **What 64-bit mode does not let a processor leave out** is reported although
//! parts are missing: x87, MMX, SSE and SSE2. A guest that runs one of these
//! instructions stops with an error that names it:
//!
//! - `PSHUFW`, `MASKMOVQ`, `MASKMOVDQU` and `MOVDQ2Q`;
//! - `FSIN`, `FCOS`, `FSINCOS`, `FPTAN`, `FPATAN`, `F2XM1`, `FYL2X`, `FYL2XP1`,
//!   `FXTRACT`, `FSCALE`, `FPREM`, `FPREM1`, `FBLD` and `FBSTP`;
//! - `CMPPS`, `CMPPD`, `CMPSS` and `CMPSD` with a predicate above 7;
//! - x87 arithmetic with a denormal operand.
//!
//! Packed `DIV` and `SQRT` and `CVTPS2DQ` round to nearest whatever `MXCSR`
//! says; `docs/plans/qemu-system-gap-analysis.md` has the other results that are
//! known to be wrong.
//!
//! An instruction of a feature that is not reported need not raise `#UD`: some
//! run all the same.

use crate::system::x86::mmu::{LINEAR_ADDR_BITS, PHYS_ADDR_BITS};

/// Four 32-bit registers returned by CPUID.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuidResult {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// The parts of CPUID a machine can choose.
#[derive(Clone, Copy, Debug)]
pub struct CpuidProfile {
    pub vendor: [u8; 12],
    pub brand: [u8; 48],
    pub hypervisor_id: Option<[u8; 12]>,
}

impl Default for CpuidProfile {
    fn default() -> Self {
        let mut brand = [0u8; 48];
        let label = b"Fission System CPU (cleanroom x86-64)";
        brand[..label.len()].copy_from_slice(label);
        Self {
            vendor: *b"GenuineIntel",
            brand,
            hypervisor_id: None,
        }
    }
}

const MAX_BASIC_LEAF: u32 = 0x0B;
const MAX_EXTENDED_LEAF: u32 = 0x8000_0008;

fn le_word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn bits(positions: &[u32]) -> u32 {
    positions.iter().fold(0, |word, bit| word | (1 << bit))
}

/// Evaluate CPUID for `(leaf, subleaf)` under `profile`.
pub fn query_cpuid(profile: &CpuidProfile, leaf: u32, subleaf: u32) -> CpuidResult {
    match leaf {
        0x0000_0000 => CpuidResult {
            eax: MAX_BASIC_LEAF,
            ebx: le_word(&profile.vendor, 0),
            edx: le_word(&profile.vendor, 4),
            ecx: le_word(&profile.vendor, 8),
        },
        0x0000_0001 => {
            // FPU, DE, PSE, TSC, MSR, PAE, MCE, CX8, APIC, SEP, MTRR, PGE, MCA,
            // CMOV, PAT, CLFSH, MMX, FXSR, SSE, SSE2.
            let edx = bits(&[
                0, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 16, 19, 23, 24, 25, 26,
            ]);
            // CX16, x2APIC, POPCNT.
            let mut ecx = bits(&[13, 21, 23]);
            if profile.hypervisor_id.is_some() {
                ecx |= 1 << 31;
            }
            CpuidResult {
                eax: 0x0000_06F1,
                // One logical processor, 64-byte CLFLUSH line, APIC ID 0.
                ebx: (1 << 16) | 0x0800,
                ecx,
                edx,
            }
        }
        // SMEP, SMAP.
        0x0000_0007 if subleaf == 0 => CpuidResult {
            ebx: bits(&[7, 20]),
            ..CpuidResult::default()
        },
        0x0000_000B => match subleaf {
            // One thread in the core, one core in the package.
            0 => CpuidResult {
                ebx: 1,
                ecx: 1 << 8,
                ..CpuidResult::default()
            },
            1 => CpuidResult {
                ebx: 1,
                ecx: (2 << 8) | 1,
                ..CpuidResult::default()
            },
            _ => CpuidResult {
                ecx: subleaf & 0xFF,
                ..CpuidResult::default()
            },
        },
        0x0000_0002..=MAX_BASIC_LEAF => CpuidResult::default(),
        0x4000_0000 if profile.hypervisor_id.is_some() => {
            let id = profile.hypervisor_id.unwrap_or_default();
            CpuidResult {
                eax: 0x4000_0000,
                ebx: le_word(&id, 0),
                ecx: le_word(&id, 4),
                edx: le_word(&id, 8),
            }
        }
        0x8000_0000 => CpuidResult {
            eax: MAX_EXTENDED_LEAF,
            ..CpuidResult::default()
        },
        // LAHF/SAHF in 64-bit mode; SYSCALL, NX, 1 GiB pages, RDTSCP, LM.
        0x8000_0001 => CpuidResult {
            ecx: 1,
            edx: bits(&[11, 20, 26, 27, 29]),
            ..CpuidResult::default()
        },
        0x8000_0002..=0x8000_0004 => {
            let base = ((leaf - 0x8000_0002) as usize) * 16;
            CpuidResult {
                eax: le_word(&profile.brand, base),
                ebx: le_word(&profile.brand, base + 4),
                ecx: le_word(&profile.brand, base + 8),
                edx: le_word(&profile.brand, base + 12),
            }
        }
        0x8000_0005..=0x8000_0007 => CpuidResult::default(),
        MAX_EXTENDED_LEAF => CpuidResult {
            eax: PHYS_ADDR_BITS | (LINEAR_ADDR_BITS << 8),
            ..CpuidResult::default()
        },
        // Above the last leaf an Intel processor answers with the last basic one.
        _ => query_cpuid(profile, MAX_BASIC_LEAF, subleaf),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpuid_reports_what_is_modelled_and_nothing_else() {
        let profile = CpuidProfile::default();
        let leaf0 = query_cpuid(&profile, 0, 0);
        assert_eq!(leaf0.eax, 0x0B, "no XSAVE leaf");
        let leaf1 = query_cpuid(&profile, 1, 0);
        for (name, bit) in [
            ("SSE3", 0),
            ("MONITOR", 3),
            ("SSSE3", 9),
            ("SSE4.1", 19),
            ("SSE4.2", 20),
            ("TSC deadline", 24),
            ("XSAVE", 26),
            ("OSXSAVE", 27),
        ] {
            assert_eq!(leaf1.ecx & (1 << bit), 0, "{name}");
        }
        for (name, bit) in [("VME", 1), ("HTT", 28)] {
            assert_eq!(leaf1.edx & (1 << bit), 0, "{name}");
        }
        for (name, bit) in [("MCE", 7), ("SEP", 11), ("MTRR", 12), ("MCA", 14)] {
            assert_ne!(leaf1.edx & (1 << bit), 0, "{name}");
        }
        assert_eq!((leaf1.ebx >> 16) & 0xFF, 1, "one logical processor");
        let topology = query_cpuid(&profile, 0x0B, 1);
        assert_eq!((topology.eax, topology.ebx), (0, 1));
        let ext1 = query_cpuid(&profile, 0x8000_0001, 0);
        assert_eq!(
            ext1.edx, 0x2C10_0800,
            "SYSCALL, NX, 1 GiB pages, RDTSCP, LM"
        );
        assert_eq!(query_cpuid(&profile, 0x8000_0008, 0).eax, 0x3030);
        assert_eq!(
            query_cpuid(&profile, 0x0D, 0),
            query_cpuid(&profile, 0x0B, 0)
        );
    }
}
