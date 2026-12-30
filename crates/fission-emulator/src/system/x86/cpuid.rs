//! Hierarchical CPUID model for x86-64 full-system emulation.
//!
//! Reports only architectural capabilities actually modeled by `fission-emulator::system`.

/// Four 32-bit registers returned by CPUID: `(EAX, EBX, ECX, EDX)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuidResult {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// CPUID configuration profile for a system-mode machine.
#[derive(Clone, Copy, Debug)]
pub struct CpuidProfile {
    pub vendor: [u8; 12],
    pub brand: [u8; 48],
    pub max_std_leaf: u32,
    pub max_ext_leaf: u32,
    pub phys_addr_bits: u8,
    pub virt_addr_bits: u8,
    pub hypervisor_id: Option<[u8; 12]>,
    pub la57: bool,
    pub x2apic: bool,
}

impl Default for CpuidProfile {
    fn default() -> Self {
        let mut brand = [0u8; 48];
        let label = b"Fission System CPU (cleanroom x86-64)";
        brand[..label.len()].copy_from_slice(label);
        Self {
            vendor: *b"GenuineIntel",
            brand,
            max_std_leaf: 0x0B,
            max_ext_leaf: 0x8000_0008,
            phys_addr_bits: 48,
            virt_addr_bits: 48,
            hypervisor_id: None,
            la57: false,
            x2apic: true,
        }
    }
}

fn le_word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Evaluate CPUID for `(leaf, subleaf)` under `profile`.
pub fn query_cpuid(profile: &CpuidProfile, leaf: u32, subleaf: u32) -> CpuidResult {
    match leaf {
        0x0000_0000 => CpuidResult {
            eax: profile.max_std_leaf,
            ebx: le_word(&profile.vendor, 0),
            edx: le_word(&profile.vendor, 4),
            ecx: le_word(&profile.vendor, 8),
        },
        0x0000_0001 => {
            // EDX: FPU, VME, DE, PSE, TSC, MSR, PAE, MCE, CX8, APIC, SEP, MTRR, PGE, MCA, CMOV, PAT, PSE36, CLFSH, MMX, FXSR, SSE, SSE2
            let edx = (1 << 0)
                | (1 << 1)
                | (1 << 2)
                | (1 << 3)
                | (1 << 4)
                | (1 << 5)
                | (1 << 6)
                | (1 << 7)
                | (1 << 8)
                | (1 << 9)
                | (1 << 11)
                | (1 << 12)
                | (1 << 13)
                | (1 << 14)
                | (1 << 15)
                | (1 << 16)
                | (1 << 17)
                | (1 << 19)
                | (1 << 23)
                | (1 << 24)
                | (1 << 25)
                | (1 << 26);
            // ECX: SSE3, SSSE3, CX16, SSE4.1, SSE4.2, x2APIC (optional), POPCNT, hypervisor bit (optional)
            let mut ecx = (1 << 0) | (1 << 9) | (1 << 13) | (1 << 19) | (1 << 20) | (1 << 23);
            if profile.x2apic {
                ecx |= 1 << 21;
            }
            if profile.hypervisor_id.is_some() {
                ecx |= 1 << 31;
            }
            CpuidResult {
                eax: 0x0000_06F1,
                ebx: 0x0001_0800, // 1 logical CPU, 64-byte CLFLUSH line.
                ecx,
                edx,
            }
        }
        0x0000_0007 => {
            if subleaf == 0 {
                let mut ecx = 0u32;
                if profile.la57 {
                    ecx |= 1 << 16;
                }
                // EBX: SMEP (7), SMAP (20).
                let ebx = (1 << 7) | (1 << 20);
                CpuidResult {
                    eax: 0,
                    ebx,
                    ecx,
                    edx: 0,
                }
            } else {
                CpuidResult::default()
            }
        }
        0x0000_000B => match subleaf {
            0 => CpuidResult {
                eax: 0,
                ebx: 1,
                ecx: (1 << 8), // SMT level.
                edx: 0,
            },
            1 => CpuidResult {
                eax: 0,
                ebx: 1,
                ecx: (2 << 8) | 1, // Core level.
                edx: 0,
            },
            _ => CpuidResult::default(),
        },
        0x4000_0000 => {
            if let Some(id) = profile.hypervisor_id {
                CpuidResult {
                    eax: 0x4000_0000,
                    ebx: le_word(&id, 0),
                    ecx: le_word(&id, 4),
                    edx: le_word(&id, 8),
                }
            } else {
                CpuidResult::default()
            }
        }
        0x8000_0000 => CpuidResult {
            eax: profile.max_ext_leaf,
            ebx: 0,
            ecx: 0,
            edx: 0,
        },
        0x8000_0001 => {
            // EDX: SYSCALL/SYSRET (11), NX (20), 1GB pages (26), RDTSCP (27), LM (29).
            let edx = (1 << 11) | (1 << 20) | (1 << 26) | (1 << 27) | (1 << 29);
            // ECX: LAHF/SAHF in LM (0).
            let ecx = 1 << 0;
            CpuidResult {
                eax: 0,
                ebx: 0,
                ecx,
                edx,
            }
        }
        0x8000_0002..=0x8000_0004 => {
            let base = ((leaf - 0x8000_0002) as usize) * 16;
            CpuidResult {
                eax: le_word(&profile.brand, base),
                ebx: le_word(&profile.brand, base + 4),
                ecx: le_word(&profile.brand, base + 8),
                edx: le_word(&profile.brand, base + 12),
            }
        }
        0x8000_0007 => CpuidResult {
            eax: 0,
            ebx: 0,
            ecx: 0,
            edx: 1 << 8, // Invariant TSC.
        },
        0x8000_0008 => {
            let virt = if profile.la57 {
                57
            } else {
                profile.virt_addr_bits
            };
            CpuidResult {
                eax: u32::from(profile.phys_addr_bits) | (u32::from(virt) << 8),
                ebx: 0,
                ecx: 0,
                edx: 0,
            }
        }
        _ => CpuidResult::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpuid_reports_long_mode_nx_syscall_and_address_widths() {
        let profile = CpuidProfile::default();
        let leaf0 = query_cpuid(&profile, 0, 0);
        assert!(leaf0.eax >= 0x0B);
        let ext1 = query_cpuid(&profile, 0x8000_0001, 0);
        assert_ne!(ext1.edx & (1 << 29), 0, "LM");
        assert_ne!(ext1.edx & (1 << 20), 0, "NX");
        assert_ne!(ext1.edx & (1 << 11), 0, "SYSCALL");
        let ext8 = query_cpuid(&profile, 0x8000_0008, 0);
        assert_eq!(ext8.eax & 0xFF, 48);
        assert_eq!((ext8.eax >> 8) & 0xFF, 48);
    }
}
