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
    pub logical_cpus: u8,
    pub initial_apic_id: u8,
    pub osxsave: bool,
    pub xcr0: u64,
}

impl Default for CpuidProfile {
    fn default() -> Self {
        let mut brand = [0u8; 48];
        let label = b"Fission System CPU (cleanroom x86-64)";
        brand[..label.len()].copy_from_slice(label);
        Self {
            vendor: *b"GenuineIntel",
            brand,
            max_std_leaf: 0x0D,
            max_ext_leaf: 0x8000_0008,
            phys_addr_bits: 48,
            virt_addr_bits: 48,
            hypervisor_id: None,
            la57: false,
            x2apic: true,
            logical_cpus: 1,
            initial_apic_id: 0,
            osxsave: false,
            xcr0: 0x03,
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

fn xsave_enabled_size(xcr0: u64) -> u32 {
    if (xcr0 & (1 << 2)) != 0 { 832 } else { 576 }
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
            // ECX: SSE3, SSSE3, CX16, SSE4.1, SSE4.2, x2APIC (optional), POPCNT, XSAVE (26), OSXSAVE (27), hypervisor bit (optional)
            let mut ecx =
                (1 << 0) | (1 << 9) | (1 << 13) | (1 << 19) | (1 << 20) | (1 << 23) | (1 << 26);
            if profile.x2apic {
                ecx |= 1 << 21;
            }
            if profile.osxsave {
                ecx |= 1 << 27;
            }
            if profile.hypervisor_id.is_some() {
                ecx |= 1 << 31;
            }
            let logical = u32::from(profile.logical_cpus.max(1));
            let apic_id = u32::from(profile.initial_apic_id);
            CpuidResult {
                eax: 0x0000_06F1,
                ebx: (apic_id << 24) | (logical << 16) | 0x0800, // APIC ID, logical CPUs, 64B CLFLUSH.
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
        0x0000_000B => {
            let logical = u32::from(profile.logical_cpus.max(1));
            let x2apic_id = u32::from(profile.initial_apic_id);
            match subleaf {
                0 => CpuidResult {
                    eax: 0,
                    ebx: 1,
                    ecx: 1 << 8, // SMT level.
                    edx: x2apic_id,
                },
                1 => CpuidResult {
                    eax: u32::from(logical).next_power_of_two().trailing_zeros(),
                    ebx: logical,
                    ecx: (2 << 8) | 1, // Core level.
                    edx: x2apic_id,
                },
                _ => CpuidResult::default(),
            }
        }
        0x0000_000D => match subleaf {
            0 => CpuidResult {
                // XCR0 supported bits: x87 (0) | SSE (1) | AVX (2); matches `SystemEnv`.
                // EBX reflects the save-area size required by currently enabled XCR0 bits.
                eax: 0x07,
                ebx: xsave_enabled_size(profile.xcr0),
                ecx: 832, // 512 FX + 64 header + 256 AVX YMMH.
                edx: 0,
            },
            1 => CpuidResult {
                // XSAVEOPT (0) | XSAVEC (1) | XGETBV_ECX1 (2) | XSAVES (3).
                eax: 0x0F,
                ebx: 576,
                ecx: 0,
                edx: 0,
            },
            2 => CpuidResult {
                // AVX (YMM_Hi128) state component: 256 bytes at offset 576.
                eax: 256,
                ebx: 576,
                ecx: 0,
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
        let mut profile = CpuidProfile::default();
        let leaf0 = query_cpuid(&profile, 0, 0);
        assert!(leaf0.eax >= 0x0D);
        let leaf1 = query_cpuid(&profile, 1, 0);
        assert_ne!(leaf1.ecx & (1 << 26), 0, "XSAVE");
        assert_eq!(leaf1.ecx & (1 << 27), 0, "OSXSAVE mirrors CR4.OSXSAVE");
        profile.osxsave = true;
        profile.logical_cpus = 4;
        profile.initial_apic_id = 3;
        let leaf1_os = query_cpuid(&profile, 1, 0);
        assert_ne!(leaf1_os.ecx & (1 << 27), 0, "OSXSAVE enabled");
        assert_eq!((leaf1_os.ebx >> 16) & 0xFF, 4);
        assert_eq!((leaf1_os.ebx >> 24) & 0xFF, 3);
        let leaf_b0 = query_cpuid(&profile, 0x0B, 0);
        assert_eq!(leaf_b0.edx, 3);
        let leaf_b1 = query_cpuid(&profile, 0x0B, 1);
        assert_eq!(leaf_b1.ebx, 4);
        assert_eq!(leaf_b1.eax, 2);
        assert_eq!(leaf_b1.edx, 3);
        let leaf_d0 = query_cpuid(&profile, 0x0D, 0);
        assert_eq!(leaf_d0.eax, 0x07);
        assert_eq!(leaf_d0.ebx, 576);
        assert_eq!(leaf_d0.ecx, 832);
        profile.xcr0 = 0x07;
        let leaf_d0_avx = query_cpuid(&profile, 0x0D, 0);
        assert_eq!(leaf_d0_avx.ebx, 832);
        assert_eq!(leaf_d0_avx.ecx, 832);
        let leaf_d1 = query_cpuid(&profile, 0x0D, 1);
        assert_eq!(leaf_d1.eax, 0x0F);
        let leaf_d2 = query_cpuid(&profile, 0x0D, 2);
        assert_eq!(leaf_d2.eax, 256);
        assert_eq!(leaf_d2.ebx, 576);
        let ext1 = query_cpuid(&profile, 0x8000_0001, 0);
        assert_ne!(ext1.edx & (1 << 29), 0, "LM");
        assert_ne!(ext1.edx & (1 << 20), 0, "NX");
        assert_ne!(ext1.edx & (1 << 11), 0, "SYSCALL");
        let ext8 = query_cpuid(&profile, 0x8000_0008, 0);
        assert_eq!(ext8.eax & 0xFF, 48);
        assert_eq!((ext8.eax >> 8) & 0xFF, 48);
    }
}
