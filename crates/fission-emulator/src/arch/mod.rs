pub mod aarch64;
pub mod calling_convention;
pub mod cortex_m;
pub mod vector;
pub use calling_convention::*;

use anyhow::{Result, bail};
use fission_loader::loader::LoadedBinary;

/// Byte order of the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endianness {
    Little,
    Big,
}

/// Architectural rule for propagating NaN payloads across binary float ops.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NanPolicy {
    /// Intel SDM Vol. 1 §4.8.3.5 Table 4-7 / IEEE first-NaN order: when either
    /// operand is NaN, return the first NaN operand quieted (`QNaN1` beats
    /// `SNaN2`). Used on x86/x86-64/MIPS/PPC.
    #[default]
    FirstOperand = 0,
    /// Arm ARM `FPProcessNaNs` (`FPCR.DN = 0`): any signaling NaN takes
    /// priority over a quiet NaN (the first sNaN if both are sNaNs), quieted;
    /// otherwise the first quiet NaN. Used on AArch64/ARM32.
    SignalingFirst = 1,
}

impl NanPolicy {
    pub fn from_u32(value: u32) -> Self {
        match value {
            1 => Self::SignalingFirst,
            _ => Self::FirstOperand,
        }
    }
}

/// All architecture-specific facts needed by the emulator.
/// Derived once at startup from the Sleigh Language ID; no runtime branching needed.
pub struct ArchInfo {
    /// Human-readable name ("x86:64", "AARCH64", …)
    pub name: &'static str,
    /// Address/pointer size in bytes (4 or 8).
    pub pointer_size: u8,
    /// Byte order of the target.
    pub endian: Endianness,
    /// Architectural NaN payload propagation rule.
    pub nan_policy: NanPolicy,
    /// Name of the program counter register (as in the Sleigh register map).
    pub pc_reg: &'static str,
    /// Name of the stack pointer register.
    pub sp_reg: &'static str,
    /// The registers a person means by "the registers": what a debugger's
    /// register view shows and what a disassembly listing names.
    ///
    /// The SLEIGH register map holds every register the language defines --
    /// on x86-64 that is the control registers, the debug registers, the
    /// x87 status word, the AVX-512 mask registers and each condition flag
    /// separately, around five hundred entries, almost all of them always
    /// zero. Dumping all of them buries the sixteen anyone wanted.
    pub gp_regs: &'static [&'static str],
    /// Default calling convention for HLE argument parsing.
    pub cc: Box<dyn CallingConvention>,
}

impl ArchInfo {
    // ── x86 ──────────────────────────────────────────────────────────────────

    /// x86-64, Windows (Win64 ABI)
    pub fn x86_64_win() -> Self {
        Self {
            name: "x86:LE:64:default",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "rip",
            sp_reg: "rsp",
            gp_regs: &[
                "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "R8", "R9", "R10", "R11", "R12",
                "R13", "R14", "R15",
            ],
            cc: Box::new(Win64Cc),
        }
    }

    /// x86-64, Linux / SysV
    pub fn x86_64_sysv() -> Self {
        Self {
            name: "x86:LE:64:default",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "rip",
            sp_reg: "rsp",
            gp_regs: &[
                "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "R8", "R9", "R10", "R11", "R12",
                "R13", "R14", "R15",
            ],
            cc: Box::new(SysV64Cc),
        }
    }

    /// x86-32 (cdecl)
    pub fn x86_32() -> Self {
        Self {
            name: "x86:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "eip",
            sp_reg: "esp",
            gp_regs: &["EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP"],
            cc: Box::new(Cdecl32Cc),
        }
    }

    /// x86-32, Windows (stdcall for Win32 APIs, cdecl for CRT)
    pub fn x86_32_win() -> Self {
        Self {
            name: "x86:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "eip",
            sp_reg: "esp",
            gp_regs: &["EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP"],
            cc: Box::new(Stdcall32Cc),
        }
    }

    // ── ARM ──────────────────────────────────────────────────────────────────

    /// AArch64 / ARM64 (AAPCS64)
    pub fn aarch64() -> Self {
        Self {
            name: "AARCH64:LE:64:v8A",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::SignalingFirst,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "X0", "X1", "X2", "X3", "X4", "X5", "X6", "X7", "X8", "X9", "X10", "X11", "X12",
                "X13", "X14", "X15", "X16", "X17", "X18", "X19", "X20", "X21", "X22", "X23", "X24",
                "X25", "X26", "X27", "X28", "X29", "X30",
            ],
            cc: Box::new(Aarch64Cc),
        }
    }

    /// AArch64 / ARM64 big-endian (AAPCS64)
    pub fn aarch64_be() -> Self {
        Self {
            name: "AARCH64:BE:64:v8A",
            pointer_size: 8,
            endian: Endianness::Big,
            nan_policy: NanPolicy::SignalingFirst,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "X0", "X1", "X2", "X3", "X4", "X5", "X6", "X7", "X8", "X9", "X10", "X11", "X12",
                "X13", "X14", "X15", "X16", "X17", "X18", "X19", "X20", "X21", "X22", "X23", "X24",
                "X25", "X26", "X27", "X28", "X29", "X30",
            ],
            cc: Box::new(Aarch64Cc),
        }
    }

    /// ARM32 (AAPCS)
    pub fn arm32() -> Self {
        Self {
            name: "ARM:LE:32:v7",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::SignalingFirst,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12",
                "lr",
            ],
            cc: Box::new(Arm32Cc),
        }
    }

    /// ARM32 big-endian (AAPCS)
    pub fn arm32_be() -> Self {
        Self {
            name: "ARM:BE:32:v7",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::SignalingFirst,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12",
                "lr",
            ],
            cc: Box::new(Arm32Cc),
        }
    }

    // ── MIPS ─────────────────────────────────────────────────────────────────

    /// MIPS32 big-endian (o32 ABI)
    pub fn mips32be() -> Self {
        Self {
            name: "MIPS:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "A0", "A1", "A2", "A3", "V0", "V1", "T0", "T1", "T2", "T3", "T4", "T5", "T6", "T7",
                "T8", "T9", "S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "GP", "RA", "FP",
            ],
            cc: Box::new(MipsO32Cc),
        }
    }

    /// MIPS32 little-endian (o32 ABI)
    pub fn mips32le() -> Self {
        Self {
            name: "MIPS:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "A0", "A1", "A2", "A3", "V0", "V1", "T0", "T1", "T2", "T3", "T4", "T5", "T6", "T7",
                "T8", "T9", "S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "GP", "RA", "FP",
            ],
            cc: Box::new(MipsO32Cc),
        }
    }

    /// MIPS64 big-endian (N64 ABI)
    pub fn mips64be() -> Self {
        Self {
            name: "MIPS:BE:64:default",
            pointer_size: 8,
            endian: Endianness::Big,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "A0", "A1", "A2", "A3", "V0", "V1", "T0", "T1", "T2", "T3", "T4", "T5", "T6", "T7",
                "T8", "T9", "S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "GP", "RA", "S8",
            ],
            cc: Box::new(Mips64Cc),
        }
    }

    /// MIPS64 little-endian (N64 ABI)
    pub fn mips64le() -> Self {
        Self {
            name: "MIPS:LE:64:default",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "A0", "A1", "A2", "A3", "V0", "V1", "T0", "T1", "T2", "T3", "T4", "T5", "T6", "T7",
                "T8", "T9", "S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "GP", "RA", "S8",
            ],
            cc: Box::new(Mips64Cc),
        }
    }

    // ── SPARC ────────────────────────────────────────────────────────────────

    /// SPARC 64-bit big-endian (V9)
    pub fn sparc64() -> Self {
        Self {
            name: "sparc:BE:64:default",
            pointer_size: 8,
            endian: Endianness::Big,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "PC",
            sp_reg: "sp",
            gp_regs: &[
                "G1", "G2", "G3", "G4", "G5", "G6", "G7", "O0", "O1", "O2", "O3", "O4", "O5", "O7",
                "L0", "L1", "L2", "L3", "L4", "L5", "L6", "L7", "I0", "I1", "I2", "I3", "I4", "I5",
                "FP", "I7",
            ],
            cc: Box::new(Sparc64Cc),
        }
    }

    /// SPARC 32-bit big-endian (V8/V9 32-bit)
    pub fn sparc32() -> Self {
        Self {
            name: "sparc:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "PC",
            sp_reg: "sp",
            gp_regs: &[
                "G1", "G2", "G3", "G4", "G5", "G6", "G7", "O0", "O1", "O2", "O3", "O4", "O5", "O7",
                "L0", "L1", "L2", "L3", "L4", "L5", "L6", "L7", "I0", "I1", "I2", "I3", "I4", "I5",
                "FP", "I7",
            ],
            cc: Box::new(Sparc32Cc),
        }
    }

    // ── PowerPC ──────────────────────────────────────────────────────────────

    /// PowerPC 32-bit (ELF ABI)
    pub fn ppc32() -> Self {
        Self {
            name: "PowerPC:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "pc",
            sp_reg: "r1",
            gp_regs: &[
                "r0", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
                "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
                "r26", "r27", "r28", "r29", "r30", "r31", "LR", "CTR",
            ],
            cc: Box::new(PpcElfCc),
        }
    }

    /// PowerPC 64-bit (ELF ABI)
    pub fn ppc64() -> Self {
        Self {
            name: "PowerPC:BE:64:default",
            pointer_size: 8,
            endian: Endianness::Big,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "pc",
            sp_reg: "r1",
            gp_regs: &[
                "r0", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
                "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
                "r26", "r27", "r28", "r29", "r30", "r31", "LR", "CTR",
            ],
            cc: Box::new(PpcElfCc),
        }
    }

    /// PowerPC 32-bit little-endian (ELF ABI)
    pub fn ppc32le() -> Self {
        Self {
            name: "PowerPC:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "pc",
            sp_reg: "r1",
            gp_regs: &[
                "r0", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
                "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
                "r26", "r27", "r28", "r29", "r30", "r31", "LR", "CTR",
            ],
            cc: Box::new(PpcElfCc),
        }
    }

    /// PowerPC 64-bit little-endian (ELF ABI)
    pub fn ppc64le() -> Self {
        Self {
            name: "PowerPC:LE:64:default",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "pc",
            sp_reg: "r1",
            gp_regs: &[
                "r0", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
                "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
                "r26", "r27", "r28", "r29", "r30", "r31", "LR", "CTR",
            ],
            cc: Box::new(PpcElfCc),
        }
    }

    // ── RISC-V & LoongArch ───────────────────────────────────────────────────

    /// RISC-V 64-bit (LP64 ABI)
    pub fn riscv64() -> Self {
        Self {
            name: "RISCV:LE:64:default",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "ra", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
                "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3",
                "t4", "t5", "t6",
            ],
            cc: Box::new(Riscv64Cc),
        }
    }

    /// RISC-V 32-bit (ILP32 ABI)
    pub fn riscv32() -> Self {
        Self {
            name: "RISCV:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "ra", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
                "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3",
                "t4", "t5", "t6",
            ],
            cc: Box::new(Riscv32Cc),
        }
    }

    /// LoongArch 64-bit (LP64 ABI)
    pub fn loongarch64() -> Self {
        Self {
            name: "Loongarch:LE:64:lp64d",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "ra", "tp", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t0", "t1", "t2", "t3",
                "t4", "t5", "t6", "t7", "t8", "r21", "fp", "s0", "s1", "s2", "s3", "s4", "s5",
                "s6", "s7", "s8",
            ],
            cc: Box::new(LoongArch64Cc),
        }
    }

    /// LoongArch 32-bit (ILP32 ABI)
    pub fn loongarch32() -> Self {
        Self {
            name: "Loongarch:LE:32:ilp32d",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "ra", "tp", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t0", "t1", "t2", "t3",
                "t4", "t5", "t6", "t7", "t8", "r21", "fp", "s0", "s1", "s2", "s3", "s4", "s5",
                "s6", "s7", "s8",
            ],
            cc: Box::new(LoongArch32Cc),
        }
    }

    // ── Factory ──────────────────────────────────────────────────────────────

    /// Derive `ArchInfo` from a Sleigh Language ID and (optionally) a binary.
    ///
    /// The OS is detected from the binary format + machine type to pick the
    /// correct calling convention variant (Win64 vs. SysV for x86-64).
    pub fn from_language_id(lang_id: &str, binary: Option<&LoadedBinary>) -> Result<ArchInfo> {
        let is_pe = binary
            .map(|b| b.format.to_ascii_uppercase().starts_with("PE"))
            .unwrap_or(false);
        let arch = match lang_id {
            s if s.contains("x86:LE:64") => {
                // Use Win64 CC for PE files, SysV for ELF/Mach-O
                if is_pe {
                    ArchInfo::x86_64_win()
                } else {
                    ArchInfo::x86_64_sysv()
                }
            }
            s if s.contains("x86:LE:32") => {
                if is_pe {
                    ArchInfo::x86_32_win()
                } else {
                    ArchInfo::x86_32()
                }
            }
            s if s.contains("AARCH64:BE") || s.contains("AArch64:BE") => ArchInfo::aarch64_be(),
            s if s.contains("AARCH64") || s.contains("AArch64") => ArchInfo::aarch64(),
            s if s.contains("ARM:BE:32") => ArchInfo::arm32_be(),
            s if s.contains("ARM:LE:32") => ArchInfo::arm32(),
            s if s.contains("MIPS:BE:32") => ArchInfo::mips32be(),
            s if s.contains("MIPS:LE:32") => ArchInfo::mips32le(),
            s if s.contains("MIPS:BE:64") => ArchInfo::mips64be(),
            s if s.contains("MIPS:LE:64") => ArchInfo::mips64le(),
            s if s.contains("sparc:BE:64") => ArchInfo::sparc64(),
            s if s.contains("sparc:BE:32") => ArchInfo::sparc32(),
            s if s.contains("PowerPC:BE:32") => ArchInfo::ppc32(),
            s if s.contains("PowerPC:BE:64") => ArchInfo::ppc64(),
            s if s.contains("PowerPC:LE:32") => ArchInfo::ppc32le(),
            s if s.contains("PowerPC:LE:64") => ArchInfo::ppc64le(),
            s if s.contains("RISCV:LE:64") => ArchInfo::riscv64(),
            s if s.contains("RISCV:LE:32") => ArchInfo::riscv32(),
            s if s.contains("Loongarch:LE:64") => ArchInfo::loongarch64(),
            s if s.contains("Loongarch:LE:32") => ArchInfo::loongarch32(),
            _ => bail!("Unsupported Sleigh Language ID: {}", lang_id),
        };
        tracing::debug!(
            "ArchInfo resolved: {} (ptr={}B, cc={:?})",
            arch.name,
            arch.pointer_size,
            arch.cc.arg_regs()
        );
        Ok(arch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_language_id_resolves_be_and_rare_architectures() {
        for (lang_id, expected_endian, expected_ptr) in [
            ("AARCH64:BE:64:v8A", Endianness::Big, 8),
            ("ARM:BE:32:v7", Endianness::Big, 4),
            ("PowerPC:LE:64:default", Endianness::Little, 8),
            ("PowerPC:LE:32:default", Endianness::Little, 4),
            ("RISCV:LE:64:default", Endianness::Little, 8),
            ("RISCV:LE:32:default", Endianness::Little, 4),
            ("Loongarch:LE:64:lp64d", Endianness::Little, 8),
            ("Loongarch:LE:32:ilp32d", Endianness::Little, 4),
            ("MIPS:BE:64:default", Endianness::Big, 8),
            ("MIPS:LE:64:default", Endianness::Little, 8),
            ("sparc:BE:64:default", Endianness::Big, 8),
            ("sparc:BE:32:default", Endianness::Big, 4),
        ] {
            let info = ArchInfo::from_language_id(lang_id, None)
                .unwrap_or_else(|e| panic!("ArchInfo::from_language_id({lang_id}): {e}"));
            assert_eq!(info.endian, expected_endian, "{lang_id}");
            assert_eq!(info.pointer_size, expected_ptr, "{lang_id}");
            assert!(!info.cc.arg_regs().is_empty(), "{lang_id} arg_regs");
        }
    }
}
