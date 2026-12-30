use super::*;

impl ArchInfo {
    // ── Motorola 68000 ───────────────────────────────────────────────────────

    /// m68k Linux (68020 and later with 68881/68040 FPU).
    pub fn m68k() -> Self {
        Self {
            name: "68000:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            // M68000 PRM, "Not-a-Numbers": of two NaN operands the destination
            // one is returned (p-code's first operand), and a created NaN has
            // an all-ones mantissa. qemu-m68k 8.2.2 returns the source NaN of
            // two instead.
            nan_policy: NanPolicy::FirstOperand,
            default_nan: DefaultNan::AllOnes,
            // M68000 PRM 1.6.2: an out-of-range or infinite integer conversion
            // stores the largest integer of the sign.
            trunc_overflow: TruncOverflow::SaturateSigned,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "D0", "D1", "D2", "D3", "D4", "D5", "D6", "D7", "A0", "A1", "A2", "A3", "A4", "A5",
                "A6",
            ],
            cc: Box::new(M68kCc),
        }
    }

    // ── x86 ──────────────────────────────────────────────────────────────────

    /// x86-64, Windows (Win64 ABI)
    pub fn x86_64_win() -> Self {
        Self {
            name: "x86:LE:64:default",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
            default_nan: DefaultNan::Negative,
            trunc_overflow: TruncOverflow::Indefinite,
            float_arithmetic: FloatArithmetic::Ieee754,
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
            default_nan: DefaultNan::Negative,
            trunc_overflow: TruncOverflow::Indefinite,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "rip",
            sp_reg: "rsp",
            gp_regs: &[
                "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "R8", "R9", "R10", "R11", "R12",
                "R13", "R14", "R15",
            ],
            cc: Box::new(SysV64Cc),
        }
    }

    /// x86-16 (Real / Protected Mode BIOS & boot sector execution)
    pub fn x86_16_real_mode() -> Self {
        Self {
            name: "x86:LE:16:Real Mode",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
            default_nan: DefaultNan::Negative,
            trunc_overflow: TruncOverflow::Indefinite,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "IP",
            sp_reg: "SP",
            gp_regs: &["AX", "BX", "CX", "DX", "SI", "DI", "BP"],
            cc: Box::new(Cdecl32Cc),
        }
    }

    /// x86-32 (cdecl)
    pub fn x86_32() -> Self {
        Self {
            name: "x86:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
            default_nan: DefaultNan::Negative,
            trunc_overflow: TruncOverflow::Indefinite,
            float_arithmetic: FloatArithmetic::Ieee754,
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
            default_nan: DefaultNan::Negative,
            trunc_overflow: TruncOverflow::Indefinite,
            float_arithmetic: FloatArithmetic::Ieee754,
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
            default_nan: DefaultNan::Positive,
            trunc_overflow: TruncOverflow::Modulo,
            float_arithmetic: FloatArithmetic::Ieee754,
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
            // Float facts: the AArch64 rules: byte order does not change them.
            nan_policy: NanPolicy::SignalingFirst,
            default_nan: DefaultNan::Positive,
            trunc_overflow: TruncOverflow::Modulo,
            float_arithmetic: FloatArithmetic::Ieee754,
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
            default_nan: DefaultNan::Positive,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            // The ARM spec names r13/r14/r15 `sp`/`lr`/`pc` (ARM.sinc).
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12",
                "lr",
            ],
            cc: Box::new(Arm32Cc),
        }
    }

    /// Big-endian ARM32 (AAPCS).
    pub fn arm32be() -> Self {
        Self {
            name: "ARM:BE:32:v7",
            endian: Endianness::Big,
            ..Self::arm32()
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
            default_nan: DefaultNan::Positive,
            trunc_overflow: MipsNanMode::Legacy.trunc_overflow(),
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "A0", "A1", "A2", "A3", "V0", "V1", "T0", "T1", "T2", "T3", "T4", "T5", "T6", "T7",
                "T8", "T9", "S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "GP", "RA", "s8",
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
            default_nan: DefaultNan::Positive,
            trunc_overflow: MipsNanMode::Legacy.trunc_overflow(),
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "A0", "A1", "A2", "A3", "V0", "V1", "T0", "T1", "T2", "T3", "T4", "T5", "T6", "T7",
                "T8", "T9", "S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "GP", "RA", "s8",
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
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: MipsNanMode::Legacy.trunc_overflow(),
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "a0", "a1", "a2", "a3", "v0", "v1", "at", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
                "t7", "t8", "t9", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "gp", "ra", "s8",
            ],
            cc: Box::new(Mips64Cc),
        }
    }

    /// MIPS64 little-endian (N64 ABI)
    pub fn mips64le() -> Self {
        Self {
            name: "MIPS:LE:64:default",
            endian: Endianness::Little,
            ..Self::mips64be()
        }
    }

    /// LoongArch 64-bit little-endian (LP64 ABI)
    pub fn loongarch64() -> Self {
        Self {
            name: "Loongarch:LE:64:lp64d",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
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
            // No float rule checked against this ISA's manual yet: fail closed.
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; none checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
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

    // ── Hexagon ──────────────────────────────────────────────────────────────

    /// Qualcomm Hexagon 32-bit little-endian (V69-class DSP6).
    pub fn hexagon() -> Self {
        Self {
            name: "Hexagon:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            // As qemu-hexagon converts; the lift makes a NaN all ones itself.
            trunc_overflow: TruncOverflow::SaturateSigned,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12",
                "R13", "R14", "R15", "R16", "R17", "R18", "R19", "R20", "R21", "R22", "R23", "R24",
                "R25", "R26", "R27", "R28", "SP", "FP", "LR", "PC", "GP", "UGP",
            ],
            cc: Box::new(HexagonCc),
        }
    }

    // ── SPARC ────────────────────────────────────────────────────────────────

    /// SPARC 64-bit big-endian (V9)
    pub fn sparc64() -> Self {
        Self {
            name: "sparc:BE:64:default",
            pointer_size: 8,
            endian: Endianness::Big,
            // No float rule checked against this ISA's manual yet: fail closed.
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; none checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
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
            // No float rule checked against this ISA's manual yet: fail closed.
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; none checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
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

    // ── PA-RISC ──────────────────────────────────────────────────────────────

    /// PA-RISC 32-bit (the 32-bit runtime convention Linux uses).
    pub fn parisc32() -> Self {
        Self {
            name: "pa-risc:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            // Which operand's payload propagates has not been checked: fail closed.
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::PaRisc,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r1", "rp", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
                "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
                "r26", "dp", "r28", "r29", "sp", "r31",
            ],
            cc: Box::new(PaRiscCc),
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
            default_nan: DefaultNan::Positive,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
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
            default_nan: DefaultNan::Positive,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "r1",
            gp_regs: &[
                "r0", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
                "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
                "r26", "r27", "r28", "r29", "r30", "r31", "LR", "CTR",
            ],
            cc: Box::new(Ppc64ElfCc::big_endian()),
        }
    }

    /// PowerPC 32-bit little-endian (ELF ABI)
    pub fn ppc32le() -> Self {
        Self {
            name: "PowerPC:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            // Float facts: the big-endian PowerPC rules: byte order does not change them.
            nan_policy: NanPolicy::FirstOperand,
            default_nan: DefaultNan::Positive,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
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
            endian: Endianness::Little,
            cc: Box::new(Ppc64ElfCc::little_endian()),
            ..Self::ppc64()
        }
    }

    // ── RISC-V ───────────────────────────────────────────────────────────────

    /// RISC-V 64-bit little-endian ELF (LP64 ABI)
    pub fn riscv64() -> Self {
        Self {
            name: "RISCV:LE:64:default",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Canonical,
            // RISC-V produces a canonical quiet NaN rather than propagating
            // an input NaN payload; fail closed on NaN propagation until
            // canonical-NaN mode is wired into the float evaluator.
            default_nan: DefaultNan::Positive,
            trunc_overflow: TruncOverflow::SaturateNanMaximum,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
                "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
                "t3", "t4", "t5", "t6",
            ],
            cc: Box::new(Riscv64Cc),
        }
    }

    /// RISC-V 32-bit little-endian ELF (ILP32 ABI)
    pub fn riscv32() -> Self {
        Self {
            name: "RISCV:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Canonical,
            default_nan: DefaultNan::Positive,
            trunc_overflow: TruncOverflow::SaturateNanMaximum,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
                "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
                "t3", "t4", "t5", "t6",
            ],
            cc: Box::new(Riscv32Cc),
        }
    }
}
