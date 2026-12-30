use super::*;

impl ArchInfo {
    /// Xilinx MicroBlaze 32-bit ELF
    pub fn microblaze32(big_endian: bool) -> Self {
        Self {
            name: if big_endian {
                "MicroBlaze:BE:32:default"
            } else {
                "MicroBlaze:LE:32:default"
            },
            pointer_size: 4,
            endian: if big_endian {
                Endianness::Big
            } else {
                Endianness::Little
            },
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default, which an ISA leaves only for a
            // manual-backed reason; none has been checked for this one.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "r1",
            gp_regs: &[
                "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
                "r14", "r15", "r18", "r19",
            ],
            cc: Box::new(MicroBlazeCc),
        }
    }

    /// Altera/Intel Nios II 32-bit ELF
    pub fn nios2(big_endian: bool) -> Self {
        Self {
            name: if big_endian {
                "nios2:BE:32:R1"
            } else {
                "nios2:LE:32:R1"
            },
            pointer_size: 4,
            endian: if big_endian {
                Endianness::Big
            } else {
                Endianness::Little
            },
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default, which an ISA leaves only for a
            // manual-backed reason; none has been checked for this one.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
                "r15", "ra", "fp", "sp",
            ],
            cc: Box::new(Nios2Cc),
        }
    }

    /// Renesas/Hitachi SuperH 32-bit ELF (SH-2E / SH-3 / SH-3E / SH4AL-DSP),
    /// named by its own language id.
    pub fn superh32(name: &'static str) -> Self {
        let big_endian = name.contains(":BE:");
        Self {
            name,
            pointer_size: 4,
            endian: if big_endian {
                Endianness::Big
            } else {
                Endianness::Little
            },
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default, which an ISA leaves only for a
            // manual-backed reason; none has been checked for this one.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "R15",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12",
                "R13", "R14", "R15", "PR",
            ],
            cc: Box::new(SuperH32Cc),
        }
    }

    /// SuperH-4 (`SuperH4:{LE,BE}:32:default`), the Linux `sh4` user ABI.
    /// Register names are the SuperH4 spec's: lower-case `r0..r15`.
    pub fn superh4(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 4,
            endian: if name.contains(":BE:") {
                Endianness::Big
            } else {
                Endianness::Little
            },
            // No operand payload survives an arithmetic operation
            // (`DefaultNan::Sh4`), so which operand is picked never shows.
            nan_policy: NanPolicy::FirstOperand,
            default_nan: DefaultNan::Sh4,
            trunc_overflow: TruncOverflow::SaturateNanMinimum,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "r15",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "r13", "r14", "r15", "PR",
            ],
            cc: Box::new(SuperH4Cc),
        }
    }

    /// Renesas RX 32-bit little-endian ELF (`RXv1` / `RXv2` / `RXv3`)
    pub fn rx32() -> Self {
        Self::rx32_variant("RX:LE:32:RXv3")
    }

    /// Renesas RX 32-bit little-endian ELF, named by its own language id.
    pub fn rx32_variant(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default, which an ISA leaves only for a
            // manual-backed reason; none has been checked for this one.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "R0",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12",
                "R13", "R14", "R15",
            ],
            cc: Box::new(RxCc),
        }
    }

    /// Knuth MMIX 64-bit big-endian ELF
    pub fn mmix() -> Self {
        Self {
            name: "MMIX:BE:64:default",
            pointer_size: 8,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default, which an ISA leaves only for a
            // manual-backed reason; none has been checked for this one.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "rO",
            gp_regs: &["retval", "rJ", "rO", "rG", "rL"],
            cc: Box::new(MmixCc),
        }
    }

    /// MIPS Allegrex (PSP) 32-bit little-endian ELF
    pub fn allegrex() -> Self {
        Self {
            name: "Allegrex:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default, which an ISA leaves only for a
            // manual-backed reason; none has been checked for this one.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "a0", "a1", "a2", "a3", "v0", "v1", "t0", "t1", "t2", "t3", "s0", "s1", "gp", "ra",
                "s8",
            ],
            cc: Box::new(MipsO32Cc),
        }
    }

    /// DEC VAX 32-bit little-endian ELF
    pub fn vax32() -> Self {
        Self {
            name: "VAX:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; no manual checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            // VAX F/D/G/H_floating are not IEEE 754 formats (no infinities or
            // NaNs; a reserved operand faults): refuse float ops.
            float_arithmetic: FloatArithmetic::NotModelled,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "AP",
                "FP", "SP",
            ],
            cc: Box::new(VaxCc),
        }
    }

    /// Lanai v11 32-bit big-endian ELF
    pub fn lanai32() -> Self {
        Self {
            name: "lanai:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; no manual checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r3", "sp", "fp", "r6", "r7", "rv", "r9", "rr1", "rr2", "r12", "r13", "r14", "rca",
                "r16", "r17", "r18", "r19", "r20", "r21",
            ],
            cc: Box::new(LanaiCc),
        }
    }

    /// XMOS xCORE 32-bit little-endian ELF (`XS1` / `XS2` / `XS3`)
    pub fn xcore32(variant: &'static str) -> Self {
        Self {
            name: match variant {
                "XS1" => "xCORE:LE:32:XS1",
                "XS2" => "xCORE:LE:32:XS2",
                _ => "xCORE:LE:32:XS3",
            },
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; no manual checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "cp",
                "dp", "sp", "lr",
            ],
            cc: Box::new(XcoreCc),
        }
    }

    /// Solana sBPF 64-bit little-endian ELF (`v1` / `v2`)
    pub fn sbpf64(v2: bool) -> Self {
        Self {
            name: if v2 { "sBPF:LE:64:v2" } else { "sBPF:LE:64:v1" },
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; no manual checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "r10",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "RA",
            ],
            cc: Box::new(SbpfCc),
        }
    }

    /// eBPF 64-bit, either byte order
    pub fn ebpf64(big_endian: bool) -> Self {
        Self {
            name: if big_endian {
                "eBPF:BE:64:default"
            } else {
                "eBPF:LE:64:default"
            },
            pointer_size: 8,
            endian: if big_endian {
                Endianness::Big
            } else {
                Endianness::Little
            },
            nan_policy: NanPolicy::Unverified,
            // No floating point in the ISA.
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "R10",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10",
            ],
            cc: Box::new(EbpfCc),
        }
    }

    /// WebAssembly 32-bit little-endian lowered 16-byte IR
    pub fn wasm32() -> Self {
        Self {
            name: "Wasm:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; no manual checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &["ri0", "a0", "a1", "a2", "a3", "sp"],
            cc: Box::new(WasmCc),
        }
    }

    pub fn ebc(is_64bit: bool) -> Self {
        Self {
            name: if is_64bit {
                "EBC:LE:64:default"
            } else {
                "EBC:LE:32:default"
            },
            pointer_size: if is_64bit { 8 } else { 4 },
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; no manual checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "IP",
            sp_reg: if is_64bit { "R0" } else { "SP32" },
            gp_regs: &["R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7"],
            cc: Box::new(EbcCc {
                arg_stride: if is_64bit { 8 } else { 4 },
            }),
        }
    }

    pub fn amdgpu() -> Self {
        Self {
            name: "AMDGPU:LE:64:GFX10",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; no manual checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "s32",
            gp_regs: &[
                "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "v0", "v1", "v2", "v3",
            ],
            cc: Box::new(AmdgpuCc),
        }
    }

    pub fn arc32(big_endian: bool) -> Self {
        Self {
            name: if big_endian {
                "ARC:BE:32:ARCv2"
            } else {
                "ARC:LE:32:ARCv2"
            },
            pointer_size: 4,
            endian: if big_endian {
                Endianness::Big
            } else {
                Endianness::Little
            },
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; no manual checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "gp", "fp", "sp", "blink",
            ],
            cc: Box::new(ArcCc),
        }
    }

    pub fn csky32(big_endian: bool, is_v1: bool) -> Self {
        Self {
            name: match (big_endian, is_v1) {
                (true, true) => "CSKY:BE:32:v1",
                (false, true) => "CSKY:LE:32:v1",
                (true, false) => "CSKY:BE:32:v2",
                (false, false) => "CSKY:LE:32:v2",
            },
            pointer_size: 4,
            endian: if big_endian {
                Endianness::Big
            } else {
                Endianness::Little
            },
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; no manual checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: if is_v1 { "r0" } else { "r14" },
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "r13", "r14", "r15",
            ],
            cc: if is_v1 {
                Box::new(CskyV1Cc)
            } else {
                Box::new(CskyV2Cc)
            },
        }
    }

    pub fn blackfin32() -> Self {
        Self {
            name: "Blackfin:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; no manual checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "P0", "P1", "P2", "P3", "P4", "P5",
                "SP", "FP", "RETS",
            ],
            cc: Box::new(BlackfinCc),
        }
    }

    pub fn rl78() -> Self {
        Self {
            name: "RL78:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; no manual checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &["X", "A", "C", "B", "E", "D", "L", "H"],
            cc: Box::new(Rl78Cc),
        }
    }

    pub fn pru32() -> Self {
        Self {
            name: "PRU:LE:32:v4",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; no manual checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "sp",
            gp_regs: &[
                "r0", "r1", "sp", "ra", "fp", "r5", "r6", "r7", "r14", "r15", "r16", "r17", "r18",
                "r19",
            ],
            cc: Box::new(PruCc),
        }
    }

    pub fn m32r32() -> Self {
        Self {
            name: "M32R:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; no manual checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "fp", "lr", "sp",
            ],
            cc: Box::new(M32rCc),
        }
    }

    pub fn cellspu() -> Self {
        Self {
            name: "SPU:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; no manual checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            // The SPU's single-precision unit is not IEEE 754 (no NaNs or
            // infinities; it truncates and saturates): refuse float ops.
            float_arithmetic: FloatArithmetic::NotModelled,
            pc_reg: "pc",
            sp_reg: "sp_w0",
            gp_regs: &[
                "lr_w0", "sp_w0", "r2_w0", "r3_w0", "r4_w0", "r5_w0", "r6_w0", "r7_w0", "r8_w0",
                "r9_w0", "r10_w0",
            ],
            cc: Box::new(SpuCc),
        }
    }

    /// EmotionEngine R5900 (PS2) 32-bit little-endian ELF: the Allegrex
    /// facts for the shared MIPS core, with float ops refused
    /// ([`FloatArithmetic::NotModelled`]).
    pub fn r5900() -> Self {
        Self {
            name: "r5900:LE:32:default",
            float_arithmetic: FloatArithmetic::NotModelled,
            ..Self::allegrex()
        }
    }
}
