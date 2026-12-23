use super::*;

impl ArchInfo {
    // ── Imported Verified ELF Architectures ─────────────────────────────────

    /// IBM z/Architecture (s390x) 64-bit big-endian ELF
    pub fn s390x() -> Self {
        Self {
            name: "s390x:BE:64:default",
            pointer_size: 8,
            endian: Endianness::Big,
            // Principles of Operation (SA22-7832-12), figures 19-13 and 19-24: an SNaN operand, quieted,
            // before a QNaN, each kind in operand order; the default NaN "has a plus sign" (p. 9-3).
            nan_policy: NanPolicy::SignalingFirst,
            default_nan: DefaultNan::Positive,
            // The evaluator's pre-rule default, which an ISA leaves only for a
            // manual-backed reason; none has been checked for this one.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "r15",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "r13", "r14", "r15",
            ],
            cc: Box::new(S390xCc),
        }
    }

    /// DEC Alpha 64-bit little-endian Unix ELF
    pub fn alpha_unix() -> Self {
        Self {
            name: "21264:LE:64:unix",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default, which an ISA leaves only for a
            // manual-backed reason; none has been checked for this one.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "v0", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "s0", "s1", "s2", "s3", "s4",
                "s5", "FP", "a0", "a1", "a2", "a3", "a4", "a5", "t8", "t9", "t10", "t11", "ra",
                "pv", "at", "GP", "SP",
            ],
            cc: Box::new(AlphaUnixCc),
        }
    }

    /// DEC Alpha 64-bit little-endian Windows NT PE
    pub fn alpha_nt() -> Self {
        Self {
            name: "21264:LE:64:nt",
            // alphant.cspec: Windows NT for Alpha uses 32-bit pointers carried
            // sign-extended in the 64-bit registers.
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "sp",
            gp_regs: &[
                "v0", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "s0", "s1", "s2", "s3", "s4",
                "s5", "fp", "a0", "a1", "a2", "a3", "a4", "a5", "t8", "t9", "t10", "t11", "t12",
                "ra", "at", "gp", "sp",
            ],
            cc: Box::new(AlphaNtCc),
        }
    }

    /// DEC Alpha 64-bit little-endian OpenVMS
    pub fn alpha_vms() -> Self {
        Self {
            name: "21264:LE:64:vms",
            // alphavms.cspec: DEC C / OpenVMS default to 32-bit pointers.
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12",
                "R13", "R14", "R15", "R16", "R17", "R18", "R19", "R20", "R21", "R22", "R23", "R24",
                "AI", "RA", "PV", "R28", "FP", "SP",
            ],
            cc: Box::new(AlphaVmsCc),
        }
    }

    /// Xilinx MicroBlaze 64-bit ELF
    pub fn microblaze64(big_endian: bool) -> Self {
        Self {
            name: if big_endian {
                "MicroBlaze:BE:64:default"
            } else {
                "MicroBlaze:LE:64:default"
            },
            pointer_size: 8,
            ..Self::microblaze32(big_endian)
        }
    }

    /// Lattice LatticeMico32 32-bit ELF
    pub fn lm32(big_endian: bool) -> Self {
        Self {
            name: if big_endian {
                "lm32:BE:32:default"
            } else {
                "lm32:LE:32:default"
            },
            pointer_size: 4,
            endian: if big_endian {
                Endianness::Big
            } else {
                Endianness::Little
            },
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "sp",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24",
                "r25", "gp", "fp", "sp", "ra",
            ],
            cc: Box::new(Lm32Cc),
        }
    }

    /// Ethereum Virtual Machine (Cancun)
    pub fn evm() -> Self {
        Self {
            name: "EVM:BE:32:Cancun",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &["RV"],
            cc: Box::new(EvmCc),
        }
    }

    /// JVM bytecode (`JVM.slaspec`, big-endian 4-byte words).
    ///
    /// The operand stack is `ram` addressed through `SP`, the locals are the
    /// `localVariableArray` space and the parameters the `parameterSpace`
    /// (ADR 0031). `cat2_return_value` is the 8-byte result register; an
    /// `int` result is its low word. `f2i`/`d2i`/`f2l`/`d2l` saturate and map
    /// NaN to zero (JVMS 6.5). The NaN a float operation produces is not
    /// checked against JVMS 4.2.3 here, so it fails closed.
    pub fn jvm() -> Self {
        Self {
            name: "JVM:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateSigned,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &["cat2_return_value", "return_value", "SP", "return_address"],
            cc: Box::new(JvmCc),
        }
    }

    /// The `Dalvik.ldefs` language ids, each with its own static name (a
    /// snapshot of one is refused by another).
    const DALVIK_IDS: &'static [&'static str] = &[
        "Dalvik:LE:32:default",
        "Dalvik:LE:32:DEX_Base",
        "Dalvik:LE:32:DEX_KitKat",
        "Dalvik:LE:32:ODEX_KitKat",
        "Dalvik:LE:32:DEX_Lollipop",
        "Dalvik:LE:32:Marshmallow",
        "Dalvik:LE:32:DEX_Nougat",
        "Dalvik:LE:32:DEX_Oreo",
        "Dalvik:LE:32:DEX_Pie",
        "Dalvik:LE:32:DEX_Android10",
        "Dalvik:LE:32:DEX_Android11",
        "Dalvik:LE:32:DEX_Android12",
        "Dalvik:LE:32:DEX_Android13",
    ];

    /// The static name of a `Dalvik.ldefs` language id, `None` for any other.
    pub fn dalvik_language_id(id: &str) -> Option<&'static str> {
        Self::DALVIK_IDS.iter().copied().find(|known| *known == id)
    }

    /// Dalvik bytecode (`Dalvik_Base.sinc`): the frame registers `v0..` are
    /// register-space words from `0x1000`, the result is `resultregw`
    /// (`resultreg` is its low word), and a method returns through the address
    /// at `sp`. `name` is one of [`Self::DALVIK_IDS`].
    pub fn dalvik(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateSigned,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "sp",
            gp_regs: &["resultregw", "resultreg", "sp", "fp"],
            cc: Box::new(DalvikCc),
        }
    }

    /// WDC 65816 16-bit little-endian
    pub fn w65816() -> Self {
        Self {
            name: "65816:LE:16:default",
            pointer_size: 3,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC_FULL",
            sp_reg: "SP",
            gp_regs: &["A", "B", "C", "X", "Y", "DP", "SP"],
            cc: Box::new(W65816Cc),
        }
    }

    /// Motorola 6800 family (MC6800, MC6801, HD6301, MC68HC11)
    pub fn m6800(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "S",
            gp_regs: &["A", "B", "X", "S"],
            cc: Box::new(M6800Cc),
        }
    }

    /// Panasonic / Matsushita MN10300 (`default`, `am33`, `mn10300`)
    pub fn mn103(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "D0", "D1", "D2", "D3", "A0", "A1", "A2", "A3", "MDR", "R0", "R1", "R2", "R3",
                "ZF", "NF", "CF", "VF", "SP",
            ],
            cc: Box::new(Mn103Cc),
        }
    }

    /// Telink TC32 32-bit little-endian ELF
    pub fn tc32() -> Self {
        Self {
            name: "TC32:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "sl", "fp", "ip", "sp",
                "lr",
            ],
            cc: Box::new(Tc32Cc),
        }
    }

    /// Broadcom VideoCore IV 32-bit little-endian ELF
    pub fn videocore4() -> Self {
        Self {
            name: "vc4:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "gp",
                "sp", "lr", "r27", "r28", "r29", "sr",
            ],
            cc: Box::new(VideoCore4Cc),
        }
    }

    /// Intel i860 32-bit little-endian ELF (`XP`, `XR`)
    pub fn i860(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r1", "sp", "fp", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24",
                "r25", "r26", "r27", "r28", "r29", "r30", "r31",
            ],
            cc: Box::new(I860Cc),
        }
    }

    /// Rabbit 2000 / 3000 / 4000 / 6000 16-bit little-endian
    pub fn rabbit(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &["AF", "BC", "DE", "HL", "IX", "IY", "SP"],
            cc: Box::new(RabbitCc),
        }
    }

    /// Padauk PDK microcontroller (`pdk13`, `pms132`, `pms134`, `pms152`, `pmc884`)
    pub fn pdk(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "IP",
            sp_reg: "sp",
            gp_regs: &["A", "sp", "flag"],
            cc: Box::new(PdkCc),
        }
    }

    /// CPython 3.12 bytecode VM
    pub fn cpython312() -> Self {
        Self {
            name: "CPython:LE:32:3.12",
            // cpython.cspec declares pointer_size 8 (64-bit CPython values on
            // the 32-bit bytecode language).
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "RV", "SP", "fast0", "fast1", "fast2", "fast3", "fast4", "fast5", "fast6", "fast7",
            ],
            cc: Box::new(CPythonCc),
        }
    }

    /// Lua 5.1-5.4 VM bytecode
    pub fn lua(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "LR", "SP", "RV", "CR", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
            ],
            cc: Box::new(LuaCc),
        }
    }
}
