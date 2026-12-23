use super::*;

impl ArchInfo {
    /// ADSP218x selected entry convention.
    pub fn adsp218x() -> Self {
        Self {
            name: "ADSP218x:BE:16:default",
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "I4",
            gp_regs: &[
                "AR", "AX0", "AX1", "AY0", "AY1", "MX0", "MY0", "SI", "SR", "AZ", "AN", "AV", "AC",
                "AS", "AQ", "MV", "SS", "AVN", "I4", "L0", "L1", "L2", "L3", "L4", "L5", "L6",
                "L7", "BIT_REV", "AR_SAT", "AV_LATCH", "M_MODE", "PC",
            ],
            cc: Box::new(Adsp218xCc),
        }
    }

    /// C7x selected entry convention, named by its own language id.
    pub fn c7x(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "D15",
            gp_regs: &[
                "A4", "A5", "A6", "A7", "A8", "A9", "A10", "A11", "A12", "A0", "A1", "A2", "A3",
                "AL0", "AL1", "AL2", "D15", "RP", "A13", "A14", "A15", "VB14", "VB15", "PC",
            ],
            cc: Box::new(C7xCc),
        }
    }

    /// CIL selected entry convention.
    pub fn cil() -> Self {
        Self {
            name: "CIL:LE:64:default",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12",
                "a13", "a14", "a15", "rv", "SP", "sv0", "sv1", "sv2", "sv3", "sv4", "sv5", "sv6",
                "sv7", "sv8", "sv9", "sv10", "sv11", "sv12", "sv13", "sv14", "sv15", "s0", "s1",
                "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "s12", "s13", "s14",
                "s15", "s16", "s17", "s18", "s19", "s20", "s21", "s22", "s23", "s24", "s25", "s26",
                "s27", "s28", "s29", "s30", "s31", "s32", "s33", "s34", "s35", "s36", "s37", "s38",
                "s39", "s40", "s41", "s42", "s43", "s44", "s45", "s46", "s47", "s48", "s49", "s50",
                "s51", "s52", "s53", "s54", "s55", "s56", "s57", "s58", "s59", "s60", "s61", "s62",
                "s63", "PC",
            ],
            cc: Box::new(CilCc),
        }
    }

    /// DSP56000/DSP56156 selected entry convention, named by its own language id.
    pub fn dsp56000(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "A", "B", "X0", "X1", "Y0", "Y1", "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7",
                "C", "V", "Z", "N", "U", "E", "SP", "M0", "M1", "M2", "M3", "M4", "M5", "M6", "M7",
                "PC",
            ],
            cc: if name == "DSP56000:BE:16:DSP56156" {
                Box::new(Dsp56156Cc)
            } else {
                Box::new(Dsp56000Cc)
            },
        }
    }

    /// DSP56300 selected entry convention, named by its own language id.
    pub fn dsp56300(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 3,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "ssp",
            gp_regs: &[
                "a", "b", "x0", "x1", "y0", "y1", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
                "n0", "n1", "n2", "n3", "n4", "n5", "n6", "n7", "la", "lc", "ssp", "pc",
            ],
            cc: Box::new(Dsp56300Cc),
        }
    }

    /// ESRL selected entry convention.
    pub fn esrl() -> Self {
        Self {
            name: "ESR-L:LE:20:default",
            pointer_size: 3,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "S",
            gp_regs: &["PC", "S"],
            cc: Box::new(EsrlCc),
        }
    }

    /// FRV selected entry convention.
    pub fn frv_arch() -> Self {
        Self {
            name: "FRV:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "gr1",
            gp_regs: &[
                "gr8", "gr9", "gr10", "gr11", "gr12", "gr13", "gr3", "gr4", "gr5", "gr6", "gr7",
                "gr14", "gr15", "lr", "icc0", "icc1", "icc2", "icc3", "gr16", "gr17", "gr18",
                "gr19", "gr20", "gr21", "gr22", "gr23", "gr24", "gr25", "gr26", "gr27", "gr28",
                "gr29", "gr30", "gr31", "gr1", "gr2", "gr48", "gr49", "gr50", "gr51", "gr52",
                "gr53", "gr54", "gr55", "gr56", "gr57", "gr58", "gr59", "gr60", "gr61", "gr62",
                "gr63", "pc",
            ],
            cc: Box::new(FrvCc),
        }
    }

    /// JavaCard selected entry convention.
    pub fn javacard() -> Self {
        Self {
            name: "JavaCard:BE:16:3.1",
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "L0", "L1", "L2", "L3", "L4", "L5", "L6", "L7", "RVs", "RV", "SP", "PC",
            ],
            cc: Box::new(JavacardCc),
        }
    }

    /// JieLi selected entry convention.
    pub fn jieli() -> Self {
        Self {
            name: "q32s:LE:32:default",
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
                "r13", "r14", "r15", "sp", "pc",
            ],
            cc: Box::new(JieliCc),
        }
    }

    /// KVX selected entry convention, named by its own language id.
    pub fn kvx(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "r12",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r15",
                "r16", "r17", "ra", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26",
                "r27", "r28", "r29", "r30", "r31", "r12", "r13", "r14", "pc",
            ],
            cc: Box::new(KvxCc),
        }
    }

    /// MC68HC16 selected entry convention.
    pub fn mc68hc16(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 3,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SSP",
            gp_regs: &[
                "D", "E", "A", "B", "IY", "IZ", "CCR", "SSP", "SP", "SK", "IX", "XK", "YK", "ZK",
                "PK", "EK", "PC",
            ],
            cc: Box::new(Mc68hc16Cc),
        }
    }

    /// META selected entry convention.
    pub fn meta() -> Self {
        Self {
            name: "META:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "A0StP",
            gp_regs: &[
                "D1Ar1", "D0Ar2", "D1Ar3", "D0Ar4", "D1Ar5", "D0Ar6", "D0Re0", "D1RtP", "A0StP",
                "A0FrP", "A1GbP", "A1LbP", "D0.5", "D0.6", "D0.7", "D1.5", "D1.6", "D1.7", "PC",
            ],
            cc: Box::new(MetaCc),
        }
    }

    /// MULTOS selected entry convention.
    pub fn multos() -> Self {
        Self {
            name: "MULTOS:BE:16:MEL",
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "CP",
            sp_reg: "DT",
            gp_regs: &["LB", "SB", "ST", "DB", "PB", "PT", "CP", "DT"],
            cc: Box::new(MultosCc),
        }
    }

    /// ND100 selected entry convention.
    pub fn nd100() -> Self {
        Self {
            name: "ND100:BE:16:default",
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "P",
            sp_reg: "B",
            gp_regs: &["A", "T", "D", "X", "AD", "L", "C", "Q", "M", "K", "B", "P"],
            cc: Box::new(Nd100Cc),
        }
    }

    /// NFP selected entry convention.
    pub fn nfp() -> Self {
        Self {
            name: "NFP:LE:32:ME28",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &["PC", "SP"],
            cc: Box::new(NfpCc),
        }
    }

    /// NS32000 selected entry convention, named by its own language id.
    pub fn ns32000(name: &'static str) -> Self {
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
                "F0", "L0", "R0", "R1", "R2", "F1", "F2", "F3", "R3", "R4", "R5", "R6", "R7", "FP",
                "SB", "SP", "INTBASE", "MOD", "PC",
            ],
            cc: Box::new(Ns32000Cc),
        }
    }

    /// PIC16F153xx selected entry convention.
    pub fn pic16f153xx() -> Self {
        Self {
            name: "PIC-16:LE:16:PIC-16F153xx",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "STKPTR",
            gp_regs: &["W", "STATUS", "PC", "PCL", "PCLATH", "STKPTR", "BSR"],
            cc: Box::new(Pic16f153xxCc),
        }
    }

    /// PXF selected entry convention.
    pub fn pxf() -> Self {
        Self {
            name: "PXF:BE:16:NSE-100",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp_none",
            gp_regs: &["pc", "sp_none"],
            cc: Box::new(PxfCc),
        }
    }

    /// R32C selected entry convention.
    pub fn r32c() -> Self {
        Self {
            name: "R32C:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &["R2R0", "SP", "FB", "SB", "ISP", "INTB", "PC"],
            cc: Box::new(R32cCc),
        }
    }

    /// RadeonF32 selected entry convention.
    pub fn radeon_f32(big_endian: bool) -> Self {
        Self {
            name: if big_endian {
                "F32:BE:64:default"
            } else {
                "F32:LE:64:default"
            },
            pointer_size: 8,
            endian: if big_endian {
                Endianness::Big
            } else {
                Endianness::Little
            },
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &["r2", "r3", "r4", "r5", "r6", "r8", "r9", "r10", "pc", "sp"],
            cc: Box::new(RadeonF32Cc),
        }
    }

    /// S1C selected entry convention.
    pub fn s1c() -> Self {
        Self {
            name: "S1C17:LE:24:default",
            pointer_size: 3,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "C", "V", "Z", "N", "r4", "r5", "r6", "r7", "sp", "pc",
            ],
            cc: Box::new(S1cCc),
        }
    }

    /// Epson S1C33 selected entry convention.
    pub fn s1c33() -> Self {
        Self {
            name: "S1C33:LE:32:default",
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
                "r13", "r14", "r15", "sp", "pc", "psr", "alr", "ahr", "C", "V", "Z", "N", "IE",
                "DS", "MO", "IL",
            ],
            cc: Box::new(S1c33Cc),
        }
    }

    /// SH5 selected entry convention.
    pub fn sh5(big_endian: bool) -> Self {
        Self {
            name: if big_endian {
                "SH5:BE:64:SHmedia"
            } else {
                "SH5:LE:64:SHmedia"
            },
            pointer_size: 8,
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
            sp_reg: "r15",
            gp_regs: &[
                "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "fr0", "dr0", "r0", "r1", "r18",
                "tr0", "tr1", "tr2", "tr3", "tr4", "r10", "r11", "r12", "r13", "r14", "r15", "r28",
                "r29", "r30", "r31", "r32", "r33", "r34", "r35", "r44", "r45", "r46", "r47", "r48",
                "r49", "r50", "r51", "r52", "r53", "r54", "r55", "r56", "r57", "r58", "r59", "tr5",
                "tr6", "tr7", "PC",
            ],
            cc: Box::new(Sh5Cc),
        }
    }

    /// SHARC selected entry convention.
    pub fn sharc() -> Self {
        Self {
            name: "SHARC:BE:32:214xx",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "I7",
            gp_regs: &[
                "R4", "R8", "R12", "R0", "R1", "R2", "I4", "I12", "I13", "M4", "M12", "MRF", "MRB",
                "MR2F", "MR2B", "PX", "ASTATX", "ASTATY", "STKYX", "SF", "R3", "R5", "R6", "R7",
                "R9", "R10", "R11", "R13", "R14", "R15", "I0", "I1", "I2", "I3", "I5", "I6", "I7",
                "I8", "I9", "I10", "I11", "I14", "I15", "M0", "M1", "M2", "M3", "M5", "M6", "M7",
                "M8", "M9", "M10", "M11", "M13", "M14", "M15", "CURLCNTR", "LCSTK0", "LCSTK1",
                "LCSTK2", "LCSTK3", "LCSTK4", "LCSTK5", "LADDR", "LASTK0", "LASTK1", "LASTK2",
                "LASTK3", "LASTK4", "LASTK5", "PCSTK", "PCSTKP", "L0", "L1", "L2", "L3", "L4",
                "L5", "L6", "L7", "L8", "L9", "L10", "L11", "L12", "L13", "L14", "L15", "PC",
            ],
            cc: Box::new(SharcCc),
        }
    }

    /// Si4440 selected entry convention.
    pub fn si4440() -> Self {
        Self {
            name: "8051:BE:24:si4440",
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "ACC", "DPTR", "B", "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "SP", "PC",
            ],
            cc: Box::new(Si4440Cc),
        }
    }

    /// StarCore selected entry convention.
    pub fn starcore() -> Self {
        Self {
            name: "StarCore:LE:32:SC140",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &["D0", "D1", "R0", "R1", "D6", "D7", "R6", "R7", "SP", "PC"],
            cc: Box::new(StarCoreCc),
        }
    }

    /// TILEGX selected entry convention.
    pub fn tilegx() -> Self {
        Self {
            name: "TILEGX:LE:64:default",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24",
                "r25", "r26", "r27", "r28", "r29", "lr", "r30", "r31", "r32", "r33", "r34", "r35",
                "r36", "r37", "r38", "r39", "r40", "r41", "r42", "r43", "r44", "r45", "r46", "r47",
                "r48", "r49", "r50", "r51", "r52", "tp", "sp", "pc",
            ],
            cc: Box::new(TilegxCc),
        }
    }

    /// TILEPRO selected entry convention.
    pub fn tilepro() -> Self {
        Self {
            name: "TILEPRO:LE:32:default",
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
                "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24",
                "r25", "r26", "r27", "r28", "r29", "lr", "r30", "r31", "r32", "r33", "r34", "r35",
                "r36", "r37", "r38", "r39", "r40", "r41", "r42", "r43", "r44", "r45", "r46", "r47",
                "r48", "r49", "r50", "r51", "r52", "tp", "sp", "pc",
            ],
            cc: Box::new(TileproCc),
        }
    }

    /// TMS320C24x selected entry convention.
    pub fn tms320c24x(big_endian: bool) -> Self {
        Self {
            name: if big_endian {
                "TMS320c24x:BE:16:default"
            } else {
                "TMS320c24x:LE:16:default"
            },
            pointer_size: 2,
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
            sp_reg: "AR1",
            gp_regs: &["ACC", "AR0", "AR1", "PC"],
            cc: Box::new(Tms320c24xCc),
        }
    }

    /// TMS320C2x/C5x selected entry convention, named by its own language id.
    pub fn tms320c2x(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 2,
            endian: if name.contains(":BE:") {
                Endianness::Big
            } else {
                Endianness::Little
            },
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "AR1",
            gp_regs: &["ACC", "AR0", "AR1", "PC"],
            cc: Box::new(Tms320c2xCc),
        }
    }

    /// TMS320C3x selected entry convention.
    pub fn tms320c3x() -> Self {
        Self {
            name: "TMS320C3x:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "AR2", "R2", "R3", "RC", "RS", "RE", "R0", "R1", "AR0", "AR1", "IR0", "IR1", "BK",
                "SP", "DP", "AR3", "AR4", "AR5", "AR6", "AR7", "R4", "R5", "R6", "R7", "PC",
            ],
            cc: Box::new(Tms320c3xCc),
        }
    }

    /// TMS320C54x selected entry convention.
    pub fn tms320c54x() -> Self {
        Self {
            name: "TMS320C54x:BE:16:default",
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &["A", "SP", "AR1", "AR6", "AR7", "PC"],
            cc: Box::new(Tms320c54xCc),
        }
    }

    /// TMS34010/TMS34020 selected entry convention, named by its own language id.
    pub fn tms34010(name: &'static str) -> Self {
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
                "A8", "A0", "A1", "A2", "A3", "A4", "A5", "A6", "A7", "A9", "A10", "A11", "A12",
                "A13", "A14", "SP", "B0", "B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "B9",
                "B10", "B11", "B12", "B13", "B14", "FS1", "FE1", "PC",
            ],
            cc: Box::new(Tms34010Cc),
        }
    }

    /// TeakLite selected entry convention.
    pub fn teaklite(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "a0", "a1", "b0", "b1", "sp", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "x0",
                "y0", "x1", "y1", "pc",
            ],
            cc: Box::new(TeakLiteCc),
        }
    }

    /// V60 selected entry convention.
    pub fn v60() -> Self {
        Self {
            name: "V60:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &["R0", "R1", "SP", "FP", "AP", "PC"],
            cc: Box::new(V60Cc),
        }
    }

    /// V8Ignition selected entry convention.
    pub fn v8ignition() -> Self {
        Self {
            name: "V8Ignition:LE:32:13.6",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "fm1",
            gp_regs: &[
                "this", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "RV", "PC", "fm1",
            ],
            cc: Box::new(V8IgnitionCc),
        }
    }

    /// WE32100 selected entry convention.
    pub fn we32100() -> Self {
        Self {
            name: "WE32100:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r0", "r1", "sp", "fp", "pcbp", "isp", "r3", "r4", "r5", "r6", "r7", "r8", "pc",
            ],
            cc: Box::new(We32100Cc),
        }
    }

    /// unSP selected entry convention.
    pub fn unsp() -> Self {
        Self {
            name: "unsp:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc_full",
            sp_reg: "sp",
            gp_regs: &["r1", "r2", "r3", "r4", "sp", "bp", "sr", "pc_full"],
            cc: Box::new(UnspCc),
        }
    }

    /// nanoMIPS32 base integer ISA (MIPS I7200).
    pub fn nanomips(big_endian: bool) -> Self {
        Self {
            name: if big_endian {
                "nanoMIPS:BE:32:default"
            } else {
                "nanoMIPS:LE:32:default"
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
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "zero", "at", "t4", "t5", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t0",
                "t1", "t2", "t3", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0",
                "k1", "gp", "sp", "fp", "ra", "pc",
            ],
            cc: Box::new(NanoMipsCc),
        }
    }
}
