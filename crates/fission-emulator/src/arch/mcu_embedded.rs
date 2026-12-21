use super::*;

impl ArchInfo {
    /// Toshiba TLCS-90 (TMP90C840 family).
    pub fn tlcs90() -> Self {
        Self {
            name: "TLCS90:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "F", "A", "C", "B", "E", "D", "L", "H", "AF", "BC", "DE", "HL", "IX", "IY", "SP",
                "PC", "fS", "fZ", "fI", "fH", "fX", "fV", "fN", "fC",
            ],
            cc: Box::new(Tlcs90Cc),
        }
    }

    /// Fujitsu F2MC-16LX (MB90 series).
    pub fn f2mc16() -> Self {
        Self {
            name: "F2MC:LE:24:default",
            pointer_size: 3,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "A", "AL", "AH", "ALb", "ALh", "AHb", "AHh", "SP", "USP", "SSP", "UPC", "PC",
                "PCB", "DTB", "ADB", "USB", "SSB", "SPB", "DPR", "C", "V", "Z", "N", "T", "S", "I",
                "ILM", "RP", "RL0", "RL1", "RL2", "RL3", "RW0", "RW1", "RW2", "RW3", "RW4", "RW5",
                "RW6", "RW7", "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "nC", "nV", "nZ",
                "nN", "nT",
            ],
            cc: Box::new(F2mc16Cc),
        }
    }

    /// Mitsubishi / Renesas 7700 Family CPU.
    pub fn m7700(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "S",
            gp_regs: &[
                "A", "B", "X", "Y", "S", "DPR", "PC", "PS", "PG", "DT", "AL", "AH", "BL", "BH",
                "XL", "XH", "YL", "YH", "fN", "fV", "fm", "fx", "fD", "fI", "fZ", "fC", "IPL",
            ],
            cc: Box::new(Mitsubishi7700Cc),
        }
    }

    /// Mitsubishi / Renesas 7900 Series CPU.
    pub fn m7900(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "S",
            gp_regs: &[
                "A", "B", "X", "Y", "E", "S", "DPR0", "DPR1", "DPR2", "DPR3", "PC", "PS", "PG",
                "DT", "AL", "AH", "BL", "BH", "XL", "XH", "YL", "YH", "fN", "fV", "fm", "fx", "fD",
                "fI", "fZ", "fC", "IPL",
            ],
            cc: Box::new(Mitsubishi7700Cc),
        }
    }

    /// STMicroelectronics ST9 / ST9+ 8/16-bit MCU family.
    pub fn st9(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SSPR",
            gp_regs: &[
                "RRE0", "RRE2", "RRE4", "RRE6", "RPR", "RREA", "USPR", "SSPR", "PC", "CSR", "CF",
                "ZF", "SF", "VF", "DF", "HF", "RP0R", "RP1R", "PPR", "MODER", "FLAGR", "P0DR",
                "P1DR", "P2DR", "P3DR", "P4DR", "P5DR", "CICR", "USPHR", "USPLR", "SSPHR", "SSPLR",
            ],
            cc: Box::new(St9Cc),
        }
    }

    /// Fairchild F8 / Mostek MK3870 8-bit core.
    pub fn f8(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC0",
            sp_reg: "PC1",
            gp_regs: &["A", "W", "IS", "PC0", "PC1", "DC0", "DC1"],
            cc: Box::new(F8Cc),
        }
    }

    /// Toshiba TLCS-900/H 32-bit core.
    pub fn tlcs900h() -> Self {
        Self {
            name: "TLCS900H:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "XSP",
            gp_regs: &[
                "XWA", "XBC", "XDE", "XHL", "XIX", "XIY", "XIZ", "XSP", "PC", "WA", "QWA", "BC",
                "QBC", "DE", "QDE", "HL", "QHL", "IX", "QIX", "IY", "QIY", "IZ", "QIZ", "SP",
                "QSP", "A", "W", "QA", "QW", "C", "B", "QC", "QB", "E", "D", "QE", "QD", "L", "H",
                "QL", "QH", "IXL", "IXH", "IYL", "IYH", "IZL", "IZH", "SPL", "SPH", "SR", "F",
                "SF", "ZF", "HF", "VF", "NF", "CF",
            ],
            cc: Box::new(Tlcs900hCc),
        }
    }

    /// NEC uCOM-87AD (uPD78C1x) 8-bit core.
    pub fn upd78() -> Self {
        Self {
            name: "upd78:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "A", "V", "C", "B", "E", "D", "L", "H", "EAL", "EAH", "VA", "BC", "DE", "HL", "EA",
                "PC", "SP", "CY", "Z", "HC", "SK", "L0", "L1",
            ],
            cc: Box::new(Upd78Cc),
        }
    }

    /// NEC uPD7810 / uPD7811 / uPD78C10 / uPD78C11 8-bit core.
    pub fn upd7810() -> Self {
        Self {
            name: "uPD7810:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "A", "V", "C", "B", "E", "D", "L", "H", "EAL", "EAH", "VA", "BC", "DE", "HL", "EA",
                "SP", "PC", "Z", "HC", "CY",
            ],
            cc: Box::new(Upd7810Cc),
        }
    }

    /// Texas Instruments TMS320C1x DSP (big- or little-endian word order).
    pub fn tms320c1x(name: &'static str, big_endian: bool) -> Self {
        Self {
            name,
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
            sp_reg: "SP",
            gp_regs: &[
                "ACC", "PREG", "ACCH", "ACCL", "PH", "PL", "TREG", "AR0", "AR1", "STK0", "STK1",
                "STK2", "STK3", "SP", "PC", "ARP", "DP", "OV", "OVM", "INTM",
            ],
            cc: Box::new(Tms320c1xCc),
        }
    }

    /// Toshiba TLCS-870 / TLCS-870C 8-bit microcontroller.
    pub fn tlcs870(name: &'static str) -> Self {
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
            gp_regs: &[
                "A", "W", "C", "B", "E", "D", "L", "H", "WA", "BC", "DE", "HL", "IX", "IY", "SP",
                "PC", "JF", "ZF", "CF", "HF", "RBS",
            ],
            cc: Box::new(Tlcs870Cc),
        }
    }

    /// Parallax Propeller 1 (P8X32A) cog.
    pub fn propeller() -> Self {
        Self {
            name: "propeller:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &["res", "RA", "SP", "PC", "Z", "C", "zf", "cf"],
            cc: Box::new(PropellerCc),
        }
    }

    /// Parallax Propeller 2 (P2X8C4M64P), hub execution.
    pub fn propeller2() -> Self {
        Self {
            name: "propeller2:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &["r0", "res", "Q", "RA", "SP", "PC", "C", "Z", "cf", "zf"],
            cc: Box::new(Propeller2Cc),
        }
    }

    /// Hitachi H8/500 (minimum or maximum mode).
    pub fn h8500(name: &'static str, pointer_size: u8) -> Self {
        Self {
            name,
            pointer_size,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "R7",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R0H", "R0L", "R1H", "R1L", "R2H",
                "R2L", "R3H", "R3L", "R4H", "R4L", "R5H", "R5L", "R6H", "R6L", "R7H", "R7L", "RR0",
                "RR2", "RR4", "RR6", "PC", "SR", "CCR", "CP", "DP", "EP", "TP", "BR", "fN", "fZ",
                "fV", "fC", "fT",
            ],
            cc: Box::new(H8500Cc),
        }
    }

    /// Philips/NXP XA (51XA) 16-bit microcontroller core.
    pub fn xa(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "R7",
            gp_regs: &[
                "R0",
                "R1",
                "R2",
                "R3",
                "R4",
                "R5",
                "R6",
                "R7",
                "R0L",
                "R0H",
                "R1L",
                "R1H",
                "R2L",
                "R2H",
                "R3L",
                "R3H",
                "R4L",
                "R4H",
                "R5L",
                "R5H",
                "R6L",
                "R6H",
                "R7L",
                "R7H",
                "R1R0",
                "R3R2",
                "R5R4",
                "R7R6",
                "C",
                "AC",
                "V",
                "N",
                "Z",
                "PSWL",
                "PSWH",
                "PSW51",
                "SSEL",
                "PSW",
                "PSW51_SSEL",
                "SCR",
                "DS",
                "ES",
                "CS",
                "SCR_DS",
                "ES_CS",
                "USP",
                "PC",
            ],
            cc: Box::new(XaCc),
        }
    }

    /// Nintendo SuperFX (GSU-1 / GSU-2) co-processor.
    pub fn superfx() -> Self {
        Self {
            name: "SuperFX:LE:24:default",
            pointer_size: 3,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "R15",
            sp_reg: "R10",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12",
                "R13", "R14", "R15", "SFR", "PBR", "ROMBR", "RAMBR", "CBR", "SCBR", "SCMR", "COLR",
                "POR", "BRAMR", "CFGR", "flagZ", "flagCY", "flagS", "flagOV", "flagG", "flagR",
                "flagALT1", "flagALT2", "flagIL", "flagIH", "flagB", "flagIRQ", "RAMADDR",
            ],
            cc: Box::new(SuperFxCc),
        }
    }

    /// NXP S12Z 16/32-bit microcontroller core.
    pub fn s12z() -> Self {
        Self {
            name: "S12Z:BE:24:default",
            pointer_size: 3,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "D2", "D3", "D4", "D5", "D0", "D1", "D6", "D7", "X", "Y", "SP", "PC", "CCW", "CCH",
                "CCL", "CCR", "fC", "fV", "fZ", "fN", "fI", "fH", "fX", "fU", "fS",
            ],
            cc: Box::new(S12zCc),
        }
    }

    /// Cortus APS3 32-bit RISC core.
    pub fn cortus() -> Self {
        Self {
            name: "Cortus:LE:32:APS3",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "r1",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "r13", "r14", "r15", "rtt", "psr", "pc", "ZF", "NF", "CF", "VF",
            ],
            cc: Box::new(CortusCc),
        }
    }

    /// Adapteva Epiphany (E16/E64) 32-bit core.
    pub fn epiphany() -> Self {
        Self {
            name: "epiphany:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "fp", "ip",
                "sp", "lr", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24",
                "r25", "r26", "r27", "r28", "r29", "r30", "r31", "r32", "r33", "r34", "r35", "r36",
                "r37", "r38", "r39", "r40", "r41", "r42", "r43", "r44", "r45", "r46", "r47", "r48",
                "r49", "r50", "r51", "r52", "r53", "r54", "r55", "r56", "r57", "r58", "r59", "r60",
                "r61", "r62", "r63", "pc", "AZ", "AN", "AC", "AV", "BZ", "BN", "LC", "LS", "LE",
            ],
            cc: Box::new(EpiphanyCc),
        }
    }

    /// FTDI FT32 (FT900 family) 32-bit core.
    pub fn ft32() -> Self {
        Self {
            name: "ft32:LE:32:default",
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
                "r25", "r26", "r27", "r28", "fp", "cc", "sp", "pc", "fz", "fc", "fo", "fs", "fge",
                "fgt", "fa",
            ],
            cc: Box::new(Ft32Cc),
        }
    }

    /// Fujitsu FR family (FR30/FR60/FR80) 32-bit core.
    pub fn fr() -> Self {
        Self {
            name: "FR:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "r15",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "r13", "r14", "r15", "tbr", "rp", "ssp", "usp", "mdh", "mdl", "rs6", "rs7", "rs8",
                "rs9", "rs10", "rs11", "rs12", "rs13", "rs14", "rs15", "pc", "ps", "md", "N", "Z",
                "V", "C", "D0", "D1", "cr0", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7",
                "cr8", "cr9", "cr10", "cr11", "cr12", "cr13", "cr14", "cr15",
            ],
            cc: Box::new(FrCc),
        }
    }

    /// AMD Am29000 (29K) 32-bit RISC core.
    pub fn a29k(big_endian: bool) -> Self {
        Self {
            name: if big_endian {
                "a29k:BE:32:default"
            } else {
                "a29k:LE:32:default"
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
            sp_reg: "gr1",
            gp_regs: &[
                "gr0", "gr1", "gr2", "gr3", "gr4", "gr5", "gr6", "gr7", "gr8", "gr9", "gr10",
                "gr11", "gr12", "gr13", "gr14", "gr15", "gr16", "gr17", "gr18", "gr19", "gr20",
                "gr21", "gr22", "gr23", "gr24", "gr25", "gr26", "gr27", "gr28", "gr29", "gr30",
                "gr31", "gr32", "gr33", "gr34", "gr35", "gr36", "gr37", "gr38", "gr39", "gr40",
                "gr41", "gr42", "gr43", "gr44", "gr45", "gr46", "gr47", "gr48", "gr49", "gr50",
                "gr51", "gr52", "gr53", "gr54", "gr55", "gr56", "gr57", "gr58", "gr59", "gr60",
                "gr61", "gr62", "gr63", "gr64", "gr65", "gr66", "gr67", "gr68", "gr69", "gr70",
                "gr71", "gr72", "gr73", "gr74", "gr75", "gr76", "gr77", "gr78", "gr79", "gr80",
                "gr81", "gr82", "gr83", "gr84", "gr85", "gr86", "gr87", "gr88", "gr89", "gr90",
                "gr91", "gr92", "gr93", "gr94", "gr95", "gr96", "gr97", "gr98", "gr99", "gr100",
                "gr101", "gr102", "gr103", "gr104", "gr105", "gr106", "gr107", "gr108", "gr109",
                "gr110", "gr111", "gr112", "gr113", "gr114", "gr115", "gr116", "gr117", "gr118",
                "gr119", "gr120", "gr121", "gr122", "gr123", "gr124", "gr125", "gr126", "gr127",
                "ipa", "ipb", "ipc", "q", "V", "N", "Z", "C", "DF", "pc",
            ],
            cc: Box::new(A29kCc),
        }
    }

    /// Data General Nova (1200/800/2/3/4) 16-bit minicomputer.
    pub fn nova() -> Self {
        Self {
            name: "Nova:BE:16:default",
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &["AC0", "AC1", "AC2", "AC3", "SP", "FP", "PC", "C", "ION"],
            cc: Box::new(NovaCc),
        }
    }

    /// Skeleton Processor (TopSM) 16-bit core.
    pub fn topsm() -> Self {
        Self {
            name: "topsm:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "r13", "r14", "r15", "pc", "sp", "flag",
            ],
            cc: Box::new(TopSmCc),
        }
    }

    /// Toshiba Media Embedded Processor (MeP-c4) 32-bit core.
    pub fn mep(big_endian: bool) -> Self {
        Self {
            name: if big_endian {
                "MeP:BE:32:default"
            } else {
                "MeP:LE:32:default"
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
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "tp", "gp", "sp", "pc", "lp", "hi", "lo", "sar", "psw", "id", "tmp", "epc", "exc",
                "cfg", "vid", "npc", "dbg", "depc", "opt", "rcfg", "ccfg", "csr0", "csr3", "csr9",
                "csr10", "csr11", "csr29", "csr30", "csr31",
            ],
            cc: Box::new(MePCc),
        }
    }

    /// Vitesse IQ2000 32-bit MIPS-I-like network processor core.
    pub fn iq2000() -> Self {
        Self {
            name: "iq2000:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "r29",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24",
                "r25", "r26", "r27", "r28", "r29", "r30", "r31", "pc",
            ],
            cc: Box::new(Iq2000Cc),
        }
    }

    /// Motorola MC88100 (88000 family) 32-bit RISC core.
    pub fn m88k() -> Self {
        Self {
            name: "88000:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "r31",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24",
                "r25", "r26", "r27", "r28", "r29", "r30", "r31", "PC", "PSR", "FPCR", "FPSR", "CY",
            ],
            cc: Box::new(M88kCc),
        }
    }

    /// STMicroelectronics ST20-C2/C4 transputer-derived stack core.
    pub fn st20() -> Self {
        Self {
            name: "ST20:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "Iptr",
            sp_reg: "Wptr",
            gp_regs: &[
                "Areg",
                "Breg",
                "Creg",
                "Wptr",
                "Iptr",
                "Status",
                "ErrorFlag",
                "HaltOnError",
            ],
            cc: Box::new(St20Cc),
        }
    }

    /// Controls and Data Services Visium (GR5/GR6) 32-bit RISC core.
    pub fn visium() -> Self {
        Self {
            name: "visium:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "fp", "sp", "r24",
                "r25", "r26", "r27", "r28", "r29", "r30", "r31", "f0", "f1", "f2", "f3", "f4",
                "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13", "f14", "f15", "md",
                "mdb", "mda", "mdc", "pc", "fN", "fZ", "fC", "fV",
            ],
            cc: Box::new(VisiumCc),
        }
    }

    /// DEC PDP-11 16-bit minicomputer.
    pub fn pdp11() -> Self {
        Self {
            name: "PDP-11:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "SP", "PC", "R0B", "R1B", "R2B", "R3B", "R4B",
                "R5B", "SPB", "PCB", "N", "Z", "V", "C", "PS",
            ],
            cc: Box::new(Pdp11Cc),
        }
    }

    /// NEC uPD7725 / uPD96050 fixed-point DSP.
    pub fn upd7725(name: &'static str) -> Self {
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
            gp_regs: &[
                "A", "B", "TR", "TRB", "DP", "RP", "K", "L", "SO", "IDB", "PC", "CA", "ZA", "S0A",
                "S1A", "OV0A", "OV1A", "CB", "ZB", "S0B", "S1B", "OV0B", "OV1B", "SP",
            ],
            cc: Box::new(Upd7725Cc),
        }
    }

    /// Fairchild/Intergraph CLIPPER C100/C300 32-bit RISC core.
    pub fn clipper() -> Self {
        Self {
            name: "clipper:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "r15",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "r13", "r14", "r15", "r0r1", "r2r3", "r4r5", "r6r7", "r8r9", "r10r11", "r12r13",
                "r14r15", "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11",
                "f12", "f13", "f14", "f15", "fs0", "fs1", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7",
                "fs8", "fs9", "fs10", "fs11", "fs12", "fs13", "fs14", "fs15", "PC", "PSW", "SSW",
                "N", "Z", "V", "C",
            ],
            cc: Box::new(ClipperCc),
        }
    }

    /// IBM ROMP (RT PC) 32-bit RISC processor.
    pub fn romp() -> Self {
        Self {
            name: "ROMP:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "r1",
            gp_regs: &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "r13", "r14", "r15", "scr0", "scr1", "scr2", "scr3", "scr4", "scr5", "cous", "cou",
                "ts", "ecr", "mq", "mpcs", "irb", "iar", "ics", "cs", "PC", "LT", "EQ", "GT", "CY",
                "OV", "TB", "CS2",
            ],
            cc: Box::new(RompCc),
        }
    }

    /// Matsushita MN102 24-bit microcontroller core.
    pub fn mn102() -> Self {
        Self {
            name: "MN102:BE:24:default",
            pointer_size: 3,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "A3",
            gp_regs: &[
                "D0", "D1", "D2", "D3", "A0", "A1", "A2", "A3", "PC", "MDR", "PSW", "ZF", "NF",
                "CF", "VF", "ZX", "NX", "CX", "VX",
            ],
            cc: Box::new(Mn102Cc),
        }
    }

    /// Angstrem KR1878VE1 (TESEY core) 8-bit microcontroller.
    pub fn kr1878() -> Self {
        Self {
            name: "KR1878:LE:16:default",
            pointer_size: 1,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "ISP",
            gp_regs: &[
                "SR0", "SR1", "SR2", "SR3", "SR4", "SR5", "SR6", "SR7", "C", "Z", "S", "IE", "OF",
                "DC", "PC", "ISP", "DSP",
            ],
            cc: Box::new(Kr1878Cc),
        }
    }
}
