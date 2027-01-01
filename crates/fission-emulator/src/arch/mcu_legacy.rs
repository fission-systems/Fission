use super::*;

impl ArchInfo {
    /// NEC V30MZ (WonderSwan): 8086/80186 real-mode core.
    pub fn v30mz() -> Self {
        Self {
            name: "V30MZ:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "IP",
            sp_reg: "SP",
            gp_regs: &[
                "AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI", "ES", "CS", "SS", "DS",
            ],
            cc: Box::new(V30mzCc),
        }
    }

    /// Nintendo 64 RSP scalar core (MIPS I subset, big-endian).
    pub fn n64rsp() -> Self {
        Self {
            name: "RSP:BE:32:default",
            pointer_size: 4,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
                "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
                "r26", "r27", "r28", "sp", "r30", "ra",
            ],
            cc: Box::new(RspCc),
        }
    }

    /// CHIP-8 interpreter bytecode (VIP or SUPER-CHIP 1.1).
    pub fn chip8(name: &'static str) -> Self {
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
                "V0", "V1", "V2", "V3", "V4", "V5", "V6", "V7", "V8", "V9", "VA", "VB", "VC", "VD",
                "VE", "VF", "I", "DT", "ST", "SP",
            ],
            cc: Box::new(Chip8Cc),
        }
    }

    /// Zilog Z80 and its relatives (Z180, Z182, Z8401x), one register file.
    pub fn z80(name: &'static str) -> Self {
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
                "A", "F", "B", "C", "D", "E", "H", "L", "AF", "BC", "DE", "HL", "IX", "IY", "SP",
                "I", "R",
            ],
            cc: Box::new(Z80Cc),
        }
    }

    /// Intel 8085. The flags are separate registers; `F` is only the byte
    /// `PUSH PSW` / `POP PSW` exchange with them.
    pub fn i8085() -> Self {
        Self {
            name: "8085:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "A", "B", "C", "D", "E", "H", "L", "BC", "DE", "HL", "SP", "S_flag", "Z_flag",
                "AC_flag", "P_flag", "CY_flag",
            ],
            cc: Box::new(I8085Cc),
        }
    }

    /// Sharp SM83 (Game Boy CPU).
    pub fn sm83() -> Self {
        Self {
            name: "SM83:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "F", "A", "C", "B", "E", "D", "L", "H", "AF", "BC", "DE", "HL", "SP",
            ],
            cc: Box::new(Sm83Cc),
        }
    }

    /// NEC V810 (uPD70732, Virtual Boy / PC-FX CPU).
    pub fn v810() -> Self {
        Self {
            name: "V810:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "sp",
            gp_regs: &[
                "r0", "r1", "r2", "sp", "gp", "tp", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
                "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24",
                "r25", "r26", "r27", "r28", "r29", "r30", "lp",
            ],
            cc: Box::new(V810Cc),
        }
    }

    /// RCA CDP1802 COSMAC microprocessor.
    pub fn cdp1802(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "R2",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "RA", "RB", "RC", "RD",
                "RE", "RF", "D", "DF", "Q", "IE", "T", "P",
            ],
            cc: Box::new(Cdp1802Cc),
        }
    }

    /// Intel 8008 8-bit CPU.
    pub fn intel8008() -> Self {
        Self {
            name: "8008:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "A", "B", "C", "D", "E", "H", "L", "SP", "S_flag", "Z_flag", "P_flag", "CY_flag",
            ],
            cc: Box::new(Intel8008Cc),
        }
    }

    /// Intel 4004 / 4040 4-bit CPU.
    pub fn intel4004() -> Self {
        Self {
            name: "4004:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12",
                "R13", "R14", "R15", "A", "CY", "SRC", "CM", "SP",
            ],
            cc: Box::new(Intel4004Cc),
        }
    }

    /// Uxn stack virtual machine (Varvara).
    pub fn uxn() -> Self {
        Self {
            name: "Uxn:BE:16:default",
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "WP",
            gp_regs: &["WP", "RP"],
            cc: Box::new(UxnCc),
        }
    }

    /// Zilog eZ80 in 24-bit ADL mode.
    pub fn ez80_adl() -> Self {
        Self {
            name: "eZ80:LE:24:ADL",
            pointer_size: 3,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SPL",
            gp_regs: &[
                "A", "F", "AF", "B", "C", "D", "E", "H", "L", "BC", "DE", "HL", "IX", "IY", "SPL",
                "SPS", "BCs", "DEs", "HLs", "IXs", "IYs",
            ],
            cc: Box::new(Ez80AdlCc),
        }
    }

    /// Zilog eZ80 in 16-bit Z80 mode.
    pub fn ez80_z80() -> Self {
        Self {
            name: "eZ80:LE:24:Z80",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SPS",
            gp_regs: &[
                "A", "F", "AF", "B", "C", "D", "E", "H", "L", "BC", "DE", "HL", "IX", "IY", "SPL",
                "SPS", "BCs", "DEs", "HLs", "IXs", "IYs",
            ],
            cc: Box::new(Ez80Z80Cc),
        }
    }

    /// Zilog Z8 (internal or external stack).
    pub fn z8(name: &'static str, external_stack: bool) -> Self {
        Self {
            name,
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: if external_stack { "SP" } else { "SPL" },
            gp_regs: &["SP", "SPH", "SPL", "C", "Z", "S", "V", "D", "H", "FLAGS"],
            cc: Box::new(Z8Cc),
        }
    }

    /// SPC700 (SNES audio CPU, native or 65816-style mnemonic variant).
    pub fn spc700(name: &'static str) -> Self {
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
                "A", "X", "Y", "SP", "YA", "CF", "ZF", "IF", "HF", "BF", "PF", "VF", "NF",
            ],
            cc: Box::new(Spc700Cc),
        }
    }

    /// Seiko Epson S1C88 core (Pokemon mini CPU).
    pub fn s1c88() -> Self {
        Self {
            name: "S1C88:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "A", "B", "L", "H", "BA", "HL", "IX", "IY", "SP", "Z", "C", "V", "N", "D", "U",
                "I0", "I1", "BR", "SC",
            ],
            cc: Box::new(S1c88Cc),
        }
    }

    /// Signetics 2650 / 2650A / 2650B.
    pub fn s2650() -> Self {
        Self {
            name: "2650:BE:16:default",
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R1p", "R2p", "R3p", "CC", "IDC", "OVF", "C", "PSU", "SP",
            ],
            cc: Box::new(S2650Cc),
        }
    }

    /// Texas Instruments TMS9900.
    pub fn tms9900() -> Self {
        Self {
            name: "TMS9900:BE:16:default",
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "R10",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12",
                "R13", "R14", "R15", "WP", "LGT", "AGT", "EQ", "C", "OV", "OP", "XOPF", "INTM",
            ],
            cc: Box::new(Tms9900Cc),
        }
    }

    /// Moxie 32-bit RISC (`moxie_be` / `moxie_le`).
    pub fn moxie(big_endian: bool) -> Self {
        Self {
            name: if big_endian {
                "moxie:BE:32:default"
            } else {
                "moxie:LE:32:default"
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
                "fp", "sp", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10",
                "r11", "r12", "r13",
            ],
            cc: Box::new(MoxieCc),
        }
    }

    /// Samsung SAM8 / SAM88RCRI 8-bit cores.
    pub fn sam8(name: &'static str) -> Self {
        Self {
            name,
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SPL",
            gp_regs: &[
                "SP", "SPH", "SPL", "IP", "IPH", "IPL", "C", "Z", "S", "V", "D", "H", "FLAGS",
                "RP0", "RP1",
            ],
            cc: Box::new(Sam8Cc),
        }
    }

    /// National Semiconductor SC/MP (ISP-8A/500).
    pub fn scmp() -> Self {
        Self {
            name: "SCMP:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "P2",
            gp_regs: &["PC", "P0", "P1", "P2", "P3", "AC", "E", "CY", "OV", "SRX"],
            cc: Box::new(ScmpCc),
        }
    }

    /// Xilinx PicoBlaze KCPSM3 / KCPSM6 8-bit soft cores.
    pub fn picoblaze(name: &'static str) -> Self {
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
                "s0",
                "s1",
                "s2",
                "s3",
                "s4",
                "s5",
                "s6",
                "s7",
                "s8",
                "s9",
                "sA",
                "sB",
                "sC",
                "sD",
                "sE",
                "sF",
                "s0_b",
                "s1_b",
                "s2_b",
                "s3_b",
                "s4_b",
                "s5_b",
                "s6_b",
                "s7_b",
                "s8_b",
                "s9_b",
                "sA_b",
                "sB_b",
                "sC_b",
                "sD_b",
                "sE_b",
                "sF_b",
                "SP",
                "Z",
                "C",
                "INT_ENABLE",
                "Z_SAVED",
                "C_SAVED",
                "PC",
            ],
            cc: Box::new(PicoblazeCc),
        }
    }

    /// Sanyo LC8670 (Sega Dreamcast VMU), default and dynamic bank variants.
    pub fn vmu(name: &'static str) -> Self {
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
                "pc", "acc", "psw", "b", "c", "trl", "trh", "sp", "pcon", "ie", "ip",
            ],
            cc: Box::new(VmuCc),
        }
    }

    /// Zilog Z8000 (Z8001 segmented / Z8002 non-segmented).
    pub fn z8000(name: &'static str, segmented: bool) -> Self {
        Self {
            name,
            pointer_size: if segmented { 4 } else { 2 },
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: if segmented { "RR14" } else { "R15" },
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12",
                "R13", "R14", "R15", "RR0", "RR2", "RR4", "RR6", "RR8", "RR10", "RR12", "RR14",
                "C", "Z", "S", "V", "D", "H",
            ],
            cc: if segmented {
                Box::new(Z8001Cc)
            } else {
                Box::new(Z8002Cc)
            },
        }
    }

    /// NEC 78K/0 / 78K/0S 8-bit microcontroller cores.
    pub fn nec78k0(name: &'static str) -> Self {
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
                "X", "A", "C", "B", "E", "D", "L", "H", "AX", "BC", "DE", "HL", "PC", "SP", "CY",
                "Z", "AC", "IE", "PSWO", "PSW",
            ],
            cc: Box::new(Nec78k0Cc),
        }
    }

    /// MOS 6502 and WDC 65C02.
    pub fn mos6502(name: &'static str) -> Self {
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
                "A", "X", "Y", "P", "PC", "SP", "S", "SH", "N", "V", "B", "D", "I", "Z", "C",
            ],
            cc: Box::new(Mos6502Cc),
        }
    }

    /// The reset stack pointer of a processor whose stack lives in a fixed page,
    /// where no OS image's stack address applies.
    pub(crate) fn fixed_stack_reset(&self) -> Option<u64> {
        // The 6502 stack is page 1; only its low byte is a register.
        (self.name.starts_with("6502:") || self.name.starts_with("65C02:")).then_some(0x01ff)
    }

    /// Hudson Soft HuC6280 (PC Engine / TurboGrafx-16).
    pub fn huc6280() -> Self {
        Self {
            name: "HuC6280:LE:16:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "A", "X", "Y", "P", "MPR0", "MPR1", "MPR2", "MPR3", "MPR4", "MPR5", "MPR6", "MPR7",
                "PC", "SP", "SPL", "SPH", "N", "V", "T", "B", "D", "I", "Z", "C",
            ],
            cc: Box::new(Huc6280Cc),
        }
    }

    /// STMicroelectronics ST7 / ST72 8-bit cores.
    pub fn st7(name: &'static str) -> Self {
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
                "A", "X", "Y", "CC", "EXTI", "PC", "SP", "PCH", "PCL", "S", "H", "I", "N", "Z",
                "C", "I0", "I1",
            ],
            cc: Box::new(St7Cc),
        }
    }

    /// Mitsubishi MELPS 740 (M507xx / M3xxxx) 8-bit core.
    pub fn melps740(name: &'static str) -> Self {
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
                "A", "X", "Y", "PC", "SP", "S", "SPH", "N", "V", "T", "B", "D", "I", "Z", "C",
            ],
            cc: Box::new(Melps740Cc),
        }
    }

    /// STMicroelectronics STM8 (large or medium memory model).
    pub fn stm8(name: &'static str, pointer_size: u8) -> Self {
        Self {
            name,
            pointer_size,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &["CC", "A", "XH", "XL", "YH", "YL", "X", "Y", "SP", "PC"],
            cc: Box::new(Stm8Cc),
        }
    }

    /// Konami CPU (6809-derived gate-array CPU).
    pub fn konami() -> Self {
        Self {
            name: "KONAMI:BE:16:default",
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "S",
            gp_regs: &[
                "A", "B", "D", "X", "Y", "U", "S", "PC", "XFER", "DP", "CC", "E", "F", "H", "I",
                "N", "Z", "V", "C",
            ],
            cc: Box::new(KonamiCc),
        }
    }

    /// Zilog Z380 (Z80-compatible 32-bit core).
    pub fn z380() -> Self {
        Self {
            name: "Z380:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "A", "F", "B", "C", "D", "E", "H", "L", "AF", "BC", "DE", "HL", "IX", "IY", "SP",
                "PC", "BCX", "DEX", "HLX", "IXX", "IYX", "SPX", "SR", "I", "R", "S_flag", "Z_flag",
                "H_flag", "PV_flag", "N_flag", "C_flag",
            ],
            cc: Box::new(Z380Cc),
        }
    }

    /// Seiko Epson S1C6200 / E0C6200 4-bit core.
    pub fn s1c6200() -> Self {
        Self {
            name: "S1C6200:BE:16:default",
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "A", "B", "XP", "XHL", "YP", "YHL", "SP", "PC", "I", "D", "Z", "C",
            ],
            cc: Box::new(S1c6200Cc),
        }
    }

    /// XaviX 6502-derived microcontroller.
    pub fn xavix() -> Self {
        Self {
            name: "XaviX:LE:24:default",
            pointer_size: 2,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs: &[
                "A", "X", "Y", "P", "PC", "SP", "PCL", "PCH", "S", "SH", "N", "V", "B", "D", "I",
                "Z", "C", "SSP",
            ],
            cc: Box::new(XavixCc),
        }
    }
}
