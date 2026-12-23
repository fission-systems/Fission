pub mod aarch64;
pub mod calling_convention;
pub mod cortex_m;
pub(crate) mod kvx;
pub mod typed_abi;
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
    /// Not yet checked against the architecture's manual. Which operand
    /// wins is only half of the rule: propagation quiets a NaN by setting the
    /// IEEE 754-2008 quiet bit, and on a legacy-NaN encoding (a quiet NaN has
    /// that bit clear: pre-NaN2008 MIPS, SuperH) the result is a signaling
    /// NaN. The evaluator fails closed instead: a float operation that would
    /// propagate or quiet a NaN operand is an error. Operations on ordinary
    /// values are unaffected.
    Unverified = 2,
}

/// The quiet NaN an invalid operation (`inf - inf`, `0 * inf`, `0 / 0`,
/// `sqrt(-1)`) produces. A fact of the guest architecture: the host's choice
/// must never leak into a guest result (#1930).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DefaultNan {
    /// Sign bit set: the x86 "real indefinite" (`0xFFC00000` for binary32).
    #[default]
    Negative,
    /// Sign bit clear: AArch64/ARM `FPDefaultNaN`, PowerPC, RISC-V's
    /// canonical NaN, and MIPS with `NaN2008` (all `0x7FC00000` for binary32).
    ///
    /// MIPS entries below still use this until live FCSR mode and ELF
    /// initialization are integrated.
    Positive,
    /// Legacy MIPS quiet NaN has its quiet bit clear and all lower payload
    /// bits set (binary32 0x7fbfffff; binary64 0x7ff7ffffffffffff).
    LegacyMips,
    /// Not yet checked against the architecture's manual. Some ISAs use
    /// neither pattern above (a legacy-MIPS-style `0x7FBFFFFF`, with the
    /// quiet bit clear, cannot be written as a sign), so a guess could be
    /// wrong in more than the sign. The evaluator fails closed instead: an
    /// invalid operation that would produce a default NaN is an error, not a
    /// result. Arithmetic on ordinary values, and NaNs that propagate from an
    /// operand, are unaffected.
    Unverified,
}

/// What `FLOAT_TRUNC` returns for a float that has no integer of the output
/// width (a NaN, an infinity, or a magnitude too large). P-code leaves it
/// undefined, so it is a fact of the guest architecture, and one rule per
/// architecture cannot serve every lift of it: a constructor that needs a
/// particular result selects it in p-code (`# Fission: FPToFixed`) instead.
///
/// The default is the behaviour the evaluator had before this rule existed
/// ([`TruncOverflow::SaturateI64Mask`]), because lifts depend on it: the e500
/// SPE conversions clip a value to `[0, 2^32 - 1]` first and let a four-byte
/// `trunc` keep the low bits, so clamping at the output width breaks them
/// (`efdctui` of 3e9, `evfsctsiz` of -3e9). An architecture leaves the default
/// only for a manual-backed reason: x86, AArch64 and MIPS below. MIPS takes
/// the rule of its release (R6 has only NaN2008, earlier ones the legacy rule);
/// a pre-R6 guest that sets FCSR.NAN2008 still gets the legacy result.
///
/// Guarded in p-code (the rule never decides them): AArch64 `FCVTZ*`, ARM32
/// `VCVT` on the ARM8/ARM8m languages (ARM6/ARM7 lift the scalar `vcvt.u32.*`
/// and `vcvt.s32.f64` as the `VectorFloatToUnsigned`/`VectorFloatToSigned`
/// userops, which have no handler and are counted as unhandled), PowerPC
/// `fctid[z]`/`fctiw[z]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TruncOverflow {
    /// Saturate to the `i64` range (a NaN is 0), then keep the low bits of the
    /// output width. What the evaluator did before the per-arch rule; ARM32,
    /// PowerPC and every evaluator built without an architecture.
    #[default]
    SaturateI64Mask,
    /// The "integer indefinite": the signed minimum of the output width
    /// (`0x80000000` for four bytes, `0x8000000000000000` for eight), for a
    /// NaN, an infinity and an out-of-range value alike. x86 `CVTT*2SI` and
    /// x87 `FIST*` (Intel SDM Vol. 2A, Vol. 1 §8.2.2).
    Indefinite,
    /// Saturate at the destination signed width; NaN maps to zero.
    /// MIPS FCSR.NAN2008=1, with Invalid Operation disabled.
    SaturateSigned,
    /// Every invalid conversion yields the destination signed maximum.
    /// MIPS FCSR.NAN2008=0, with Invalid Operation disabled.
    SignedMaximum,
    /// The low bits of the exact truncated integer, modulo 2^width; a NaN and
    /// an infinity are 0. AArch64 `FJCVTZS` (JavaScript `ToInt32`, Arm ARM
    /// `FPToFixedJS`), the one A64 conversion the SLEIGH spec leaves to a raw
    /// `FLOAT_TRUNC`.
    Modulo,
    /// Saturate at the destination signed width; a NaN gives the signed
    /// maximum. RISC-V `FCVT.{W,L}` (unprivileged ISA, "F", domains of the
    /// float-to-integer conversions). Its unsigned forms have no p-code
    /// operator: the spec calls `float_to_unsigned`, answered by
    /// [`crate::float_ops::float_trunc_unsigned`].
    SaturateNanMaximum,
}

/// MIPS floating-point default-result mode (FCSR.NAN2008, bit 18).
///
/// MIPS Architecture for Programmers Vol. I-A / I-B, "Default Result for
/// IEEE Invalid Operation Exception", and Volume II-A TRUNC.W. These are
/// the nontrapping result rules, not exception-enable or FCSR flag semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MipsNanMode {
    Legacy,
    Nan2008,
}

impl MipsNanMode {
    pub fn from_fcsr(fcsr: u32) -> Self {
        if fcsr & (1 << 18) != 0 {
            Self::Nan2008
        } else {
            Self::Legacy
        }
    }

    pub fn default_nan(self) -> DefaultNan {
        match self {
            Self::Legacy => DefaultNan::LegacyMips,
            Self::Nan2008 => DefaultNan::Positive,
        }
    }

    pub fn trunc_overflow(self) -> TruncOverflow {
        match self {
            Self::Legacy => TruncOverflow::SignedMaximum,
            Self::Nan2008 => TruncOverflow::SaturateSigned,
        }
    }
}

/// Whether the guest's floating point is the IEEE 754 arithmetic the
/// evaluator computes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FloatArithmetic {
    #[default]
    Ieee754,
    /// The FPU does not follow IEEE 754 and its rules are not modelled. The
    /// EmotionEngine R5900's single-precision unit is the case here: it is
    /// described as having no infinities or NaNs and as clamping a result
    /// that overflows, which no manual has been checked for in this tree.
    /// Every float p-code op is an error rather than an IEEE result the
    /// hardware may not produce; failing closed does not depend on those
    /// details being right.
    NotModelled,
}

impl NanPolicy {
    pub fn from_u32(value: u32) -> Self {
        match value {
            1 => Self::SignalingFirst,
            2 => Self::Unverified,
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
    /// The NaN an invalid float operation produces.
    pub default_nan: DefaultNan,
    /// The result of `FLOAT_TRUNC` when the float has no integer of the
    /// output width.
    pub trunc_overflow: TruncOverflow,
    /// Whether float p-code ops can be computed as IEEE 754.
    pub float_arithmetic: FloatArithmetic,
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

    // ── RISC-V ───────────────────────────────────────────────────────────────

    /// RISC-V 64-bit little-endian ELF (LP64 ABI)
    pub fn riscv64() -> Self {
        Self {
            name: "RISCV:LE:64:default",
            pointer_size: 8,
            endian: Endianness::Little,
            nan_policy: NanPolicy::Unverified,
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
            nan_policy: NanPolicy::Unverified,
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
            s if s.contains("ARM:LE:32") => ArchInfo::arm32(),
            s if s.contains("ARM:BE:32") => ArchInfo::arm32be(),
            // Release 6 fixes FCSR.NAN2008 to 1 (MD00083, FCSR).
            s if s.starts_with("MIPS:") && s.contains("R6") => {
                let base: Vec<&str> = s.split(':').take(3).collect();
                ArchInfo {
                    trunc_overflow: MipsNanMode::Nan2008.trunc_overflow(),
                    ..Self::from_language_id(&base.join(":"), binary)?
                }
            }
            s if s.contains("MIPS:BE:32") => ArchInfo::mips32be(),
            s if s.contains("MIPS:LE:32") => ArchInfo::mips32le(),
            s if s.contains("MIPS:BE:64") => ArchInfo::mips64be(),
            s if s.contains("MIPS:LE:64") => ArchInfo::mips64le(),
            s if s.starts_with("Loongarch:LE:64") || s.starts_with("LoongArch:LE:64") => {
                ArchInfo::loongarch64()
            }
            s if s.starts_with("Loongarch:LE:32") || s.starts_with("LoongArch:LE:32") => {
                ArchInfo::loongarch32()
            }
            s if s.contains("PowerPC:BE:32") => ArchInfo::ppc32(),
            s if s.contains("PowerPC:BE:64") => ArchInfo::ppc64(),
            s if s.contains("PowerPC:LE:32") => ArchInfo::ppc32le(),
            s if s.contains("PowerPC:LE:64") => ArchInfo::ppc64le(),
            s if s.contains("sparc:BE:64") => ArchInfo::sparc64(),
            s if s.contains("sparc:BE:32") => ArchInfo::sparc32(),
            s if s.starts_with("Hexagon:LE:32") => ArchInfo::hexagon(),
            s if s.starts_with("s390x:BE:64") => ArchInfo::s390x(),
            s if (s.starts_with("21064:LE:64")
                || s.starts_with("21164:LE:64")
                || s.starts_with("21264:LE:64")
                || s.starts_with("21364:LE:64")
                || s.starts_with("21464:LE:64"))
                && s.ends_with(":unix") =>
            {
                ArchInfo::alpha_unix()
            }
            s if (s.starts_with("21064:LE:64")
                || s.starts_with("21164:LE:64")
                || s.starts_with("21264:LE:64")
                || s.starts_with("21364:LE:64")
                || s.starts_with("21464:LE:64"))
                && s.ends_with(":nt") =>
            {
                ArchInfo::alpha_nt()
            }
            s if (s.starts_with("21064:LE:64")
                || s.starts_with("21164:LE:64")
                || s.starts_with("21264:LE:64")
                || s.starts_with("21364:LE:64")
                || s.starts_with("21464:LE:64"))
                && s.ends_with(":vms") =>
            {
                ArchInfo::alpha_vms()
            }
            s if s.starts_with("MicroBlaze:BE:32") => ArchInfo::microblaze32(true),
            s if s.starts_with("MicroBlaze:LE:32") => ArchInfo::microblaze32(false),
            s if s.starts_with("MicroBlaze:BE:64") => ArchInfo::microblaze64(true),
            s if s.starts_with("MicroBlaze:LE:64") => ArchInfo::microblaze64(false),
            s if s.starts_with("lm32:BE:32") => ArchInfo::lm32(true),
            s if s.starts_with("lm32:LE:32") => ArchInfo::lm32(false),
            s if s.starts_with("EVM:BE:32") => ArchInfo::evm(),
            "JVM:BE:32:default" => ArchInfo::jvm(),
            s if ArchInfo::dalvik_language_id(s).is_some() => {
                ArchInfo::dalvik(ArchInfo::dalvik_language_id(s).expect("checked"))
            }
            s if s.starts_with("65816:LE:16") => ArchInfo::w65816(),
            s if s.starts_with("HD6301:BE:16") => ArchInfo::m6800("HD6301:BE:16:default"),
            s if s.starts_with("MC6800:BE:16") => ArchInfo::m6800("MC6800:BE:16:default"),
            s if s.starts_with("MC6801:BE:16") => ArchInfo::m6800("MC6801:BE:16:default"),
            s if s.starts_with("MC68HC11:BE:16") => ArchInfo::m6800("MC68HC11:BE:16:default"),
            s if s.starts_with("mn10300:LE:32:am33") => ArchInfo::mn103("mn10300:LE:32:am33"),
            s if s.starts_with("mn10300:LE:32:mn10300") => ArchInfo::mn103("mn10300:LE:32:mn10300"),
            s if s.starts_with("mn10300:LE:32") => ArchInfo::mn103("mn10300:LE:32:default"),
            s if s.starts_with("TC32:LE:32") => ArchInfo::tc32(),
            s if s.starts_with("vc4:LE:32") => ArchInfo::videocore4(),
            s if s.starts_with("i860:LE:32:XR") => ArchInfo::i860("i860:LE:32:XR"),
            s if s.starts_with("i860:LE:32") => ArchInfo::i860("i860:LE:32:XP"),
            s if s.starts_with("Rabbit2000:LE:16") => ArchInfo::rabbit("Rabbit2000:LE:16:default"),
            s if s.starts_with("Rabbit3000:LE:16") => ArchInfo::rabbit("Rabbit3000:LE:16:default"),
            s if s.starts_with("Rabbit4000:LE:16") => ArchInfo::rabbit("Rabbit4000:LE:16:default"),
            s if s.starts_with("Rabbit6000:LE:16") => ArchInfo::rabbit("Rabbit6000:LE:16:default"),
            s if s.starts_with("pmc884:LE:16") => ArchInfo::pdk("pmc884:LE:16:default"),
            s if s.starts_with("pms132:LE:16") => ArchInfo::pdk("pms132:LE:16:default"),
            s if s.starts_with("pms134:LE:16") => ArchInfo::pdk("pms134:LE:16:default"),
            s if s.starts_with("pms152:LE:16") => ArchInfo::pdk("pms152:LE:16:default"),
            s if s.starts_with("pdk13:LE:16") => ArchInfo::pdk("pdk13:LE:16:default"),
            s if s.starts_with("CPython:LE:32:3.12") => ArchInfo::cpython312(),
            s if s.starts_with("Lua:LE:32:5.1") => ArchInfo::lua("Lua:LE:32:5.1"),
            s if s.starts_with("Lua:LE:32:5.2") => ArchInfo::lua("Lua:LE:32:5.2"),
            s if s.starts_with("Lua:LE:32:5.3") => ArchInfo::lua("Lua:LE:32:5.3"),
            s if s.starts_with("Lua:LE:32:5.4") => ArchInfo::lua("Lua:LE:32:5.4"),
            s if s.starts_with("V30MZ:LE:16") => ArchInfo::v30mz(),
            s if s.starts_with("RSP:BE:32") => ArchInfo::n64rsp(),
            s if s.starts_with("CHIP8:BE:16:VIP") => ArchInfo::chip8("CHIP8:BE:16:VIP"),
            s if s.starts_with("CHIP8:BE:16:SCHIP") => ArchInfo::chip8("CHIP8:BE:16:SCHIP"),
            s if s.starts_with("SM83:LE:16") => ArchInfo::sm83(),
            s if s.starts_with("V810:LE:32") => ArchInfo::v810(),
            s if s.starts_with("CDP1802:BE:16:SCRT") => ArchInfo::cdp1802("CDP1802:BE:16:SCRT"),
            s if s.starts_with("CDP1802:BE:16") => ArchInfo::cdp1802("CDP1802:BE:16:default"),
            s if s.starts_with("8008:LE:16") => ArchInfo::intel8008(),
            s if s.starts_with("4004:LE:16") => ArchInfo::intel4004(),
            s if s.starts_with("Uxn:BE:16") => ArchInfo::uxn(),
            s if s.starts_with("eZ80:LE:24:ADL") => ArchInfo::ez80_adl(),
            s if s.starts_with("eZ80:LE:24:Z80") => ArchInfo::ez80_z80(),
            s if s.starts_with("Z8:BE:16:extstack") => ArchInfo::z8("Z8:BE:16:extstack", true),
            s if s.starts_with("Z8:BE:16") => ArchInfo::z8("Z8:BE:16:default", false),
            s if s.starts_with("spc700:LE:16:65816") => ArchInfo::spc700("spc700:LE:16:65816"),
            s if s.starts_with("spc700:LE:16") => ArchInfo::spc700("spc700:LE:16:default"),
            s if s.starts_with("S1C88:LE:16") => ArchInfo::s1c88(),
            s if s.starts_with("2650:BE:16") => ArchInfo::s2650(),
            s if s.starts_with("TMS9900:BE:16") => ArchInfo::tms9900(),
            s if s.starts_with("moxie:BE:32") => ArchInfo::moxie(true),
            s if s.starts_with("moxie:LE:32") => ArchInfo::moxie(false),
            s if s.starts_with("SAM8:BE:16") => ArchInfo::sam8("SAM8:BE:16:default"),
            s if s.starts_with("SAM88RCRI:BE:16") => ArchInfo::sam8("SAM88RCRI:BE:16:default"),
            s if s.starts_with("SCMP:LE:16") => ArchInfo::scmp(),
            s if s.starts_with("KCPSM3:BE:24") => ArchInfo::picoblaze("KCPSM3:BE:24:default"),
            s if s.starts_with("KCPSM6:BE:24") => ArchInfo::picoblaze("KCPSM6:BE:24:default"),
            s if s.starts_with("LC8670:LE:8:VMU-dynamic") => {
                ArchInfo::vmu("LC8670:LE:8:VMU-dynamic")
            }
            s if s.starts_with("LC8670:LE:8") => ArchInfo::vmu("LC8670:LE:8:VMU"),
            s if s.starts_with("Z8001:BE:32") => ArchInfo::z8000("Z8001:BE:32:segmented", true),
            s if s.starts_with("Z8002:BE:16") => ArchInfo::z8000("Z8002:BE:16:default", false),
            s if s.starts_with("78K0S:LE:16") => ArchInfo::nec78k0("78K0S:LE:16:default"),
            s if s.starts_with("78K0:LE:16") => ArchInfo::nec78k0("78K0:LE:16:default"),
            s if s.starts_with("HuC6280:LE:16") => ArchInfo::huc6280(),
            s if s.starts_with("ST72:BE:16") => ArchInfo::st7("ST72:BE:16:default"),
            s if s.starts_with("ST7:BE:16") => ArchInfo::st7("ST7:BE:16:default"),
            s if s.starts_with("MELPS740:LE:16:muldiv") => {
                ArchInfo::melps740("MELPS740:LE:16:muldiv")
            }
            s if s.starts_with("MELPS740:LE:16:wit") => ArchInfo::melps740("MELPS740:LE:16:wit"),
            s if s.starts_with("MELPS740:LE:16") => ArchInfo::melps740("MELPS740:LE:16:default"),
            s if s.starts_with("STM8:BE:24") => ArchInfo::stm8("STM8:BE:24:default", 3),
            s if s.starts_with("STM8:BE:16") => ArchInfo::stm8("STM8:BE:16:default", 2),
            s if s.starts_with("KONAMI:BE:16") => ArchInfo::konami(),
            s if s.starts_with("Z380:LE:32") => ArchInfo::z380(),
            s if s.starts_with("S1C6200:BE:16") => ArchInfo::s1c6200(),
            s if s.starts_with("XaviX:LE:24") => ArchInfo::xavix(),
            s if s.starts_with("TLCS90:LE:16") => ArchInfo::tlcs90(),
            s if s.starts_with("F2MC:LE:24") => ArchInfo::f2mc16(),
            s if s.starts_with("M7700:LE:24") => ArchInfo::m7700("M7700:LE:24:default"),
            s if s.starts_with("M7900:LE:24:DPR4") => ArchInfo::m7900("M7900:LE:24:DPR4"),
            s if s.starts_with("M7900:LE:24") => ArchInfo::m7900("M7900:LE:24:default"),
            s if s.starts_with("ST9:BE:24") => ArchInfo::st9("ST9:BE:24:ST9+"),
            s if s.starts_with("ST9:BE:16") => ArchInfo::st9("ST9:BE:16:default"),
            s if s.starts_with("F8:BE:16:F3850") => ArchInfo::f8("F8:BE:16:F3850"),
            s if s.starts_with("F8:BE:16:MK3870") => ArchInfo::f8("F8:BE:16:MK3870"),
            s if s.starts_with("F8:BE:16:F3870") => ArchInfo::f8("F8:BE:16:F3870"),
            s if s.starts_with("F8:BE:16:MK3873") => ArchInfo::f8("F8:BE:16:MK3873"),
            s if s.starts_with("F8:BE:16") => ArchInfo::f8("F8:BE:16:default"),
            s if s.starts_with("TLCS900H:LE:32") => ArchInfo::tlcs900h(),
            s if s.starts_with("upd78:LE:16") => ArchInfo::upd78(),
            s if s.starts_with("uPD7810:LE:16") => ArchInfo::upd7810(),
            s if s.starts_with("TMS320C1x:BE:16") => {
                ArchInfo::tms320c1x("TMS320C1x:BE:16:default", true)
            }
            s if s.starts_with("TMS320C1x:LE:16") => {
                ArchInfo::tms320c1x("TMS320C1x:LE:16:default", false)
            }
            s if s.starts_with("TLCS870C:LE:16") => ArchInfo::tlcs870("TLCS870C:LE:16:default"),
            s if s.starts_with("TLCS870:LE:16") => ArchInfo::tlcs870("TLCS870:LE:16:default"),
            s if s == "propeller2:LE:32:default" => ArchInfo::propeller2(),
            s if s.starts_with("propeller:LE:16") => ArchInfo::propeller(),
            s if s.starts_with("H8500:BE:24") => ArchInfo::h8500("H8500:BE:24:maximum", 4),
            s if s.starts_with("H8500:BE:16") => ArchInfo::h8500("H8500:BE:16:minimum", 2),
            s if s.starts_with("XA:LE:24:page0") => ArchInfo::xa("XA:LE:24:page0"),
            s if s.starts_with("XA:LE:24") => ArchInfo::xa("XA:LE:24:default"),
            s if s.starts_with("SuperFX:LE:24") => ArchInfo::superfx(),
            s if s.starts_with("S12Z:BE:24") => ArchInfo::s12z(),
            s if s.starts_with("Cortus:LE:32") => ArchInfo::cortus(),
            s if s.starts_with("epiphany:LE:32") => ArchInfo::epiphany(),
            s if s.starts_with("ft32:LE:32") => ArchInfo::ft32(),
            s if s.starts_with("FR:BE:32") => ArchInfo::fr(),
            s if s.starts_with("a29k:BE:32") => ArchInfo::a29k(true),
            s if s.starts_with("a29k:LE:32") => ArchInfo::a29k(false),
            s if s.starts_with("Nova:BE:16") => ArchInfo::nova(),
            s if s.starts_with("topsm:LE:16") => ArchInfo::topsm(),
            s if s.starts_with("MeP:BE:32") => ArchInfo::mep(true),
            s if s.starts_with("MeP:LE:32") => ArchInfo::mep(false),
            s if s.starts_with("iq2000:BE:32") => ArchInfo::iq2000(),
            s if s.starts_with("88000:BE:32") => ArchInfo::m88k(),
            s if s.starts_with("ST20:LE:32") => ArchInfo::st20(),
            s if s.starts_with("visium:BE:32") => ArchInfo::visium(),
            s if s.starts_with("PDP-11:LE:16") => ArchInfo::pdp11(),
            s if s.starts_with("uPD7725:LE:16") => ArchInfo::upd7725("uPD7725:LE:16:default"),
            s if s.starts_with("uPD96050:LE:16") => ArchInfo::upd7725("uPD96050:LE:16:default"),
            s if s.starts_with("clipper:LE:32") => ArchInfo::clipper(),
            s if s.starts_with("ROMP:BE:32") => ArchInfo::romp(),
            s if s.starts_with("MN102:BE:24") => ArchInfo::mn102(),
            s if s.starts_with("KR1878:LE:16") => ArchInfo::kr1878(),
            s if s.starts_with("nios2:BE:32") => ArchInfo::nios2(true),
            s if s.starts_with("nios2:LE:32") => ArchInfo::nios2(false),
            s if s.starts_with("sh2e:BE:32") => ArchInfo::superh32("sh2e:BE:32:default"),
            s if s.starts_with("sh3:BE:32") => ArchInfo::superh32("sh3:BE:32:default"),
            s if s.starts_with("sh3:LE:32") => ArchInfo::superh32("sh3:LE:32:default"),
            s if s.starts_with("sh3e:BE:32") => ArchInfo::superh32("sh3e:BE:32:default"),
            s if s.starts_with("sh3e:LE:32") => ArchInfo::superh32("sh3e:LE:32:default"),
            s if s.starts_with("SH4ALDSP:BE:32") => ArchInfo::superh32("SH4ALDSP:BE:32:default"),
            s if s.starts_with("SH4ALDSP:LE:32") => ArchInfo::superh32("SH4ALDSP:LE:32:default"),
            s if s.starts_with("RX:LE:32:RXv1") => ArchInfo::rx32_variant("RX:LE:32:RXv1"),
            s if s.starts_with("RX:LE:32:RXv2") => ArchInfo::rx32_variant("RX:LE:32:RXv2"),
            s if s.starts_with("RX:LE:32") => ArchInfo::rx32(),
            s if s.starts_with("RISCV:LE:64") => ArchInfo::riscv64(),
            s if s.starts_with("RISCV:LE:32") => ArchInfo::riscv32(),
            s if s.starts_with("MMIX:BE:64") => ArchInfo::mmix(),
            s if s.starts_with("Allegrex:LE:32") => ArchInfo::allegrex(),
            s if s.starts_with("r5900:LE:32") => ArchInfo::r5900(),
            s if s.starts_with("VAX:LE:32") => ArchInfo::vax32(),
            s if s.starts_with("lanai:BE:32") => ArchInfo::lanai32(),
            s if s.starts_with("xCORE:LE:32:XS1") => ArchInfo::xcore32("XS1"),
            s if s.starts_with("xCORE:LE:32:XS2") => ArchInfo::xcore32("XS2"),
            s if s.starts_with("xCORE:LE:32") => ArchInfo::xcore32("XS3"),
            s if s.starts_with("sBPF:LE:64:v2") => ArchInfo::sbpf64(true),
            s if s.starts_with("sBPF:LE:64") => ArchInfo::sbpf64(false),
            s if s.starts_with("Wasm:LE:32") => ArchInfo::wasm32(),
            s if s.starts_with("EBC:LE:64") => ArchInfo::ebc(true),
            s if s.starts_with("EBC:LE:32") => ArchInfo::ebc(false),
            s if s.starts_with("AMDGPU:LE:64") => ArchInfo::amdgpu(),
            s if s.starts_with("ARC:BE:32") => ArchInfo::arc32(true),
            s if s.starts_with("ARC:LE:32") => ArchInfo::arc32(false),
            s if s.starts_with("CSKY:LE:32:v1") => ArchInfo::csky32(false, true),
            s if s.starts_with("CSKY:BE:32:v1") => ArchInfo::csky32(true, true),
            s if s.starts_with("CSKY:BE:32") => ArchInfo::csky32(true, false),
            s if s.starts_with("CSKY:LE:32") => ArchInfo::csky32(false, false),
            s if s.starts_with("Blackfin:LE:32") => ArchInfo::blackfin32(),
            s if s.starts_with("RL78:LE:16") => ArchInfo::rl78(),
            s if s.starts_with("PRU:LE:32") => ArchInfo::pru32(),
            s if s.starts_with("M32R:BE:32") => ArchInfo::m32r32(),
            s if s.starts_with("SPU:BE:32") => ArchInfo::cellspu(),
            s if s == "ADSP218x:BE:16:default" => ArchInfo::adsp218x(),
            s if s == "C7x:LE:64:C7100" => ArchInfo::c7x("C7x:LE:64:C7100"),
            s if s == "C7x:LE:64:C7120" => ArchInfo::c7x("C7x:LE:64:C7120"),
            s if s == "C7x:LE:64:C7504" => ArchInfo::c7x("C7x:LE:64:C7504"),
            s if s == "C7x:LE:64:C7524" => ArchInfo::c7x("C7x:LE:64:C7524"),
            s if s == "CIL:LE:64:default" => ArchInfo::cil(),
            s if s == "DSP56000:BE:16:default" => ArchInfo::dsp56000("DSP56000:BE:16:default"),
            s if s == "DSP56000:BE:16:DSP56156" => ArchInfo::dsp56000("DSP56000:BE:16:DSP56156"),
            s if s == "DSP56300:LE:24:default" => ArchInfo::dsp56300("DSP56300:LE:24:default"),
            s if s == "DSP56300:LE:24:modulo" => ArchInfo::dsp56300("DSP56300:LE:24:modulo"),
            s if s == "ESR-L:LE:20:default" => ArchInfo::esrl(),
            s if s == "FRV:BE:32:default" => ArchInfo::frv_arch(),
            s if s == "JavaCard:BE:16:3.1" => ArchInfo::javacard(),
            s if s == "q32s:LE:32:default" => ArchInfo::jieli(),
            s if s == "KVX:LE:64:kv3-1" => ArchInfo::kvx("KVX:LE:64:kv3-1"),
            s if s == "KVX:LE:64:kv3-2" => ArchInfo::kvx("KVX:LE:64:kv3-2"),
            s if s == "68HC16:BE:24:cpu16" => ArchInfo::mc68hc16("68HC16:BE:24:cpu16"),
            s if s == "68HC16:BE:24:default" => ArchInfo::mc68hc16("68HC16:BE:24:default"),
            s if s == "68HC16:BE:24:JTEC" => ArchInfo::mc68hc16("68HC16:BE:24:JTEC"),
            s if s == "META:LE:32:default" => ArchInfo::meta(),
            s if s == "MULTOS:BE:16:MEL" => ArchInfo::multos(),
            s if s == "ND100:BE:16:default" => ArchInfo::nd100(),
            s if s == "NFP:LE:32:ME28" => ArchInfo::nfp(),
            s if s == "NS32016:LE:32:default" => ArchInfo::ns32000("NS32016:LE:32:default"),
            s if s == "NS32016:LE:32:NS32532" => ArchInfo::ns32000("NS32016:LE:32:NS32532"),
            s if s == "PIC-16:LE:16:PIC-16F153xx" => ArchInfo::pic16f153xx(),
            s if s == "PXF:BE:16:NSE-100" => ArchInfo::pxf(),
            s if s == "R32C:LE:32:default" => ArchInfo::r32c(),
            s if s == "F32:BE:64:default" => ArchInfo::radeon_f32(true),
            s if s == "F32:LE:64:default" => ArchInfo::radeon_f32(false),
            s if s == "S1C17:LE:24:default" => ArchInfo::s1c(),
            s if s == "S1C33:LE:32:default" => ArchInfo::s1c33(),
            s if s == "SH5:BE:64:SHmedia" => ArchInfo::sh5(true),
            s if s == "SH5:LE:64:SHmedia" => ArchInfo::sh5(false),
            s if s == "SHARC:BE:32:214xx" => ArchInfo::sharc(),
            s if s == "8051:BE:24:si4440" => ArchInfo::si4440(),
            s if s == "StarCore:LE:32:SC140" => ArchInfo::starcore(),
            s if s == "TILEGX:LE:64:default" => ArchInfo::tilegx(),
            s if s == "TILEPRO:LE:32:default" => ArchInfo::tilepro(),
            s if s == "TMS320c24x:LE:16:default" => ArchInfo::tms320c24x(false),
            s if s == "TMS320c24x:BE:16:default" => ArchInfo::tms320c24x(true),
            s if s == "TMS320C2x:BE:16:default" => ArchInfo::tms320c2x("TMS320C2x:BE:16:default"),
            s if s == "TMS320C2x:LE:16:default" => ArchInfo::tms320c2x("TMS320C2x:LE:16:default"),
            s if s == "TMS320C5x:BE:16:default" => ArchInfo::tms320c2x("TMS320C5x:BE:16:default"),
            s if s == "TMS320C5x:LE:16:default" => ArchInfo::tms320c2x("TMS320C5x:LE:16:default"),
            s if s == "TMS320C3x:LE:32:default" => ArchInfo::tms320c3x(),
            s if s == "TMS320C54x:BE:16:default" => ArchInfo::tms320c54x(),
            s if s == "tms34010:LE:32:default" => ArchInfo::tms34010("tms34010:LE:32:default"),
            s if s == "tms34020:LE:32:default" => ArchInfo::tms34010("tms34020:LE:32:default"),
            s if s == "oakdsp:LE:16:default" => ArchInfo::teaklite("oakdsp:LE:16:default"),
            s if s == "oakdsp:LE:16:modulo" => ArchInfo::teaklite("oakdsp:LE:16:modulo"),
            s if s == "teak:LE:16:default" => ArchInfo::teaklite("teak:LE:16:default"),
            s if s == "teak:LE:16:modulo" => ArchInfo::teaklite("teak:LE:16:modulo"),
            s if s == "V60:LE:32:default" => ArchInfo::v60(),
            s if s == "V8Ignition:LE:32:13.6" => ArchInfo::v8ignition(),
            s if s == "WE32100:BE:32:default" => ArchInfo::we32100(),
            s if s == "unsp:LE:16:default" => ArchInfo::unsp(),
            s if s == "nanoMIPS:BE:32:default" => ArchInfo::nanomips(true),
            s if s == "nanoMIPS:LE:32:default" => ArchInfo::nanomips(false),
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
    fn arm32_language_byte_order_selects_the_aapcs_return_pair() {
        for (id, endian, words) in [
            (
                "ARM:LE:32:v7",
                Endianness::Little,
                [0x5566_7788_u64, 0x1122_3344],
            ),
            ("ARM:BE:32:v7", Endianness::Big, [0x1122_3344, 0x5566_7788]),
            ("ARM:BE:32:v8", Endianness::Big, [0x1122_3344, 0x5566_7788]),
        ] {
            let arch = ArchInfo::from_language_id(id, None).unwrap();
            assert_eq!(arch.endian, endian, "{id}");
            assert_eq!(arch.pointer_size, 4);
            let [low, high] = arch.cc.wide_return_regs(arch.endian).unwrap();
            let read = |reg| match reg {
                "r0" => words[0],
                "r1" => words[1],
                _ => panic!("unexpected return register {reg}"),
            };
            assert_eq!(
                (read(high) << 32) | read(low),
                0x1122_3344_5566_7788,
                "{id}"
            );
        }
    }

    /// Each SuperH variant keeps its own language id; SH-2E and SH4AL-DSP
    /// were reported as `sh3`.
    #[test]
    fn superh_variants_keep_their_language_ids() {
        for (id, endian) in [
            ("sh2e:BE:32:default", Endianness::Big),
            ("sh3:LE:32:default", Endianness::Little),
            ("sh3e:BE:32:default", Endianness::Big),
            ("SH4ALDSP:LE:32:default", Endianness::Little),
            ("SH4ALDSP:BE:32:default", Endianness::Big),
        ] {
            let arch = ArchInfo::from_language_id(id, None).unwrap();
            assert_eq!(arch.name, id);
            assert_eq!(arch.endian, endian, "{id}");
        }
    }

    #[test]
    fn hexagon_abi_registers_follow_its_cspec() {
        let arch = ArchInfo::from_language_id("Hexagon:LE:32:default", None).expect("Hexagon");
        assert_eq!(arch.pointer_size, 4);
        assert_eq!(arch.endian, Endianness::Little);
        assert_eq!(arch.pc_reg, "PC");
        assert_eq!(arch.sp_reg, "SP");
        assert_eq!(arch.cc.arg_regs(), &["R0", "R1", "R2", "R3", "R4", "R5"]);
        assert_eq!(arch.cc.return_reg(), "R0");
        assert_eq!(arch.cc.return_addr_reg(), Some("LR"));
        assert_eq!(
            arch.cc.wide_return_regs(Endianness::Little),
            Some(["R0", "R1"])
        );
    }

    #[test]
    fn mips_conversion_overflow_follows_the_release() {
        for (lang_id, expected) in [
            ("MIPS:BE:32:default", TruncOverflow::SignedMaximum),
            ("MIPS:LE:32:micro", TruncOverflow::SignedMaximum),
            ("MIPS:LE:64:default", TruncOverflow::SignedMaximum),
            ("MIPS:BE:32:R6", TruncOverflow::SaturateSigned),
            ("MIPS:LE:64:R6", TruncOverflow::SaturateSigned),
            ("MIPS:BE:64:64-32R6addr", TruncOverflow::SaturateSigned),
        ] {
            let info = ArchInfo::from_language_id(lang_id, None).expect(lang_id);
            assert_eq!(info.trunc_overflow, expected, "{lang_id}");
        }
    }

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
            ("Hexagon:LE:32:default", Endianness::Little, 4),
        ] {
            let info = ArchInfo::from_language_id(lang_id, None)
                .unwrap_or_else(|e| panic!("ArchInfo::from_language_id({lang_id}): {e}"));
            assert_eq!(info.endian, expected_endian, "{lang_id}");
            assert_eq!(info.pointer_size, expected_ptr, "{lang_id}");
            assert!(!info.cc.arg_regs().is_empty(), "{lang_id} arg_regs");
        }
    }
}
