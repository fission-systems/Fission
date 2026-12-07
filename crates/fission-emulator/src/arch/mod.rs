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
    /// Not modelled: pre-NaN2008 MIPS (MIPS32 before Release 6 by default)
    /// returns `0x7FBFFFFF`, the quiet bit inverted. The MIPS entries below
    /// take this variant, so a legacy-NaN MIPS guest gets the wrong default
    /// NaN until a variant for it exists.
    Positive,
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
/// only for a manual-backed reason: x86 and AArch64 below.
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
    /// MIPS, PowerPC and every evaluator built without an architecture.
    #[default]
    SaturateI64Mask,
    /// The "integer indefinite": the signed minimum of the output width
    /// (`0x80000000` for four bytes, `0x8000000000000000` for eight), for a
    /// NaN, an infinity and an out-of-range value alike. x86 `CVTT*2SI` and
    /// x87 `FIST*` (Intel SDM Vol. 2A, Vol. 1 §8.2.2).
    Indefinite,
    /// The low bits of the exact truncated integer, modulo 2^width; a NaN and
    /// an infinity are 0. AArch64 `FJCVTZS` (JavaScript `ToInt32`, Arm ARM
    /// `FPToFixedJS`), the one A64 conversion the SLEIGH spec leaves to a raw
    /// `FLOAT_TRUNC`.
    Modulo,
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
            // Float facts: the ARM32 rules: byte order does not change them.
            nan_policy: NanPolicy::SignalingFirst,
            default_nan: DefaultNan::Positive,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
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
            default_nan: DefaultNan::Positive,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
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
            default_nan: DefaultNan::Positive,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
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
            // Float facts: the MIPS32 rules: the FPU is the same at either width or byte order.
            nan_policy: NanPolicy::FirstOperand,
            default_nan: DefaultNan::Positive,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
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
            // Float facts: the MIPS32 rules: the FPU is the same at either width or byte order.
            nan_policy: NanPolicy::FirstOperand,
            default_nan: DefaultNan::Positive,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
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
            cc: Box::new(PpcElfCc),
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
            pointer_size: 8,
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

    // ── RISC-V & LoongArch ───────────────────────────────────────────────────

    /// RISC-V 64-bit (LP64 ABI)
    pub fn riscv64() -> Self {
        Self {
            name: "RISCV:LE:64:default",
            pointer_size: 8,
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
            // No float rule checked against this ISA's manual yet: fail closed.
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            // The evaluator's pre-rule default; none checked for this ISA.
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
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

    // ── Imported Verified ELF Architectures ─────────────────────────────────

    /// IBM z/Architecture (s390x) 64-bit big-endian ELF
    pub fn s390x() -> Self {
        Self {
            name: "s390x:BE:64:default",
            pointer_size: 8,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            // Neither NaN rule checked against this ISA's manual yet: fail closed.
            default_nan: DefaultNan::Unverified,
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
                "s5", "FP", "a0", "a1", "a2", "a3", "a4", "a5", "ra", "GP", "SP",
            ],
            cc: Box::new(AlphaUnixCc),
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

    /// Renesas RX 32-bit little-endian ELF
    pub fn rx32() -> Self {
        Self {
            name: "RX:LE:32:RXv3",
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
            s if s.starts_with("MicroBlaze:BE:32") => ArchInfo::microblaze32(true),
            s if s.starts_with("MicroBlaze:LE:32") => ArchInfo::microblaze32(false),
            s if s.starts_with("nios2:BE:32") => ArchInfo::nios2(true),
            s if s.starts_with("nios2:LE:32") => ArchInfo::nios2(false),
            s if s.starts_with("sh2e:BE:32") => ArchInfo::superh32("sh2e:BE:32:default"),
            s if s.starts_with("sh3:BE:32") => ArchInfo::superh32("sh3:BE:32:default"),
            s if s.starts_with("sh3:LE:32") => ArchInfo::superh32("sh3:LE:32:default"),
            s if s.starts_with("sh3e:BE:32") => ArchInfo::superh32("sh3e:BE:32:default"),
            s if s.starts_with("sh3e:LE:32") => ArchInfo::superh32("sh3e:LE:32:default"),
            s if s.starts_with("SH4ALDSP:BE:32") => ArchInfo::superh32("SH4ALDSP:BE:32:default"),
            s if s.starts_with("SH4ALDSP:LE:32") => ArchInfo::superh32("SH4ALDSP:LE:32:default"),
            s if s.starts_with("RX:LE:32") => ArchInfo::rx32(),
            s if s.starts_with("MMIX:BE:64") => ArchInfo::mmix(),
            s if s.starts_with("Allegrex:LE:32") => ArchInfo::allegrex(),
            s if s.starts_with("r5900:LE:32") => ArchInfo::r5900(),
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
