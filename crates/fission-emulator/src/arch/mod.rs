pub mod aarch64;
pub(crate) mod byte_moves;
pub mod calling_convention;
pub mod cortex_m;
mod elf_targets;
mod factory;
pub(crate) mod kvx;
mod mcu_8bit;
mod mcu_embedded;
mod mcu_legacy;
mod primary_isas;
pub(crate) mod riscv;
mod selected_conventions;
mod systems_and_vm;
#[cfg(test)]
mod tests;
pub mod typed_abi;
pub mod vector;
pub use calling_convention::*;
pub use mcu_8bit::{McuReset, ResetEntry};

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
    /// MIPS with `FCSR.NAN2008 = 0`: every NaN operand, quiet or signaling,
    /// gives the legacy default NaN, so no operand is ever quieted by setting
    /// a bit that means "signaling" in that encoding. This is what QEMU does
    /// in this mode; the MIPS manual lets a quiet NaN operand propagate, and
    /// no hardware was checked.
    LegacyMips = 3,
    /// MIPS with `FCSR.NAN2008 = 1` and LoongArch: [`Self::SignalingFirst`]
    /// for two operands. A fused `a * b + c` looks at `c`, `a`, `b` in turn
    /// (signaling first), and infinity times zero with a quiet `c` keeps `c`.
    SignalingFirstAddendLeads = 4,
    /// SPARC V9 appendix B.2, table 27: a signaling `rs2`, then a signaling
    /// `rs1`, then a quiet `rs2`, then a quiet `rs1`.
    SignalingSecondOperand = 5,
    /// RISC-V unprivileged ISA, "F", NaN Generation and Propagation: every
    /// computational result that is a NaN is the canonical NaN, so no operand
    /// payload propagates. Sign injection and moves are not computations.
    Canonical = 6,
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
    Positive,
    /// Legacy MIPS quiet NaN has its quiet bit clear and all lower payload
    /// bits set (binary32 0x7fbfffff; binary64 0x7ff7ffffffffffff).
    LegacyMips,
    /// SH-4: the same quiet NaN patterns as [`Self::LegacyMips`]
    /// (H'7FBFFFFF, H'7FF7FFFF FFFFFFFF), and every NaN an arithmetic
    /// operation or a format conversion produces is that one, whatever
    /// payload an operand had (SH-4 Software Manual, 6.2.2 Non-Numbers).
    /// Copies, `FNEG` and `FABS` keep their bits.
    Sh4,
    /// Sign bit clear and every fraction bit set (binary32 0x7fffffff;
    /// extended 7fff ffffffff ffffffff): the NaN the m68k FPU creates
    /// (M68000 Family PRM, "Not-a-Numbers") and SPARC's (V9 appendix B.2.2).
    AllOnes,
    /// PA-RISC quiet NaN (PA-RISC 1.1, "IEEE floating-point formats"): the
    /// most significant fraction bit is clear and the next one set (binary32
    /// 0x7fa00000; binary64 0x7ff4000000000000), as `qemu-hppa` produces.
    PaRisc,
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
    /// Saturate at the destination signed width; a NaN gives the signed
    /// minimum. SH-4 `FTRC` with the invalid exception disabled (SH-4
    /// Software Manual, FTRC: `ftrc_invalid`).
    SaturateNanMinimum,
    /// The signed maximum for a positive operand and the signed minimum for a
    /// negative one, a NaN included: SPARC V9 appendix B.5. QEMU gives the
    /// maximum for every NaN.
    SaturateBySign,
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
            3 => Self::LegacyMips,
            4 => Self::SignalingFirstAddendLeads,
            5 => Self::SignalingSecondOperand,
            6 => Self::Canonical,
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
