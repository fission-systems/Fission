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
    /// The NaN an invalid float operation produces.
    pub default_nan: DefaultNan,
    /// The result of `FLOAT_TRUNC` when the float has no integer of the
    /// output width.
    pub trunc_overflow: TruncOverflow,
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
            pc_reg: "r15",
            sp_reg: "r13",
            gp_regs: &[
                "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12",
                "R14",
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
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "A0", "A1", "A2", "A3", "V0", "V1", "T0", "T1", "T2", "T3", "T4", "T5", "T6", "T7",
                "T8", "T9", "S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "GP", "RA", "FP",
            ],
            cc: Box::new(MipsO32Cc),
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
            s if s.contains("AARCH64") || s.contains("AArch64") => ArchInfo::aarch64(),
            s if s.contains("ARM:LE:32") || s.contains("ARM:BE:32") => ArchInfo::arm32(),
            s if s.contains("MIPS:BE:32") => ArchInfo::mips32be(),
            s if s.contains("MIPS:LE:32") => ArchInfo::mips32le(),
            s if s.contains("PowerPC:BE:32") => ArchInfo::ppc32(),
            s if s.contains("PowerPC:BE:64") => ArchInfo::ppc64(),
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
