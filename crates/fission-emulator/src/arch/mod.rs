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

    // ── Imported Verified ELF Architectures ─────────────────────────────────

    /// IBM z/Architecture (s390x) 64-bit big-endian ELF
    pub fn s390x() -> Self {
        Self {
            name: "s390x:BE:64:default",
            pointer_size: 8,
            endian: Endianness::Big,
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "pc",
            sp_reg: "sp",
            gp_regs: &[
                "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
                "r15", "ra", "fp", "sp",
            ],
            cc: Box::new(Nios2Cc),
        }
    }

    /// Renesas/Hitachi SuperH 32-bit ELF (SH-2E / SH-3 / SH-3E / SH4AL-DSP)
    pub fn superh32(big_endian: bool) -> Self {
        Self {
            name: if big_endian {
                "sh3:BE:32:default"
            } else {
                "sh3:LE:32:default"
            },
            pointer_size: 4,
            endian: if big_endian {
                Endianness::Big
            } else {
                Endianness::Little
            },
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "pc",
            sp_reg: "rO",
            gp_regs: &["retval", "rJ", "rO", "rG", "rL"],
            cc: Box::new(MmixCc),
        }
    }

    /// MIPS Allegrex (PSP) / EmotionEngine R5900 (PS2) 32-bit little-endian ELF
    pub fn allegrex() -> Self {
        Self {
            name: "Allegrex:LE:32:default",
            pointer_size: 4,
            endian: Endianness::Little,
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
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
            nan_policy: NanPolicy::FirstOperand,
            pc_reg: "pc",
            sp_reg: "sp_w0",
            gp_regs: &[
                "lr_w0", "sp_w0", "r2_w0", "r3_w0", "r4_w0", "r5_w0", "r6_w0", "r7_w0", "r8_w0",
                "r9_w0", "r10_w0",
            ],
            cc: Box::new(SpuCc),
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
            s if s.starts_with("sh2e:BE:32")
                || s.starts_with("sh3:BE:32")
                || s.starts_with("sh3e:BE:32")
                || s.starts_with("SH4ALDSP:BE:32") =>
            {
                ArchInfo::superh32(true)
            }
            s if s.starts_with("sh3:LE:32")
                || s.starts_with("sh3e:LE:32")
                || s.starts_with("SH4ALDSP:LE:32") =>
            {
                ArchInfo::superh32(false)
            }
            s if s.starts_with("RX:LE:32") => ArchInfo::rx32(),
            s if s.starts_with("MMIX:BE:64") => ArchInfo::mmix(),
            s if s.starts_with("Allegrex:LE:32") || s.starts_with("r5900:LE:32") => {
                ArchInfo::allegrex()
            }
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
