use super::{CallingConvention, Endianness, TypedAbi};

/// ARM64 / AArch64 AAPCS
/// Integer args: X0–X7; return address in LR (X30)
pub struct Aarch64Cc;
impl CallingConvention for Aarch64Cc {
    fn typed_abi(&self) -> Option<TypedAbi> {
        Some(TypedAbi::Aapcs64)
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
            "x14", "x15", "x16", "x17",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
    }
    fn return_reg(&self) -> &'static str {
        "x0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("x30")
    } // LR
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// ARM32 AAPCS
/// Integer args: R0–R3; return address in LR (R14)
pub struct Arm32Cc;
impl CallingConvention for Arm32Cc {
    fn fp_return_regs(&self) -> Option<&'static [&'static str]> {
        Some(&["d0", "d1", "d2", "d3"])
    }
    fn wide_return_regs(&self, endian: Endianness) -> Option<[&'static str; 2]> {
        // AAPCS: a 64-bit integer returns in r0:r1 as if loaded by LDM, so the
        // low word is r0 on little-endian and r1 on big-endian.
        Some(match endian {
            Endianness::Little => ["r0", "r1"],
            Endianness::Big => ["r1", "r0"],
        })
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r12"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lr")
    } // LR (ARM.sinc names r14 `lr`)
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// MIPS o32 ABI
/// Integer args: $a0–$a3; return address in $ra
pub struct MipsO32Cc;
impl CallingConvention for MipsO32Cc {
    fn wide_return_regs(&self, endian: Endianness) -> Option<[&'static str; 2]> {
        // o32: a 64-bit integer returns in v0:v1; the first register holds the
        // most significant word on big-endian targets.
        Some(match endian {
            Endianness::Little => ["v0", "v1"],
            Endianness::Big => ["v1", "v0"],
        })
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
            "t7", "t8", "t9",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3"]
    }
    fn return_reg(&self) -> &'static str {
        "v0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        0x10 + n as u64 * 4
    }
}

/// PowerPC ELF ABI
/// Integer args: R3–R10; return address in LR
///
/// Shared by 32-bit and 64-bit PowerPC. The register pair below is the 32-bit
/// ABI's; a 64-bit target returns every integer in one register and a caller
/// must not consult the pair there (`EmulatorHarness::wide_return_registers`
/// checks the pointer size).
pub struct PpcElfCc;
impl CallingConvention for PpcElfCc {
    fn wide_return_regs(&self, endian: Endianness) -> Option<[&'static str; 2]> {
        // 32-bit PowerPC SysV: r3 holds the high word, r4 the low word. A
        // little-endian 32-bit PowerPC ABI is not one this table knows.
        match endian {
            Endianness::Big => Some(["r4", "r3"]),
            Endianness::Little => None,
        }
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "CTR",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"]
    }
    fn return_reg(&self) -> &'static str {
        "r3"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lr")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        0x08 + n as u64 * 4
    }
}

/// PowerPC 64-bit ELF ABI (both endiannesses): integer args r3-r10, return
/// in r3 (one register, no pair), link in LR. The caller reserves the ABI
/// parameter-save/frame-header area above the entry stack pointer: 0x60 bytes
/// on ELFv2 (little-endian) and 0x70 on ELFv1 (big-endian).
pub struct Ppc64ElfCc {
    big_endian: bool,
}

impl Ppc64ElfCc {
    pub fn big_endian() -> Self {
        Self { big_endian: true }
    }

    pub fn little_endian() -> Self {
        Self { big_endian: false }
    }
}

impl CallingConvention for Ppc64ElfCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "CTR",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"]
    }
    fn return_reg(&self) -> &'static str {
        "r3"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lr")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        let base = if self.big_endian { 0x70 } else { 0x60 };
        base + n as u64 * 8
    }
}

/// IBM z/Architecture (s390x) ELF ABI
/// Integer args: r2–r6; return address in r14
pub struct S390xCc;
impl CallingConvention for S390xCc {
    /// r6 carries the fifth argument but is call-saved: the ELF ABI
    /// supplement preserves r6–r13 and r15 across a call.
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r14"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r2", "r3", "r4", "r5", "r6"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r14")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        160 + n as u64 * 8
    }
}

/// DEC Alpha Unix/OSF1/Linux ABI
/// Integer args: a0–a5; return address in ra
pub struct AlphaUnixCc;
impl CallingConvention for AlphaUnixCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "v0", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "a0", "a1", "a2", "a3", "a4",
            "a5", "t8", "t9", "t10", "t11", "ra", "t12", "at",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "a4", "a5"]
    }
    fn return_reg(&self) -> &'static str {
        "v0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// RISC-V 64-bit LP64 ABI (`riscv64.cspec`)
/// Integer args: a0–a7; return values in a0/a1; link register in ra.
/// Integer convention only (soft-float, the `riscv64.cspec` subset): the
/// LP64D floating-point arguments and returns in fa0–fa7 are not modeled,
/// and the ft*/fa* registers are not listed as killed by a call.
pub struct Riscv64Cc;
impl CallingConvention for Riscv64Cc {
    fn fp_return_regs(&self) -> Option<&'static [&'static str]> {
        Some(&["fa0", "fa1"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "ra", "t0", "t1", "t2", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t3", "t4",
            "t5", "t6",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    }
    fn return_reg(&self) -> &'static str {
        "a0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// RISC-V 32-bit ILP32 ABI (`riscv32.cspec`)
/// Integer args: a0–a7; return values in a0/a1; link register in ra.
/// Integer convention only (soft-float, the `riscv32.cspec` subset): the
/// ILP32D/ILP32F floating-point arguments and returns in fa0–fa7 are not
/// modeled, and the ft*/fa* registers are not listed as killed by a call.
pub struct Riscv32Cc;
impl CallingConvention for Riscv32Cc {
    fn fp_return_regs(&self) -> Option<&'static [&'static str]> {
        Some(&["fa0", "fa1"])
    }
    fn wide_return_regs(&self, endian: Endianness) -> Option<[&'static str; 2]> {
        match endian {
            Endianness::Little => Some(["a0", "a1"]),
            Endianness::Big => Some(["a1", "a0"]),
        }
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "ra", "t0", "t1", "t2", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t3", "t4",
            "t5", "t6",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    }
    fn return_reg(&self) -> &'static str {
        "a0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// MIPS64 N64 ABI (`mips64le.cspec` / `mips64be.cspec`)
/// Integer args: a0–a3, t0–t3 (GPR 4..11); return values in v0/v1; link in ra.
pub struct Mips64Cc;
impl CallingConvention for Mips64Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
            "t7", "t8", "t9", "ra",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3"]
    }
    fn return_reg(&self) -> &'static str {
        "v0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// LoongArch 64-bit LP64 ABI (`lp64d.cspec`)
/// Integer args: a0–a7; return value in a0; link register in ra.
pub struct LoongArch64Cc;
impl CallingConvention for LoongArch64Cc {
    fn fp_return_regs(&self) -> Option<&'static [&'static str]> {
        Some(&["fa0", "fa1"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "ra", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "a0", "a1", "a2", "a3",
            "a4", "a5", "a6", "a7",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    }
    fn return_reg(&self) -> &'static str {
        "a0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// LoongArch 32-bit ILP32 ABI (`a0`–`a7`, return in `a0`, return address in `ra`)
pub struct LoongArch32Cc;
impl CallingConvention for LoongArch32Cc {
    fn fp_return_regs(&self) -> Option<&'static [&'static str]> {
        Some(&["fa0", "fa1"])
    }
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        // LoongArch procedure call standard (la-abi-specs `lapcs.adoc`, which
        // covers LA32): a value returns as the first named argument of its
        // type would be passed, and a scalar of up to 2×GRLEN bits is passed
        // in adjacent GARs with the low-order GRLEN bits in the lower-numbered
        // one. So a 64-bit integer on LA32 returns low word in a0, high in a1.
        Some(["a0", "a1"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "ra", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "a0", "a1", "a2", "a3",
            "a4", "a5", "a6", "a7",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    }
    fn return_reg(&self) -> &'static str {
        "a0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Qualcomm Hexagon 32-bit ABI (`R0`–`R5` arguments, `R1R0` pair return,
/// link in `LR`/`R31`).
pub struct HexagonCc;
impl CallingConvention for HexagonCc {
    fn wide_return_regs(&self, endian: Endianness) -> Option<[&'static str; 2]> {
        Some(match endian {
            Endianness::Little => ["R0", "R1"],
            Endianness::Big => ["R1", "R0"],
        })
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12", "R13",
            "R14", "R15", "R28",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3", "R4", "R5"]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("LR")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// SPARC 64-bit V9 ABI (`o0`–`o5`, return in `o0`, link in `o7`)
pub struct Sparc64Cc;
impl CallingConvention for Sparc64Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "G1", "G2", "G3", "G4", "G5", "O0", "O1", "O2", "O3", "O4", "O5", "O7",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["O0", "O1", "O2", "O3", "O4", "O5"]
    }
    fn return_reg(&self) -> &'static str {
        "O0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("O7")
    }
    /// SPARC V9 (SCD 2.4.1 / Linux): above the biased `%sp` sit the 16-word
    /// register-window save area (128 B) and six 8-byte home slots for the
    /// register arguments (48 B), so the 7th argument is at
    /// `%sp + 0x7ff + 0xb0` (clang emits `ldx [%sp+0x8af]`).
    fn stack_arg_offset(&self, n: usize) -> u64 {
        self.stack_bias() + 0xb0 + (n as u64) * 8
    }
    fn stack_bias(&self) -> u64 {
        0x7ff
    }
    fn return_addr_offset(&self) -> u64 {
        8
    }
    fn register_window_save_bytes(&self) -> u64 {
        16 * 8
    }
}

/// m68k System V ABI: every argument on the stack above the return address.
pub struct M68kCc;
impl CallingConvention for M68kCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["D0", "D1", "A0", "A1"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "D0"
    }
    fn return_reg_mirrors(&self) -> &'static [&'static str] {
        &["A0"]
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + (n as u64) * 4
    }
    fn wide_return_regs(&self, endian: Endianness) -> Option<[&'static str; 2]> {
        (endian == Endianness::Big).then_some(["D1", "D0"])
    }
}

/// SPARC 32-bit V8/V9 ABI (`o0`–`o5`, return in `o0`, link in `o7`)
pub struct Sparc32Cc;
impl CallingConvention for Sparc32Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "G1", "G2", "G3", "G4", "G5", "O0", "O1", "O2", "O3", "O4", "O5", "O7",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["O0", "O1", "O2", "O3", "O4", "O5"]
    }
    fn return_reg(&self) -> &'static str {
        "O0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("O7")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        0x5c + (n as u64) * 4
    }
    fn return_addr_offset(&self) -> u64 {
        8
    }
}

/// DEC Alpha Windows NT ABI (`alphant.cspec`)
pub struct AlphaNtCc;
impl CallingConvention for AlphaNtCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "v0", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "t10", "t11", "t12",
            "a0", "a1", "a2", "a3", "a4", "a5", "at", "ra",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "a4", "a5"]
    }
    fn return_reg(&self) -> &'static str {
        "v0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// DEC Alpha OpenVMS ABI (`alphavms.cspec`)
pub struct AlphaVmsCc;
impl CallingConvention for AlphaVmsCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "R0", "R1", "R16", "R17", "R18", "R19", "R20", "R21", "R22", "R23", "R24", "AI", "RA",
            "PV", "R28",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R16", "R17", "R18", "R19", "R20", "R21"]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("RA")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// LatticeMico32 ELF ABI (`lm32.cspec`)
pub struct Lm32Cc;
impl CallingConvention for Lm32Cc {
    fn wide_return_regs(&self, endian: Endianness) -> Option<[&'static str; 2]> {
        // lm32.cspec: 64-bit result joins piece1=r1, piece2=r2; the high piece
        // is first on little-endian, so the low word is r2 there and r1 on BE.
        Some(match endian {
            Endianness::Little => ["r2", "r1"],
            Endianness::Big => ["r1", "r2"],
        })
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "ra",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"]
    }
    fn return_reg(&self) -> &'static str {
        "r1"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// PA-RISC 32-bit runtime convention (`pa-risc32.cspec`): the stack grows up,
/// arguments go in `r26` down to `r23`, the fifth word is at `sp - 52`.
pub struct PaRiscCc;
impl CallingConvention for PaRiscCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r1", "rp", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r28", "r29", "r31",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r26", "r25", "r24", "r23"]
    }
    fn return_reg(&self) -> &'static str {
        "r28"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("rp")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        (-52i64 - 4 * n as i64) as u64
    }
    fn stack_grows_up(&self) -> bool {
        true
    }
    fn global_pointer(&self) -> Option<(&'static str, &'static str)> {
        Some(("dp", "$global$"))
    }
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        Some(["r29", "r28"])
    }
}
