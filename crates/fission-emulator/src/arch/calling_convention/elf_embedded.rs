use super::CallingConvention;

/// Xilinx MicroBlaze 32-bit ABI
/// Integer args: r5–r10; return in r3; link register r15
pub struct MicroBlazeCc;
impl CallingConvention for MicroBlazeCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r15",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r5", "r6", "r7", "r8", "r9", "r10"]
    }
    fn return_reg(&self) -> &'static str {
        "r3"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r15")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        28 + n as u64 * 4
    }
    fn return_addr_offset(&self) -> u64 {
        8
    }
}

/// Altera/Intel Nios II 32-bit ABI
/// Integer args: r4–r7; return in r2; link register ra
pub struct Nios2Cc;
impl CallingConvention for Nios2Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
            "r15", "ra",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r4", "r5", "r6", "r7"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Renesas/Hitachi SuperH 32-bit ABI (SH-2E / SH-3 / SH-3E / SH4AL-DSP)
/// Integer args: R4–R7; return in R0; link register PR
pub struct SuperH32Cc;
impl CallingConvention for SuperH32Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R4", "R5", "R6", "R7"]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("PR")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// SuperH-4 integer ABI: arguments in r4-r7 then the stack, result in r0,
/// r8-r15 preserved, return address in PR.
pub struct SuperH4Cc;
impl CallingConvention for SuperH4Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r4", "r5", "r6", "r7"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("PR")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Renesas RX 32-bit ABI
/// Integer args: R1–R4; return in R1; return address pushed to stack on call
pub struct RxCc;
impl CallingConvention for RxCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R1", "R2", "R3", "R4", "R5", "R14", "R15"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R1", "R2", "R3", "R4"]
    }
    fn return_reg(&self) -> &'static str {
        "R1"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        0x04 + n as u64 * 4
    }
}

/// Knuth MMIX 64-bit ABI
pub struct MmixCc;
impl CallingConvention for MmixCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["retval"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "retval"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("rJ")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// DEC VAX 32-bit CALLS ABI (`vax.cspec`)
pub struct VaxCc;
impl CallingConvention for VaxCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// Lanai v11 32-bit ABI (`lanai.cspec`)
pub struct LanaiCc;
impl CallingConvention for LanaiCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r3", "r6", "r7", "rv", "r9", "rr1", "rr2", "r12", "r13", "r14", "rca", "r16", "r17",
            "r18", "r19",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r6", "r7", "r18", "r19"]
    }
    fn return_reg(&self) -> &'static str {
        "rv"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        // `rca` holds the address only for the caller's own `st`: the
        // callee returns through `ld -4[%fp], %pc`, so it is on the stack
        // at entry.
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// XMOS xCORE 32-bit ABI (`xcore.cspec`)
pub struct XcoreCc;
impl CallingConvention for XcoreCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r11", "lr"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lr")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// Solana sBPF 64-bit ABI (`sbpf.cspec`)
pub struct SbpfCc;
impl CallingConvention for SbpfCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "RA"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r1", "r2", "r3", "r4", "r5"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("RA")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// WebAssembly 32-bit lowered ABI (`Wasm.cspec`)
pub struct WasmCc;
impl CallingConvention for WasmCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "ri0", "rl0", "rf0", "rd0", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    }
    fn return_reg(&self) -> &'static str {
        "ri0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 16
    }
}

/// EFI Byte Code (EBC, UEFI Spec Ch. 22)
/// Args on stack starting at R0+8 (64-bit) or SP32+8 (32-bit); result in R7.
pub struct EbcCc {
    pub arg_stride: u64,
}
impl CallingConvention for EbcCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R4", "R5", "R6", "R7"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "R7"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * self.arg_stride
    }
}

/// AMDGPU (GCN / RDNA / CDNA) callable-function ABI (LLVM AMDGPU backend,
/// "Non-Kernel Function Calling Convention"): arguments in VGPRs, the return
/// address in `s30_31`, and `EXEC` naming the active lanes on entry.
pub struct AmdgpuCc;
impl CallingConvention for AmdgpuCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "s0_1", "s2_3", "s4_5", "s6_7", "s8_9", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
            "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15", "v16", "v17", "v18", "v19",
            "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[
            "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13",
            "v14", "v15", "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25",
            "v26", "v27", "v28", "v29", "v30", "v31",
        ]
    }
    fn return_reg(&self) -> &'static str {
        "v0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("s30_31")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
    // The specs model one lane.
    fn entry_registers(&self) -> &[(&'static str, u64)] {
        &[("exec", 1)]
    }
}

/// eBPF 64-bit ABI (`eBPF.cspec`): arguments in R1-R5, the result in R0.
/// `EXIT` is `return [*:8 R10]`, so the return address is on the stack at R10.
pub struct EbpfCc;
impl CallingConvention for EbpfCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3", "R4", "R5"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R1", "R2", "R3", "R4", "R5"]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 8
    }
}

/// Synopsys ARC (ARCompact / ARCv2 ELF ABI)
/// Integer args in r0-r7, return value in r0, return address in blink.
pub struct ArcCc;
impl CallingConvention for ArcCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
            "blink",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("blink")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// C-SKY ABIv2 (CK801-CK860)
/// Integer args in r0-r3, return value in r0, return address in r15.
pub struct CskyV2Cc;
impl CallingConvention for CskyV2Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r12", "r13", "r15"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r15")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// C-SKY ABIv1 (CK510 / CK610)
/// Integer args in r2-r7, return value in r2, return address in r15.
pub struct CskyV1Cc;
impl CallingConvention for CskyV1Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r1", "r2", "r3", "r4", "r5", "r6", "r7", "r15"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r2", "r3", "r4", "r5", "r6", "r7"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r15")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Analog Devices Blackfin ABI
/// Args in R0-R2, result in R0, return address in RETS.
pub struct BlackfinCc;
impl CallingConvention for BlackfinCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3", "P0", "P1", "P2", "RETS"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R0", "R1", "R2"]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("RETS")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        12 + n as u64 * 4
    }
}

/// Renesas RL78 GCC ABI
/// Stack-passed arguments starting at SP+4; return value in RB1_AX (r8-r9).
pub struct Rl78Cc;
impl CallingConvention for Rl78Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "X", "BC", "DE", "HL", "RB1_X", "RB1_AX", "RB1_BCAX"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "RB1_AX"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 2
    }
}

/// TI PRU EABI
/// Args in r14-r19, return value in r14, return address in ra.w2.
pub struct PruCc;
impl CallingConvention for PruCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r14", "r15", "r16", "r17", "r18", "r19", "ra.w2",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r14", "r15", "r16", "r17", "r18", "r19"]
    }
    fn return_reg(&self) -> &'static str {
        "r14"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra.w2")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Renesas M32R ABI
/// Args in r0-r3, return value in r0, link register in lr.
pub struct M32rCc;
impl CallingConvention for M32rCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "lr"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lr")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Cell Broadband Engine SPU ABI
/// Scalar word0 args in r3_w0..r8_w0, return value in r3_w0, link in lr_w0.
pub struct SpuCc;
impl CallingConvention for SpuCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r3_w0", "r4_w0", "r5_w0", "r6_w0", "r7_w0", "r8_w0", "lr_w0",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r3_w0", "r4_w0", "r5_w0", "r6_w0", "r7_w0", "r8_w0"]
    }
    fn return_reg(&self) -> &'static str {
        "r3_w0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lr_w0")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        32 + n as u64 * 16
    }
}
