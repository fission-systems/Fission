use super::CallingConvention;

/// ADSP218x selected entry convention.
pub struct Adsp218xCc;
impl CallingConvention for Adsp218xCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["AZ", "AN", "AV", "AC", "AS", "AQ", "MV", "SS", "AVN"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["AR", "AX0", "AX1", "AY0", "AY1", "MX0", "MY0", "SI"]
    }
    fn return_reg(&self) -> &'static str {
        "AR"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// C7x selected entry convention.
pub struct C7xCc;
impl CallingConvention for C7xCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "A0", "A1", "A2", "A3", "A4", "A5", "A6", "A7", "AL0", "AL1", "AL2",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A4", "A5", "A6", "A7", "A8", "A9", "A10", "A11", "A12"]
    }
    fn return_reg(&self) -> &'static str {
        "A4"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 8
    }
}

/// CIL selected entry convention.
pub struct CilCc;
impl CallingConvention for CilCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["rv"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[
            "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13",
            "a14", "a15",
        ]
    }
    fn return_reg(&self) -> &'static str {
        "rv"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 8
    }
}

/// DSP56000 selected entry convention.
pub struct Dsp56000Cc;
impl CallingConvention for Dsp56000Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["C", "V", "Z", "N", "U", "E"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[
            "A", "B", "X0", "X1", "Y0", "Y1", "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7",
        ]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// DSP56156 selected entry convention.
pub struct Dsp56156Cc;
impl CallingConvention for Dsp56156Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["C", "V", "Z", "N", "U", "E"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "B", "X0", "X1", "Y0", "Y1", "R0", "R1", "R2", "R3"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// DSP56300 selected entry convention.
pub struct Dsp56300Cc;
impl CallingConvention for Dsp56300Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["a", "b", "x0", "x1", "y0", "y1", "la", "lc"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[
            "a", "b", "x0", "x1", "y0", "y1", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "n0",
            "n1", "n2", "n3", "n4", "n5", "n6", "n7",
        ]
    }
    fn return_reg(&self) -> &'static str {
        "a"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64 * 3
    }
}

/// ESRL selected entry convention.
pub struct EsrlCc;
impl CallingConvention for EsrlCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "S"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64 * 3
    }
}

/// FRV selected entry convention.
pub struct FrvCc;
impl CallingConvention for FrvCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "gr3", "gr4", "gr5", "gr6", "gr7", "gr8", "gr9", "gr10", "gr11", "gr12", "gr13",
            "gr14", "gr15", "lr", "icc0", "icc1", "icc2", "icc3",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["gr8", "gr9", "gr10", "gr11", "gr12", "gr13"]
    }
    fn return_reg(&self) -> &'static str {
        "gr8"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// JavaCard selected entry convention.
pub struct JavacardCc;
impl CallingConvention for JavacardCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["L0", "L1", "L2", "L3", "L4", "L5", "L6", "L7"]
    }
    fn return_reg(&self) -> &'static str {
        "RV"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// JieLi selected entry convention.
pub struct JieliCc;
impl CallingConvention for JieliCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// KVX selected entry convention.
pub struct KvxCc;
impl CallingConvention for KvxCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r15", "r16",
            "r17", "ra",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11",
        ]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 8
    }
}

/// MC68HC16 selected entry convention.
pub struct Mc68hc16Cc;
impl CallingConvention for Mc68hc16Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "B", "D", "E", "IY", "IZ", "CCR"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["D"]
    }
    fn return_reg(&self) -> &'static str {
        "D"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64 * 3
    }
}

/// META selected entry convention.
pub struct MetaCc;
impl CallingConvention for MetaCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["D1RtP"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["D1Ar1", "D0Ar2", "D1Ar3", "D0Ar4", "D1Ar5", "D0Ar6"]
    }
    fn return_reg(&self) -> &'static str {
        "D0Re0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// MULTOS selected entry convention.
pub struct MultosCc;
impl CallingConvention for MultosCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "DT"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// ND100 selected entry convention.
pub struct Nd100Cc;
impl CallingConvention for Nd100Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "D", "T", "X", "L", "C", "Q", "M", "K"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "T", "D", "X"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// NFP selected entry convention.
pub struct NfpCc;
impl CallingConvention for NfpCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "SP"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// NS32000 selected entry convention.
pub struct Ns32000Cc;
impl CallingConvention for Ns32000Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "F0", "F1", "F2", "F3"]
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

/// PIC16F153xx selected entry convention.
pub struct Pic16f153xxCc;
impl CallingConvention for Pic16f153xxCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["W"]
    }
    fn return_reg(&self) -> &'static str {
        "W"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// PXF selected entry convention.
pub struct PxfCc;
impl CallingConvention for PxfCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "sp_none"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// R32C selected entry convention.
pub struct R32cCc;
impl CallingConvention for R32cCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R2R0"]
    }
    fn return_reg(&self) -> &'static str {
        "R2R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// RadeonF32 selected entry convention.
pub struct RadeonF32Cc;
impl CallingConvention for RadeonF32Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r2", "r3", "r4", "r5", "r6", "r8", "r9", "r10"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 8
    }
}

/// S1C selected entry convention.
pub struct S1cCc;
impl CallingConvention for S1cCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "C", "V", "Z", "N"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64 * 3
    }
}

/// Epson S1C33 selected entry convention (`s1c33.cspec`).
pub struct S1c33Cc;
impl CallingConvention for S1c33Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "alr", "ahr", "C", "V", "Z", "N",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r6", "r7", "r8", "r9"]
    }
    fn return_reg(&self) -> &'static str {
        "r4"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// SH5 selected entry convention.
pub struct Sh5Cc;
impl CallingConvention for Sh5Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r18", "tr0", "tr1", "tr2",
            "tr3", "tr4",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 8
    }
}

/// SHARC selected entry convention.
pub struct SharcCc;
impl CallingConvention for SharcCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "R0", "R1", "R2", "R4", "R8", "R12", "I4", "I12", "I13", "M4", "M12", "MRF", "MRB",
            "MR2F", "MR2B", "PX", "ASTATX", "ASTATY", "STKYX", "SF",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R4", "R8", "R12"]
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

/// Si4440 selected entry convention.
pub struct Si4440Cc;
impl CallingConvention for Si4440Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[
            "ACC", "DPTR", "B", "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7",
        ]
    }
    fn return_reg(&self) -> &'static str {
        "ACC"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn models_call_frame(&self) -> bool {
        false
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// StarCore selected entry convention.
pub struct StarCoreCc;
impl CallingConvention for StarCoreCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["D0", "D1", "R0", "R1"]
    }
    fn return_reg(&self) -> &'static str {
        "D0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// TILEGX selected entry convention.
pub struct TilegxCc;
impl CallingConvention for TilegxCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
            "r26", "r27", "r28", "r29", "lr",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 8
    }
}

/// TILEPRO selected entry convention.
pub struct TileproCc;
impl CallingConvention for TileproCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
            "r26", "r27", "r28", "r29", "lr",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// TMS320C24x selected entry convention.
pub struct Tms320c24xCc;
impl CallingConvention for Tms320c24xCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "ACC"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// TMS320C2x selected entry convention.
pub struct Tms320c2xCc;
impl CallingConvention for Tms320c2xCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "ACC"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// TMS320C3x selected entry convention.
pub struct Tms320c3xCc;
impl CallingConvention for Tms320c3xCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "R0", "R1", "R2", "R3", "AR0", "AR1", "AR2", "IR0", "IR1", "BK", "RS", "RE", "RC",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["AR2", "R2", "R3", "RC", "RS", "RE"]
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

/// TMS320C54x selected entry convention.
pub struct Tms320c54xCc;
impl CallingConvention for Tms320c54xCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// TMS34010 selected entry convention.
pub struct Tms34010Cc;
impl CallingConvention for Tms34010Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A8"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "A8"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// TeakLite selected entry convention.
pub struct TeakLiteCc;
impl CallingConvention for TeakLiteCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["a0", "a1", "b0", "b1"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "b0", "b1"]
    }
    fn return_reg(&self) -> &'static str {
        "a0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// V60 selected entry convention.
pub struct V60Cc;
impl CallingConvention for V60Cc {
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

/// V8Ignition selected entry convention.
pub struct V8IgnitionCc;
impl CallingConvention for V8IgnitionCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["this", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    }
    fn return_reg(&self) -> &'static str {
        "RV"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 8
    }
}

/// WE32100 selected entry convention.
pub struct We32100Cc;
impl CallingConvention for We32100Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// unSP selected entry convention.
pub struct UnspCc;
impl CallingConvention for UnspCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// nanoMIPS32 p32 convention (`nanomips_p32.cspec`).
pub struct NanoMipsCc;
impl CallingConvention for NanoMipsCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "at", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t0", "t1", "t2", "t3", "t4",
            "t5", "t8", "t9", "k0", "k1", "ra",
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
