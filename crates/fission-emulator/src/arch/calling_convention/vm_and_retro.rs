use super::{CallingConvention, Endianness};

/// Ethereum Virtual Machine Cancun (`evm.cspec`)
pub struct EvmCc;
impl CallingConvention for EvmCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["RV"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "RV"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 32
    }
}

/// JVM bytecode (`JVM.cspec`): parameters are in the `parameterSpace` (the
/// callee's locals), not in registers; the result is `cat2_return_value`.
pub struct JvmCc;
impl CallingConvention for JvmCc {
    fn takes_call_arguments(&self) -> bool {
        false
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &["cat2_return_value"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "cat2_return_value"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Dalvik bytecode (`Dalvik_Base.cspec`): parameters are the highest frame
/// registers (mapped from the `0x100` input block on entry), the result is
/// `resultregw`.
pub struct DalvikCc;
impl CallingConvention for DalvikCc {
    fn takes_call_arguments(&self) -> bool {
        false
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &["resultregw"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "resultregw"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// WDC 65816 (`65816.cspec`)
pub struct W65816Cc;
impl CallingConvention for W65816Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "X", "Y"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        1 + n as u64 * 2
    }
}

/// Motorola M6800 / M6801 / HD6301 / MC68HC11 (`mc6800.cspec`)
pub struct M6800Cc;
impl CallingConvention for M6800Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "B", "X"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "B", "X"]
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

/// Panasonic / Matsushita MN10300 (`mn103.cspec`)
pub struct Mn103Cc;
impl CallingConvention for Mn103Cc {
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        // mn103.cspec: 64-bit result in d1:d0 (piece1=D1 high, piece2=D0 low).
        Some(["D0", "D1"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "D0", "D1", "A0", "A1", "MDR", "ZF", "NF", "CF", "VF", "R0", "R1", "R2", "R3",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["D0", "D1"]
    }
    fn return_reg(&self) -> &'static str {
        "D0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        12 + n as u64 * 4
    }
}

/// Telink TC32 (`tc32.cspec`)
pub struct Tc32Cc;
impl CallingConvention for Tc32Cc {
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        // tc32.cspec: 64-bit result joins piece1=r1 (high), piece2=r0 (low).
        Some(["r0", "r1"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        // tc32.cspec kills r0-r3 and ip; lr is the link register and is not
        // listed unaffected, so it is caller-visible scratch too.
        &["r0", "r1", "r2", "r3", "ip", "lr"]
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

/// Broadcom VideoCore IV (`vc4.cspec`)
pub struct VideoCore4Cc;
impl CallingConvention for VideoCore4Cc {
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        // vc4.cspec: 64-bit result joins piece1=r1 (high), piece2=r0 (low).
        Some(["r0", "r1"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "sr"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5"]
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

/// Intel i860 XR/XP (`i860.cspec`)
pub struct I860Cc;
impl CallingConvention for I860Cc {
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        // i860.cspec: 64-bit integer result joins piece1=r17 (high), piece2=r16 (low).
        Some(["r16", "r17"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r1", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26",
            "r27", "r28", "r29", "r30", "r31",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[
            "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27",
        ]
    }
    fn return_reg(&self) -> &'static str {
        "r16"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r1")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Rabbit 2000/3000/4000/6000 (`rabbit.cspec`)
pub struct RabbitCc;
impl CallingConvention for RabbitCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["AF", "BC", "DE", "HL", "IY"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["HL"]
    }
    fn return_reg(&self) -> &'static str {
        "HL"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Padauk PDK microcontroller (`pdk13.cspec`)
pub struct PdkCc;
impl CallingConvention for PdkCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A"]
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
    fn models_call_frame(&self) -> bool {
        false
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// CPython 3.12 bytecode (`cpython.cspec`)
pub struct CPythonCc;
impl CallingConvention for CPythonCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "RV", "fast0", "fast1", "fast2", "fast3", "fast4", "fast5", "fast6", "fast7",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[
            "fast0", "fast1", "fast2", "fast3", "fast4", "fast5", "fast6", "fast7",
        ]
    }
    fn return_reg(&self) -> &'static str {
        "RV"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// Lua 5.1-5.4 VM bytecode (`lua.cspec`)
pub struct LuaCc;
impl CallingConvention for LuaCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["RV", "CR", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"]
    }
    fn return_reg(&self) -> &'static str {
        "RV"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("LR")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// NEC V30MZ (WonderSwan) hand-written register convention (`__wsasm`).
pub struct V30mzCc;
impl CallingConvention for V30mzCc {
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        // v30mz.cspec: 32-bit returns join DX:AX (piece1=DX high, piece2=AX low).
        Some(["AX", "DX"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &["AX", "BX", "CX", "DX", "SI", "DI", "ES", "BP"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["AX", "BX", "CX", "DX", "SI", "DI", "ES", "BP"]
    }
    fn return_reg(&self) -> &'static str {
        "AX"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Nintendo 64 RSP scalar convention (`rsp.cspec`).
pub struct RspCc;
impl CallingConvention for RspCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
            "r26", "r27", "r28", "r30", "ra",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r4"]
    }
    fn return_reg(&self) -> &'static str {
        "r1"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// CHIP-8 interpreter bytecode convention (`chip8.cspec`).
pub struct Chip8Cc;
impl CallingConvention for Chip8Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "V0", "V1", "V2", "V3", "V4", "V5", "V6", "V7", "V8", "V9", "VA", "VB", "VC", "VD",
            "VE", "VF",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["V0", "V1", "V2", "V3"]
    }
    fn return_reg(&self) -> &'static str {
        "V0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Zilog Z80 family (`z80.cspec`): the return address is on the stack.
pub struct Z80Cc;
impl CallingConvention for Z80Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "F", "BC", "DE", "HL", "IX", "IY"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "BC", "HL", "DE", "IY", "IX"]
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

/// Intel 8085 (`8085.cspec`): the return address is on the stack.
pub struct I8085Cc;
impl CallingConvention for I8085Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "B", "BC", "DE", "HL"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "B"]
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

/// Sharp SM83 (Game Boy CPU) bare-metal convention (`sm83.cspec`).
pub struct Sm83Cc;
impl CallingConvention for Sm83Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "F", "HL", "BC", "DE"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "HL", "BC", "DE"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64
    }
}

/// NEC V810 (`v810.cspec`).
pub struct V810Cc;
impl CallingConvention for V810Cc {
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        // v810.cspec: 64-bit return joins r11:r10 (piece1=r11 high, piece2=r10 low).
        Some(["r10", "r11"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r1", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "r16", "r17",
            "r18", "r19", "r30",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r6", "r7", "r8", "r9"]
    }
    fn return_reg(&self) -> &'static str {
        "r10"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lp")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        16 + n as u64 * 4
    }
}

/// RCA CDP1802 bare-metal convention (`1802.cspec`).
pub struct Cdp1802Cc;
impl CallingConvention for Cdp1802Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "D", "DF", "Q", "T", "P", "R0", "R1", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "RA",
            "RB", "RC", "RD", "RE", "RF",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "D"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 2
    }
}

/// Intel 8080-style convention for the Intel 8008 (`8008.cspec`).
pub struct Intel8008Cc;
impl CallingConvention for Intel8008Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "A", "B", "C", "D", "E", "H", "L", "S_flag", "Z_flag", "P_flag", "CY_flag",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "B", "C", "D", "E"]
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

/// Intel 4004/4040 bare-metal convention (`4004.cspec`).
pub struct Intel4004Cc;
impl CallingConvention for Intel4004Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "CY", "SRC"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64
    }
}

/// Uxn stack VM (`uxn.cspec`): values pass on the working/return stacks.
pub struct UxnCc;
impl CallingConvention for UxnCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["WP", "RP"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        // Stack VM has no register return; the stack pointer is the only
        // standing result carrier this table can name.
        "WP"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64
    }
}

/// Zilog eZ80 24-bit ADL mode (`ez80_adl.cspec`).
pub struct Ez80AdlCc;
impl CallingConvention for Ez80AdlCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "F", "BC", "DE", "HL"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64 * 3
    }
}

/// Zilog eZ80 16-bit Z80 mode (`ez80_z80.cspec`).
pub struct Ez80Z80Cc;
impl CallingConvention for Ez80Z80Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "F", "BCs", "DEs", "HLs"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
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

/// Zilog Z8 assembly convention (`z8.cspec` / `z8_extstack.cspec`).
pub struct Z8Cc;
impl CallingConvention for Z8Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["C", "Z", "S", "V", "D", "H"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        // The __asm prototype has no register output; SP is the frame carrier.
        "SP"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// SPC700 bare-metal convention (`spc700.cspec`).
pub struct Spc700Cc;
impl CallingConvention for Spc700Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "X", "Y", "YA"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "X", "Y"]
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

/// Seiko Epson S1C88 bare-metal convention (`s1c88.cspec`).
pub struct S1c88Cc;
impl CallingConvention for S1c88Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "A", "B", "L", "H", "BA", "HL", "IX", "IY", "Z", "C", "V", "N",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "B", "L", "H", "IX", "IY"]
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

/// Signetics 2650 bare-metal convention (`2650.cspec`).
pub struct S2650Cc;
impl CallingConvention for S2650Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3", "CC", "C"]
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
        2 + n as u64 * 2
    }
}

/// Texas Instruments TMS9900 workspace-register convention (`tms9900.cspec`).
pub struct Tms9900Cc;
impl CallingConvention for Tms9900Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R11", "R12", "R13", "R14",
            "R15",
        ]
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
        n as u64 * 2
    }
}
