use super::CallingConvention;

/// Moxie `__stdcall` convention (`moxie.cspec`).
pub struct MoxieCc;
impl CallingConvention for MoxieCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r12", "r13"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        12 + n as u64 * 4
    }
}

/// Samsung SAM8/SAM88RCRI assembly convention (`sam8.cspec`).
pub struct Sam8Cc;
impl CallingConvention for Sam8Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["C", "Z", "S", "V", "D", "H"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        // No register output in the __asm prototype; SPL is the frame carrier.
        "SPL"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// National Semiconductor SC/MP assembly convention (`scmp.cspec`).
pub struct ScmpCc;
impl CallingConvention for ScmpCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["AC", "E", "CY", "OV", "SRX"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "AC"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 2
    }
}

/// Xilinx PicoBlaze KCPSM3 / KCPSM6 assembly convention (`picoblaze` cspecs).
pub struct PicoblazeCc;
impl CallingConvention for PicoblazeCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "SP", "Z", "C", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "sA", "sB",
            "sC", "sD", "sE", "sF",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        // The prototype has no register output; SP is the frame carrier.
        "SP"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 2
    }
}

/// Sanyo LC8670 VMU assembly convention (`vmu.cspec`).
pub struct VmuCc;
impl CallingConvention for VmuCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["acc", "psw", "b", "c"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        // No register output in the __stdcall prototype; ACC is the accumulator.
        "acc"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Zilog Z8001 segmented assembly convention (`z8001.cspec`).
pub struct Z8001Cc;
impl CallingConvention for Z8001Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R4", "R5", "R6", "R7", "C", "Z", "S", "V", "D", "H"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R7", "R6", "R5", "R4"]
    }
    fn return_reg(&self) -> &'static str {
        "R7"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 2
    }
}

/// Zilog Z8002 non-segmented assembly convention (`z8002.cspec`).
pub struct Z8002Cc;
impl CallingConvention for Z8002Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R4", "R5", "R6", "R7", "C", "Z", "S", "V", "D", "H"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R7", "R6", "R5", "R4"]
    }
    fn return_reg(&self) -> &'static str {
        "R7"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// NEC 78K/0 / 78K/0S assembly convention (`78k0.cspec` / `78k0s.cspec`).
pub struct Nec78k0Cc;
impl CallingConvention for Nec78k0Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["X", "A", "C", "B", "E", "D", "L", "H", "CY", "Z", "AC"]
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

/// MOS 6502 / WDC 65C02 convention (`6502.cspec`).
pub struct Mos6502Cc;
impl CallingConvention for Mos6502Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "X", "Y"]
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
    fn models_call_frame(&self) -> bool {
        false
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Hudson Soft HuC6280 convention (`huc6280.cspec`).
pub struct Huc6280Cc;
impl CallingConvention for Huc6280Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "X", "Y"]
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
    fn models_call_frame(&self) -> bool {
        false
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// STMicroelectronics ST7 / ST72 convention (`ST7.cspec`).
pub struct St7Cc;
impl CallingConvention for St7Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["X", "A", "Y"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["X", "A"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 2
    }
}

/// Mitsubishi MELPS 740 convention (`melps740.cspec`).
pub struct Melps740Cc;
impl CallingConvention for Melps740Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "X", "Y"]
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

/// STMicroelectronics STM8 convention (`STM8.cspec`).
pub struct Stm8Cc;
impl CallingConvention for Stm8Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "X", "CC"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "X"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn return_slot_offset(&self) -> u64 {
        1
    }
    fn models_call_frame(&self) -> bool {
        false
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64
    }
}

/// Konami CPU convention (`konami.cspec`).
pub struct KonamiCc;
impl CallingConvention for KonamiCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "B", "D", "X", "Y", "U"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "B", "X", "Y", "U"]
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

/// Zilog Z380 convention (`z380.cspec`).
pub struct Z380Cc;
impl CallingConvention for Z380Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "F", "HL", "BC", "DE", "IX", "IY"]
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

/// Seiko Epson S1C6200 assembly convention (`s1c6200.cspec`).
pub struct S1c6200Cc;
impl CallingConvention for S1c6200Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "B", "C", "Z"]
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
        3 + n as u64
    }
}

/// XaviX convention (`XaviX.cspec`).
pub struct XavixCc;
impl CallingConvention for XavixCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "X", "Y", "N", "V", "B", "D", "Z", "C"]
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

/// Toshiba TLCS-90 convention (`tlcs90.cspec`).
pub struct Tlcs90Cc;
impl CallingConvention for Tlcs90Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "A", "BC", "DE", "HL", "fS", "fZ", "fH", "fX", "fV", "fN", "fC",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "BC", "DE", "HL"]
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

/// Fujitsu F2MC-16 C near convention (`F2MC.cspec`).
pub struct F2mc16Cc;
impl CallingConvention for F2mc16Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "AL", "RL0", "C", "V", "Z", "N", "T"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "AL"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Mitsubishi / Renesas 7700 and 7900 NC77/NC79 convention.
pub struct Mitsubishi7700Cc;
impl CallingConvention for Mitsubishi7700Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "B", "X", "Y", "fN", "fV", "fZ", "fC"]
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
        3 + n as u64
    }
}

/// STMicroelectronics ST9 / ST9+ `__stdcall` convention.
pub struct St9Cc;
impl CallingConvention for St9Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["RRE0", "RRE2", "RRE4", "RRE6"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "RRE0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64
    }
}

/// Fairchild F8 compiler convention (`F8.cspec`).
pub struct F8Cc;
impl CallingConvention for F8Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "W", "IS"]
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
        n as u64
    }
}

/// Toshiba TLCS-900/H cc900 convention (`tlcs900h.cspec`).
pub struct Tlcs900hCc;
impl CallingConvention for Tlcs900hCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["L", "XWA", "XBC", "XDE", "XHL"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "L"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 2
    }
}

/// NEC uCOM-87AD / uPD78C1x convention (`upd78.cspec`).
pub struct Upd78Cc;
impl CallingConvention for Upd78Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "B", "CY", "Z", "HC", "SK", "L0", "L1"]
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

/// NEC uPD7810 / uPD78C1x assembly convention (`upd7810.cspec`).
pub struct Upd7810Cc;
impl CallingConvention for Upd7810Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "BC", "DE", "HL", "EA"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "BC", "DE", "HL", "EA"]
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

/// Texas Instruments TMS320C1x assembly convention (`tms320c1x.cspec`).
pub struct Tms320c1xCc;
impl CallingConvention for Tms320c1xCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["ACC", "PREG", "OV", "OVM", "INTM", "ARP", "DP"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["ACC"]
    }
    fn return_reg(&self) -> &'static str {
        "ACC"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64
    }
}

/// Toshiba TLCS-870 / TLCS-870C assembly convention (`tlcs870.cspec`).
pub struct Tlcs870Cc;
impl CallingConvention for Tlcs870Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "BC", "DE", "HL", "JF", "ZF", "CF", "HF"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "BC", "DE", "HL"]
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

/// Parallax Propeller 1 assembly convention (`propeller.cspec`).
pub struct PropellerCc;
impl CallingConvention for PropellerCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["res", "zf", "cf"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "res"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64
    }
}

/// Parallax Propeller 2 assembly convention (`propeller2.cspec`).
pub struct Propeller2Cc;
impl CallingConvention for Propeller2Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["res", "cf", "zf"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "res"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("RA")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64
    }
}

/// Hitachi H8/500 assembly convention (`h8500_max.cspec` / `h8500_min.cspec`).
pub struct H8500Cc;
impl CallingConvention for H8500Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3", "fN", "fZ", "fV", "fC"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3"]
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

/// Philips/NXP XA assembly convention (`xa.cspec` / `xa_page0.cspec`).
pub struct XaCc;
impl CallingConvention for XaCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "R0", "R1", "R2", "R3", "R4", "R5", "R6", "C", "AC", "V", "N", "Z",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3", "R4", "R5", "R6"]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 2
    }
}
