use super::CallingConvention;

/// Nintendo SuperFX assembly convention (`superfx.cspec`).
pub struct SuperFxCc;
impl CallingConvention for SuperFxCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3"]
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
        n as u64
    }
}

/// NXP S12Z assembly convention (`s12z.cspec`).
pub struct S12zCc;
impl CallingConvention for S12zCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["D2", "D6", "fC", "fV", "fZ", "fN", "fH"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["D2", "D6"]
    }
    fn return_reg(&self) -> &'static str {
        "D2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64 * 2
    }
}

/// Cortus APS3 assembly convention (`aps3.cspec`).
pub struct CortusCc;
impl CallingConvention for CortusCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r2", "r3", "r4", "r5", "r6", "r7", "r15"]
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

/// Adapteva Epiphany assembly convention (`epiphany.cspec`).
pub struct EpiphanyCc;
impl CallingConvention for EpiphanyCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "ip", "lr", "r16", "r17", "r18", "r19", "r20", "r21", "r22",
            "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31", "r44", "r45", "r46",
            "r47", "r48", "r49", "r50", "r51", "r52", "r53", "r54", "r55", "r56", "r57", "r58",
            "r59", "r60", "r61", "r62", "r63",
        ]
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

/// FTDI FT32 assembly convention (`ft32.cspec`).
pub struct Ft32Cc;
impl CallingConvention for Ft32Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r28",
            "cc",
        ]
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
        4 + n as u64 * 4
    }
}

/// Fujitsu FR family convention (`fr.cspec`).
pub struct FrCc;
impl CallingConvention for FrCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r12", "r13", "rp", "mdh", "mdl",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r4", "r5", "r6", "r7"]
    }
    fn return_reg(&self) -> &'static str {
        "r4"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("rp")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// AMD 29K calling convention (`a29k.cspec`).
pub struct A29kCc;
impl CallingConvention for A29kCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "gr96", "gr97", "gr98", "gr99", "gr100", "gr101", "gr102", "gr103", "gr104", "gr105",
            "gr106", "gr107", "gr108", "gr109", "gr110", "gr111", "gr112", "gr113", "gr114",
            "gr115", "gr116", "gr117", "gr118", "gr119", "gr120", "gr121", "gr122", "gr123",
            "gr124", "ipa", "ipb", "ipc", "q", "V", "N", "Z", "C", "DF",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "gr96"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 4
    }
}

/// Data General Nova assembler convention (`nova.cspec`).
pub struct NovaCc;
impl CallingConvention for NovaCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["AC0", "AC1", "AC2", "AC3", "C"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["AC0", "AC1", "AC2"]
    }
    fn return_reg(&self) -> &'static str {
        "AC0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("AC3")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 2
    }
}

/// Skeleton Processor (TopSM) convention (`topsm.cspec`).
pub struct TopSmCc;
impl CallingConvention for TopSmCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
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
        n as u64 * 2
    }
}

/// Toshiba MeP assembly convention (`mep.cspec`).
pub struct MePCc;
impl CallingConvention for MePCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r9", "r10", "r11", "r12", "lp", "hi", "lo",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r1", "r2", "r3", "r4"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lp")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Vitesse IQ2000 assembly convention (`iq2000.cspec`).
pub struct Iq2000Cc;
impl CallingConvention for Iq2000Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r24", "r25", "r31",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r31")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Motorola 88000 (88open) convention (`m88k.cspec`).
pub struct M88kCc;
impl CallingConvention for M88kCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r1")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        32 + n as u64 * 4
    }
}

/// ST20 transputer-stack convention (`st20.cspec`).
pub struct St20Cc;
impl CallingConvention for St20Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["Areg", "Breg", "Creg"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "Areg"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// Visium assembly convention (`visium.cspec`).
pub struct VisiumCc;
impl CallingConvention for VisiumCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r20", "r21", "r24",
            "r25", "r26", "r27", "r28", "r31", "md", "mdc",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"]
    }
    fn return_reg(&self) -> &'static str {
        "r1"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r21")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// DEC PDP-11 cdecl convention (`pdp11.cspec`).
pub struct Pdp11Cc;
impl CallingConvention for Pdp11Cc {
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
        2 + n as u64 * 2
    }
}

/// NEC uPD7725 / uPD96050 assembly convention (`upd7725.cspec`).
pub struct Upd7725Cc;
impl CallingConvention for Upd7725Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "B", "TR", "TRB", "DP", "RP", "K", "L", "IDB", "SO"]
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
        n as u64 * 2
    }
}

/// Fairchild/Intergraph CLIPPER convention (`clipper.cspec`).
pub struct ClipperCc;
impl CallingConvention for ClipperCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "f0", "f1", "f2", "f3"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1"]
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

/// IBM ROMP (RT PC) convention (`romp.cspec`).
pub struct RompCc;
impl CallingConvention for RompCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r2", "r3", "r4", "r5", "r15"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r2", "r3", "r4", "r5"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r15")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        16 + n as u64 * 4
    }
}

/// Matsushita MN102 convention (`MN102.cspec`).
pub struct Mn102Cc;
impl CallingConvention for Mn102Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "D0", "D1", "A0", "MDR", "ZF", "NF", "CF", "VF", "ZX", "NX", "CX", "VX",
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
        4 + n as u64 * 2
    }
}

/// Angstrem KR1878VE1 convention (`kr1878.cspec`).
pub struct Kr1878Cc;
impl CallingConvention for Kr1878Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["SR0"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "SR0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64
    }
}
