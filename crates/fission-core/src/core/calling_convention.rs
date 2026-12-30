/// Calling convention used when identifying parameter registers.
///
/// This affects which REGISTER-space varnodes are labelled `param_1`, `param_2`, etc.
/// in decompiled output. It does **not** affect hardware register names (rax, rbx, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
pub enum CallingConvention {
    /// Windows x64 fastcall: first four integer args in RCX, RDX, R8, R9.
    WindowsX64,
    /// System V AMD64 ABI (Linux / macOS): first six integer args in RDI, RSI, RDX, RCX, R8, R9.
    SystemVAmd64,
    /// AArch64 Procedure Call Standard: first eight integer args in X0-X7/W0-W7.
    AArch64,
    /// ARM Procedure Call Standard: first four integer args in R0-R3.
    Arm32,
    /// PowerPC 32-bit ELF ABI: first eight integer args in r3-r10, return in r3.
    PowerPc32,
    /// PowerPC 64-bit ELF ABI: first eight integer args in r3-r10, return in r3.
    PowerPc64,
    /// LoongArch 32-bit ELF ABI: first eight integer args in a0-a7, return in a0.
    LoongArch32,
    /// LoongArch 64-bit ELF ABI: first eight integer args in a0-a7, return in a0.
    LoongArch64,
    /// MIPS 32-bit ELF ABI: first four integer args in a0-a3, return in v0.
    Mips32,
    /// MIPS 64-bit ELF ABI: first four integer args in a0-a3, return in v0.
    Mips64,
    /// x86 32-bit cdecl/stdcall calling convention (arguments passed on stack).
    X86_32,
    /// RISC-V 32-bit ELF ABI (ILP32/ILP32D): integer args in a0-a7, return in a0-a1.
    RiscV32,
    /// RISC-V 64-bit ELF ABI (LP64/LP64D): integer args in a0-a7, return in a0-a1.
    RiscV64,
    /// Non-x86 target without a dedicated hardcoded ABI table (relies on `.cspec` + `.sla`).
    /// Also the default: a convention nobody chose has no ABI table.
    #[default]
    Generic,
}

impl CallingConvention {
    /// Whether this is one of the x86 conventions, the only ones whose
    /// register names and lifter conventions (`X86_REG_BASE` UNIQUE-space
    /// registers, `eax` probe sizes, CodeView numbering) apply.
    pub fn is_x86(self) -> bool {
        matches!(
            self,
            CallingConvention::WindowsX64
                | CallingConvention::SystemVAmd64
                | CallingConvention::X86_32
        )
    }

    /// The register-space `(space_id-relative) offset` of this convention's
    /// native stack-pointer register (RSP/ESP or architectural equivalent),
    /// independent of any per-function cspec/prototype data. Mirrors the
    /// per-architecture offsets `stack_slots.rs`'s `resolve_stack_address_inner`
    /// already hardcodes for its `StackBase::Rsp` case -- kept in one place
    /// so a second consumer (the builder's `PointerResolver`, whose
    /// stack-pointer recognition was previously gated behind
    /// `cspec_stack_pointer_offset`, only populated when prototype/cspec data
    /// exists -- i.e. almost never for a stripped binary) doesn't need to
    /// duplicate or drift from this table.
    pub fn native_stack_pointer_register_offset(self, is_64bit: bool) -> Option<u64> {
        match self {
            CallingConvention::Arm32 => Some(0x54),
            CallingConvention::PowerPc32 => Some(0x04),
            CallingConvention::PowerPc64 => Some(0x08),
            CallingConvention::LoongArch32 => Some(0x10c),
            CallingConvention::LoongArch64 => Some(0x118),
            CallingConvention::Mips32 => Some(0x74),
            CallingConvention::Mips64 => Some(0xe8),
            CallingConvention::AArch64 => Some(0x08),
            CallingConvention::WindowsX64 | CallingConvention::SystemVAmd64 => {
                if is_64bit {
                    Some(0x20)
                } else {
                    Some(0x10)
                }
            }
            CallingConvention::X86_32 => Some(0x10),
            CallingConvention::RiscV32 => Some(0x2008),
            CallingConvention::RiscV64 => Some(0x2010),
            CallingConvention::Generic => None,
        }
    }

    /// Whether a call instruction pushes the return address, so a callee finds
    /// it at its entry stack pointer and its `ret` pops it from there (x86).
    /// Under the other conventions the return address travels in a register.
    pub fn call_pushes_return_address(self) -> bool {
        matches!(
            self,
            CallingConvention::X86_32
                | CallingConvention::WindowsX64
                | CallingConvention::SystemVAmd64
        )
    }

    /// The most argument slots one variadic argument of `bytes` takes, a slot
    /// being an argument register or a stack word. None for a convention
    /// without an ABI table.
    ///
    /// A value wider than a slot takes several and may first skip one to
    /// start on an even register or its own alignment; x86-32 pushes without
    /// skipping, and Windows x64 passes it by reference. A convention that
    /// has separate floating-point registers uses them first, so this is a
    /// bound on the integer slots and not their number.
    pub fn max_variadic_argument_slots(self, bytes: u32, is_64bit: bool) -> Option<usize> {
        let slot: u32 = if is_64bit { 8 } else { 4 };
        match self {
            CallingConvention::Generic => None,
            CallingConvention::WindowsX64 => Some(1),
            _ if bytes <= slot => Some(1),
            CallingConvention::X86_32 => Some(bytes.div_ceil(slot) as usize),
            _ => Some(bytes.div_ceil(slot) as usize + 1),
        }
    }

    /// The number of argument registers a variadic tail may pass over for the
    /// stack while they are free. Apple's AArch64 ABI puts the whole tail on
    /// the stack, and the convention does not say which platform it is for:
    /// what the registers hold after the named arguments may be leftovers.
    pub fn argument_registers_a_variadic_tail_may_skip(self) -> Option<usize> {
        (self == CallingConvention::AArch64).then_some(8)
    }

    /// Registers a callee must preserve under this convention, as lower-case
    /// SLEIGH register names with every sub-register spelling listed, so a
    /// narrow read of a preserved register (`ebx`, `bl`) is recognised too.
    ///
    /// This is the fallback for when no cspec `<unaffected>` list was loaded
    /// for the function; a loaded cspec is the authority and takes precedence
    /// in the decompiler. Conventions without a table here return an empty
    /// slice, which treats every register as caller-saved (the conservative
    /// answer for argument recovery across a call).
    pub fn callee_saved_register_names(self) -> &'static [&'static str] {
        match self {
            CallingConvention::WindowsX64 => &[
                "rbx", "ebx", "bx", "bl", "bh", "rbp", "ebp", "bp", "bpl", "rsp", "esp", "sp",
                "spl", "rsi", "esi", "si", "sil", "rdi", "edi", "di", "dil", "r12", "r12d", "r12w",
                "r12b", "r13", "r13d", "r13w", "r13b", "r14", "r14d", "r14w", "r14b", "r15",
                "r15d", "r15w", "r15b",
            ],
            CallingConvention::SystemVAmd64 => &[
                "rbx", "ebx", "bx", "bl", "bh", "rbp", "ebp", "bp", "bpl", "rsp", "esp", "sp",
                "spl", "r12", "r12d", "r12w", "r12b", "r13", "r13d", "r13w", "r13b", "r14", "r14d",
                "r14w", "r14b", "r15", "r15d", "r15w", "r15b",
            ],
            CallingConvention::X86_32 => &[
                "ebx", "bx", "bl", "bh", "ebp", "bp", "esp", "sp", "esi", "si", "edi", "di",
            ],
            CallingConvention::AArch64 => &[
                "x19", "w19", "x20", "w20", "x21", "w21", "x22", "w22", "x23", "w23", "x24", "w24",
                "x25", "w25", "x26", "w26", "x27", "w27", "x28", "w28", "x29", "w29", "fp", "sp",
            ],
            CallingConvention::Arm32 => {
                &["r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "fp", "sp"]
            }
            CallingConvention::PowerPc32 => &[
                "r1", "r2", "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22",
                "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31", "f14", "f15", "f16",
                "f17", "f18", "f19", "f20", "f21", "f22", "f23", "f24", "f25", "f26", "f27", "f28",
                "f29", "f30", "f31", "cr2", "cr3", "cr4",
            ],
            CallingConvention::PowerPc64 => &[
                "r1", "r2", "r2save", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21",
                "r22", "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31", "f14", "f15",
                "f16", "f17", "f18", "f19", "f20", "f21", "f22", "f23", "f24", "f25", "f26", "f27",
                "f28", "f29", "f30", "f31", "cr2", "cr3", "cr4",
            ],
            CallingConvention::LoongArch32 | CallingConvention::LoongArch64 => &[
                "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "sp", "fp", "fs0", "fs1",
                "fs2", "fs3", "fs4", "fs5", "fs6", "fs7",
            ],
            CallingConvention::Mips32 => &[
                "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "sp", "gp", "f20", "f21",
                "f22", "f23", "f24", "f25", "f26", "f27", "f28", "f29", "f30",
            ],
            CallingConvention::Mips64 => &[
                "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "sp", "gp", "f24", "f25",
                "f26", "f27", "f28", "f29", "f30", "f31",
            ],
            CallingConvention::Generic => &[],
            CallingConvention::RiscV32 | CallingConvention::RiscV64 => &[
                "sp", "gp", "tp", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9",
                "s10", "s11",
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CallingConvention;

    #[test]
    fn callee_saved_tables_match_cspec_for_loongarch_mips_and_powerpc() {
        let loong = CallingConvention::LoongArch64.callee_saved_register_names();
        assert_eq!(
            loong,
            CallingConvention::LoongArch32.callee_saved_register_names()
        );
        for reg in ["s0", "s8", "sp", "fp", "fs0", "fs7"] {
            assert!(loong.contains(&reg), "LoongArch missing {reg}");
        }
        assert!(!loong.contains(&"a0"));

        let mips32 = CallingConvention::Mips32.callee_saved_register_names();
        let mips64 = CallingConvention::Mips64.callee_saved_register_names();
        for reg in ["s0", "s8", "sp", "gp", "f20", "f30"] {
            assert!(mips32.contains(&reg), "MIPS32 missing {reg}");
        }
        for reg in ["s0", "s8", "sp", "gp", "f24", "f31"] {
            assert!(mips64.contains(&reg), "MIPS64 missing {reg}");
        }
        assert!(!mips64.contains(&"f20"), "MIPS64 f20 is caller-saved");
        assert!(!mips32.contains(&"a0"));

        let ppc32 = CallingConvention::PowerPc32.callee_saved_register_names();
        let ppc64 = CallingConvention::PowerPc64.callee_saved_register_names();
        for reg in ["r1", "r2", "r14", "r31", "f14", "f31", "cr2", "cr4"] {
            assert!(ppc32.contains(&reg), "PPC32 missing {reg}");
            assert!(ppc64.contains(&reg), "PPC64 missing {reg}");
        }
        assert!(ppc32.contains(&"r13"));
        assert!(!ppc64.contains(&"r13"));
        assert!(ppc64.contains(&"r2save"));
        assert!(!ppc32.contains(&"r3"));
        assert!(!ppc64.contains(&"r3"));

        assert!(
            CallingConvention::Generic
                .callee_saved_register_names()
                .is_empty()
        );
    }

    /// A convention nobody chose is "no ABI table", not Windows x64.
    #[test]
    fn the_default_convention_is_generic() {
        assert_eq!(CallingConvention::default(), CallingConvention::Generic);
    }

    #[test]
    fn a_wide_variadic_argument_takes_the_slots_of_its_words() {
        use CallingConvention as Cc;
        // `long long` or `double`, then `long double`.
        for (cc, is_64bit, eight, sixteen) in [
            (Cc::X86_32, false, 2, 4),
            (Cc::Arm32, false, 3, 5),
            (Cc::Mips32, false, 3, 5),
            (Cc::SystemVAmd64, true, 1, 3),
            (Cc::AArch64, true, 1, 3),
            (Cc::WindowsX64, true, 1, 1),
        ] {
            assert_eq!(cc.max_variadic_argument_slots(4, is_64bit), Some(1));
            assert_eq!(
                cc.max_variadic_argument_slots(8, is_64bit),
                Some(eight),
                "{cc:?}"
            );
            assert_eq!(
                cc.max_variadic_argument_slots(16, is_64bit),
                Some(sixteen),
                "{cc:?}"
            );
        }
        assert_eq!(Cc::Generic.max_variadic_argument_slots(4, true), None);
    }

    #[test]
    fn only_the_three_x86_conventions_are_x86() {
        for cc in [
            CallingConvention::WindowsX64,
            CallingConvention::SystemVAmd64,
            CallingConvention::X86_32,
        ] {
            assert!(cc.is_x86(), "{cc:?}");
        }
        for cc in [
            CallingConvention::AArch64,
            CallingConvention::Arm32,
            CallingConvention::Mips32,
            CallingConvention::Generic,
        ] {
            assert!(!cc.is_x86(), "{cc:?}");
        }
    }
}
