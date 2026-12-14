//! What a debugger needs to know about an instruction set, one row per ISA
//! (ADR 0025 section 2).
//!
//! A transport (ptrace, Mach, Win32) asks the row what the target's CPU does
//! instead of spelling it out itself. Where a transport finds those things in
//! its own thread-state buffers is a register layout, not part of the row:
//! see `platform/mach_layout.rs`.
//!
//! Compiled on every host, so every row is tested on every host.

// Which rows and fields a build reads depends on the transports it has.
#![cfg_attr(
    not(all(
        feature = "interactive_runtime",
        any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            all(target_os = "windows", feature = "windows_native_debugger")
        )
    )),
    allow(dead_code)
)]

/// The x86 breakpoint instruction, `INT3`.
const INT3: &[u8] = &[0xcc];

/// The AArch64 breakpoint instruction, `BRK #0`, little-endian.
const BRK_0: &[u8] = &0xd420_0000u32.to_le_bytes();

/// How the CPU is told to stop after one instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SingleStep {
    /// A bit of the flags register, part of the ordinary thread state.
    TrapFlag { mask: u64 },
    /// A bit of a debug control register (`mdscr_el1.SS` on AArch64).
    DebugStateBit { mask: u64 },
}

impl SingleStep {
    pub(crate) const fn mask(self) -> u64 {
        match self {
            Self::TrapFlag { mask } | Self::DebugStateBit { mask } => mask,
        }
    }
}

/// One instruction set, as a debugger sees it.
#[derive(Debug)]
pub(crate) struct DebugIsa {
    /// The SLEIGH language this row stands for. Only the conformance tests
    /// read it: no backend picks a row by language yet.
    #[cfg_attr(not(test), allow(dead_code))]
    pub language_id: &'static str,
    /// The instruction a software breakpoint is made of.
    pub breakpoint: &'static [u8],
    /// How far past the breakpoint address the program counter is when the
    /// trap is reported.
    // The Win32 backend does not classify traps by it yet (ADR 0025 step 3).
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    pub pc_advance: u64,
    pub single_step: SingleStep,
    /// The code the CPU reports for a breakpoint trap: the x86 vector, or the
    /// exception class in AArch64's `ESR_ELx[31:26]`.
    pub breakpoint_exception: u32,
    /// The same for a completed single step.
    pub step_exception: u32,
}

/// `#BP` is vector 3 and `#DB` vector 1; `INT3` has executed when `#BP` is
/// reported. The trap flag is `EFLAGS.TF`, bit 8.
pub(crate) const X86_64: DebugIsa = DebugIsa {
    language_id: "x86:LE:64:default",
    breakpoint: INT3,
    pc_advance: 1,
    single_step: SingleStep::TrapFlag { mask: 0x100 },
    breakpoint_exception: 3,
    step_exception: 1,
};

/// As x86-64: the instruction, the vectors and the flag are the same.
// Only the tests name this row: the Windows backend takes x86-64's values for
// WOW64 targets, which are the same.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const X86: DebugIsa = DebugIsa {
    language_id: "x86:LE:32:default",
    ..X86_64
};

/// `BRK` reports at the instruction itself, as exception class `0x3C`; a
/// completed software step is class `0x32` and is armed by `mdscr_el1.SS`.
pub(crate) const AARCH64: DebugIsa = DebugIsa {
    language_id: "AARCH64:LE:64:v8A",
    breakpoint: BRK_0,
    pc_advance: 0,
    single_step: SingleStep::DebugStateBit { mask: 1 },
    breakpoint_exception: 0x3C,
    step_exception: 0x32,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debug::platform::trap::{TrapCause, classify_trap};
    use fission_sleigh::runtime::RuntimeSleighFrontend;

    /// Each row with the mnemonic SLEIGH gives its breakpoint instruction.
    const ROWS: [(&DebugIsa, &str); 3] = [(&X86_64, "int3"), (&X86, "int3"), (&AARCH64, "brk")];

    /// The bytes are written by hand from the architecture manuals, so a typo
    /// in them has to fail here: SLEIGH must read each as one whole
    /// breakpoint instruction.
    #[test]
    fn every_breakpoint_is_one_trap_instruction_of_its_language() {
        for (isa, mnemonic) in ROWS {
            let frontend = RuntimeSleighFrontend::new_for_language(isa.language_id)
                .unwrap_or_else(|error| panic!("{}: {error}", isa.language_id));
            // Zeros follow: decoding must stop after the breakpoint itself.
            let mut bytes = isa.breakpoint.to_vec();
            bytes.resize(isa.breakpoint.len() + 16, 0);
            let decoded = frontend
                .decode_window(&bytes, 0x1000, 1)
                .unwrap_or_else(|error| panic!("{}: {error}", isa.language_id));
            let first = &decoded[0];
            assert_eq!(first.length, isa.breakpoint.len(), "{}", isa.language_id);
            assert!(
                first.mnemonic.eq_ignore_ascii_case(mnemonic),
                "{}: {:02x?} decodes as `{}`, not `{mnemonic}`",
                isa.language_id,
                isa.breakpoint,
                first.mnemonic
            );
        }
    }

    /// The reported addresses are the manuals', not derived from `pc_advance`:
    /// `INT3` is a trap, reported after the instruction, and `BRK` a fault,
    /// reported at it.
    #[test]
    fn each_row_finds_its_breakpoint_from_the_reported_address() {
        let breakpoint = 0x1000u64;
        let has = |address| address == breakpoint;
        for (isa, reported) in [(&X86_64, 0x1001), (&X86, 0x1001), (&AARCH64, 0x1000)] {
            assert_eq!(
                classify_trap(reported, isa.pc_advance, false, has),
                TrapCause::Breakpoint {
                    address: breakpoint
                },
                "{}",
                isa.language_id
            );
            assert_eq!(
                classify_trap(reported, isa.pc_advance, true, has),
                TrapCause::Step,
                "{}: a completed step is a step wherever it lands",
                isa.language_id
            );
        }
    }
}
